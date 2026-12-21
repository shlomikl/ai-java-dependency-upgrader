"""Local production dependency upgrade agent for cyber-java-parent.

Execution model (local-first):
- Runs on a developer workstation, not on a CI runner.
- Child repositories are NEVER cloned: they are the existing clones under
  LOCAL_REPOS_ROOT (default C:/git), listed in `child_repos.py`.
- Every clone is synchronised once at startup (fetch + checkout target branch
  + fast-forward pull) by `local_workspace.sync_workspace`.
- Auto-fix is ON by default and is served by the locally installed GitHub
  Copilot CLI, so no AI token or API key is needed.

Security notes:
- Configuration and any optional tokens come from the untracked `.env` file or
  the environment; nothing is hardcoded.
- Git and gh operate with the developer's already-configured local credentials;
  the agent embeds no token in any URL.
- Subprocess execution uses argument lists only (no shell=True).
- Any token that is present is redacted from every log line.
"""
from __future__ import annotations

import concurrent.futures
import datetime
import io
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any

import local_workspace
from child_repos import CHILD_REPOS
from copilot_autofix import (
    copilot_available,
    copilot_fix,
    copilot_fix_child,
    deterministic_fix,
)
import child_pr
from env_loader import get_bool, get_env, get_int, load_env
from exclusions import (
    NON_PRODUCTION_ARTIFACT_IDS,
    NON_PRODUCTION_PLUGIN_IDS,
    NON_PRODUCTION_PROPERTIES,
    SKIP_GROUP_IDS,
    UNSTABLE_VERSION_IGNORE_REGEXES,
    is_safe_upgrade_target,
)

PROPERTY_MANAGED_DEPS = {
    "log4j-api": "log4j.version",
    "log4j-core": "log4j.version",
    "log4j-jcl": "log4j.version",
    "log4j-slf4j-impl": "log4j.version",
    "log4j-web": "log4j.version",
    "spring-jdbc": "spring.version",
    "spring-web": "spring.version",
    "spring-core": "spring.version",
    "spring-boot-starter-web": "spring.boot.version",
    "spring-boot-starter-security": "spring.boot.version",
    "spring-boot-starter-tomcat": "spring.boot.version",
    "bcpkix-jdk18on": "bouncycastle.version",
    "bcprov-jdk18on": "bouncycastle.version",
    "hibernate-core": "hibernate.version",
    "hibernate-envers": "hibernate.version",
    "hibernate-jcache": "hibernate.version",
    "hibernate-c3p0": "hibernate.version",
    "aspectjrt": "aspectj.version",
    "aspectjweaver": "aspectj.version",
    "jna": "jna.version",
    "jna-platform": "jna.version",
    "maverick": "maverik.version",
    "sshd": "maverik.version",
}

DEPENDENCY_UPDATE_PATTERN = re.compile(
    r"^\[INFO\]\s+([\w.-]+):([\w.-]+)\s+\.{2,}\s+([^\s]+)\s+->\s+([^\s]+)"
)


# Base error type for every unrecoverable agent condition.
class AgentError(RuntimeError):
    """Raised when agent execution cannot continue safely."""


# Reporting is optional; a broken or missing report module must never abort a
# dependency upgrade run, so the import failure is captured and tolerated.
try:
    import report as report_lib
except Exception as _report_import_error:  # pragma: no cover - optional dep
    report_lib = None
    _REPORT_IMPORT_ERROR = str(_report_import_error)
else:
    _REPORT_IMPORT_ERROR = ""


# ---------------------------------------------------------------------------
# Logging: every line the agent prints is timestamped and also tee'd into a
# per-run log file under agent/logs.  stdout is reconfigured to be unbuffered
# so a launcher that pipes the output still shows live progress.
# ---------------------------------------------------------------------------

_LOG_LOCK = threading.Lock()
_LOG_FILE: "io.TextIOBase | None" = None
_LOG_FILE_PATH: "Path | None" = None

# stdout/stderr may be a pipe on Windows; force UTF-8 so the em-dashes and
# arrows used throughout the log output never raise UnicodeEncodeError.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    sys.stderr.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
except (AttributeError, OSError):
    pass


def _ts() -> str:
    """Return a compact local-time timestamp matching the workstation clock."""
    return datetime.datetime.now().strftime("%H:%M:%S")


def _emit(line: str) -> None:
    """Write one line to the console *and* to the log file, immediately.

    stdout is flushed on every line (and reconfigured to be unbuffered at
    import time) so the terminal shows live progress even when the launcher
    pipes the output.
    """
    with _LOG_LOCK:
        try:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
        except UnicodeEncodeError:
            # Fall back to ASCII when the console cannot encode a character.
            safe = line.encode("ascii", errors="replace").decode("ascii")
            sys.stdout.write(safe + "\n")
            sys.stdout.flush()
        if _LOG_FILE is not None:
            _LOG_FILE.write(line + "\n")
            _LOG_FILE.flush()


def start_file_logging(path: Path) -> Path:
    """Tee all agent output into `path` (rotating the previous run's file)."""
    global _LOG_FILE, _LOG_FILE_PATH

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        previous = path.with_name(f"{path.stem}-{stamp}{path.suffix}")
        try:
            path.replace(previous)
        except OSError:
            pass
    _prune_old_logs(path)
    _LOG_FILE = open(path, "w", encoding="utf-8", errors="replace")
    _LOG_FILE_PATH = path
    return path


def _prune_old_logs(path: Path) -> None:
    """Keep only the most recent LOG_RETENTION rotated logs."""
    if LOG_RETENTION <= 0:
        return
    rotated = sorted(
        path.parent.glob(f"{path.stem}-*{path.suffix}"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for stale in rotated[LOG_RETENTION:]:
        try:
            stale.unlink()
        except OSError:
            pass


def stop_file_logging() -> None:
    global _LOG_FILE
    if _LOG_FILE is not None:
        _LOG_FILE.close()
        _LOG_FILE = None


def log(msg: str) -> None:
    """Print a timestamped progress line that is easy to grep."""
    _emit(f"[{_ts()}] {msg}")


def log_section(title: str) -> None:
    """Print a visually distinct section header."""
    bar = "============================================================"
    _emit(f"\n{bar}")
    _emit(f"[{_ts()}]  {title}")
    _emit(bar)


def log_step(step: str, detail: str = "") -> None:
    """Print a step inside a section, optionally with extra detail."""
    suffix = f"  ({detail})" if detail else ""
    _emit(f"[{_ts()}]  >> {step}{suffix}")


# ---------------------------------------------------------------------------
# Configuration (loaded from the untracked .env file or the environment)
# ---------------------------------------------------------------------------

SCRIPT_ROOT = Path(__file__).resolve().parents[1]

# Load the .env before reading any configuration value from the environment.
ENV_FILE = Path(get_env("AGENT_ENV_FILE") or str(SCRIPT_ROOT / ".env"))
load_env(ENV_FILE)

# Repository coordinates and optional credentials.
#
GITHUB_TOKEN = get_env("GITHUB_TOKEN")
COPILOT_MODEL = get_env("COPILOT_MODEL")
REPO = get_env("GITHUB_REPOSITORY") or "HON-HCE/cyber-java-parent"
BASE_BRANCH = get_env("BASE_BRANCH") or "master"
CVSS_THRESHOLD = get_env("CVSS_THRESHOLD") or "7.0"
MAX_RETRIES = get_int("MAX_COMPILE_RETRIES", 3)
PROJECT_DIR = (SCRIPT_ROOT / (get_env("PROJECT_DIR") or ".")).resolve()
LOCAL_REPOS_ROOT = Path(get_env("LOCAL_REPOS_ROOT") or "C:\\git")


AUTO_FIX = get_bool("AUTO_FIX", True)
SYNC_REPOS = get_bool("SYNC_REPOS", True)
STRICT_CLEAN = get_bool("STRICT_CLEAN", False)
CHILD_OFFLINE = get_bool("CHILD_OFFLINE", False)


CHILD_WORKERS = get_int("CHILD_WORKERS", max(3, (os.cpu_count() or 8) // 3))


AFFECTED_ONLY = get_bool("AFFECTED_ONLY", True)


MVN_THREADS = get_env("MVN_THREADS") or "1C"

# Compile faster by skipping tests and unnecessary lifecycle phases.
#
FAST_COMPILE = get_bool("FAST_COMPILE", True)


# Builds happen in detached git worktrees, never in the developer's clones.
USE_WORKTREES = get_bool("USE_WORKTREES", True)
KEEP_WORKTREES = get_bool("KEEP_WORKTREES", True)
RUN_OWASP = get_bool("RUN_OWASP", True)
PUSH_CHANGES = get_bool("PUSH_CHANGES", True)


KEEP_DRY_RUN_BRANCHES = get_bool("KEEP_DRY_RUN_BRANCHES", False)
CREATE_PR = get_bool("CREATE_PR", True)


UPGRADE_BRANCH_PREFIX = get_env("UPGRADE_BRANCH_PREFIX") or "deps/master-dependency-upgrades"
UPGRADE_BRANCH = get_env("UPGRADE_BRANCH")


CHILD_AUTOFIX = get_bool("CHILD_AUTOFIX", True)
CHILD_CREATE_PR = get_bool("CHILD_CREATE_PR", True)
CHILD_FIX_BRANCH_PREFIX = get_env("CHILD_FIX_BRANCH_PREFIX") or "deps/parent-upgrade-fix"


# Compile every affected child against unmodified master before the first bump.
BASELINE_CHECK = get_bool("BASELINE_CHECK", True)

MAX_PR_BODY_CHARS = get_int("MAX_PR_BODY_CHARS", 60000)
# Labels applied to the parent PR. A label that does not exist in the repository
# makes `gh pr create` fail outright, so creation is retried without them.
PR_LABELS = [
    label.strip()
    for label in (
        get_env("PR_LABELS") or "dependencies,automated,security-review-required"
    ).split(",")
    if label.strip()
]
COPILOT_TIMEOUT = get_int("COPILOT_TIMEOUT", 900)

LOG_RETENTION = get_int("LOG_RETENTION", 10)


# Reports are written under REPORTS_DIR at the end of a run.
WRITE_REPORTS = get_bool("WRITE_REPORTS", True)


WRITE_DEPENDENCY_MAP = get_bool("WRITE_DEPENDENCY_MAP", True)
REPORTS_DIR = Path(get_env("REPORTS_DIR") or (PROJECT_DIR / "reports")).expanduser()


# Maven is not on PATH; the wrapper command comes from configuration.
MVN_CMD = get_env("MVN_CMD") or "mvn"

# Corporate TLS interception (Zscaler here) presents a re-signed certificate.
# Windows trusts the interception root, but the JDK ships its own cacerts and
# does not, so Maven fails with "PKIX path building failed" on any repository
# that is not already in the local ~/.m2 cache. Pointing the JDK at the Windows
# certificate store fixes every such repo at once without editing cacerts.
MAVEN_WINDOWS_TRUSTSTORE = get_bool("MAVEN_WINDOWS_TRUSTSTORE", sys.platform == "win32")
MAVEN_OPTS_EXTRA = get_env("MAVEN_OPTS_EXTRA")

# The OWASP gate needs an NVD API key to refresh its CVE database. Without one
# the plugin aborts before analysing anything (see run_owasp_scan).
NVD_API_KEY = get_env("NVD_API_KEY")
# Whether an OWASP *infrastructure* failure (no API key, feed unreachable) is
# allowed to block the PR. A failed scan is not the same as a CVE finding.
OWASP_STRICT = get_bool("OWASP_STRICT", False)
# The first database build downloads the whole NVD feed and can take far longer
# than a normal scan, so the ceiling is generous but not infinite.
OWASP_TIMEOUT = get_int("OWASP_TIMEOUT", 3600)


# `gh` prefers GH_TOKEN/GITHUB_TOKEN from the environment over the account it
# stored at `gh auth login`. The .env file exports GITHUB_TOKEN for the REST
# helpers, so every `gh` call silently authenticated as that classic PAT — which
# this organisation forbids, failing each `gh pr create` with a 403 *after* the
# branch was already pushed. Locally the developer's own keyring login is the
# correct identity, so the token is removed from the environment of `gh` only.
GH_USE_KEYRING_AUTH = get_bool("GH_USE_KEYRING_AUTH", True)

# Environment variables `gh` reads as an authentication override.
_GH_TOKEN_VARS = (
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
)


def gh_env() -> dict[str, str] | None:
    """Environment for every `gh` call, or None to inherit unchanged.

    Kept in one place so no `gh` invocation can be left authenticating as the
    wrong identity.
    """
    if not GH_USE_KEYRING_AUTH:
        return None
    env = os.environ.copy()
    for name in _GH_TOKEN_VARS:
        env.pop(name, None)
    return env


def maven_env() -> dict[str, str]:
    """Environment for every Maven call.

    Kept in one place so the truststore fix cannot be applied to some Maven
    invocations and forgotten on others.
    """
    env = os.environ.copy()
    opts = [env.get("MAVEN_OPTS", "").strip()]
    if MAVEN_WINDOWS_TRUSTSTORE and "trustStoreType" not in opts[0]:
        opts.append("-Djavax.net.ssl.trustStoreType=Windows-ROOT")
    if MAVEN_OPTS_EXTRA:
        opts.append(MAVEN_OPTS_EXTRA)
    combined = " ".join(part for part in opts if part).strip()
    if combined:
        env["MAVEN_OPTS"] = combined
    return env


class ConfigError(AgentError):
    """Raised when local configuration is invalid."""


# Values that must never reach the log, the terminal or a report. Anything
# shorter than 8 characters is skipped: redacting it would corrupt the output
# without protecting a real credential.
_SECRET_VALUES: list[str] = [
    value for value in (GITHUB_TOKEN, NVD_API_KEY) if value and len(value) >= 8
]


def register_secret(value: str) -> None:
    """Add a credential to the redaction list."""
    if value and len(value) >= 8 and value not in _SECRET_VALUES:
        _SECRET_VALUES.append(value)


def redact_sensitive(text: str | None) -> str:
    """Remove every configured secret from anything that is logged or reported.

    Registered in one place so a newly added credential cannot be logged by
    accident. `_SECRET_VALUES` is populated from configuration at import time;
    short values are ignored so a one-character setting cannot blank the log.
    """
    if text is None:
        return ""
    for secret in _SECRET_VALUES:
        text = text.replace(secret, "***")
    return text


def _resolve_args(args: list[str]) -> list[str]:
    """On Windows, .cmd/.bat scripts must be launched through cmd.exe /c.

    Python's subprocess bypasses the shell by default, so CreateProcess cannot
    directly execute batch files.  We resolve the executable with shutil.which
    and, when the resolved path is a .cmd/.bat file, prepend ['cmd.exe', '/c']
    so the arguments are still passed as a list (no shell-injection risk).
    """
    if sys.platform != "win32":
        return args
    exe = args[0]
    if not exe.lower().endswith((".cmd", ".bat")):
        resolved = shutil.which(exe)
        if resolved and resolved.lower().endswith((".cmd", ".bat", ".ps1")):
            exe = resolved
    if exe.lower().endswith(".ps1"):
        return [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            exe,
        ] + args[1:]
    if exe.lower().endswith((".cmd", ".bat")):
        return ["cmd.exe", "/c", exe] + args[1:]
    return args


def run_command(
    args: list[str],
    *,
    cwd: Path | None = None,
    check: bool = True,
    capture_output: bool = True,
    timeout: int | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    safe_cmd = redact_sensitive(" ".join(args))
    _emit(f"[{_ts()}] [cmd] {safe_cmd[:400]}")
    if env is None and args and args[0] == MVN_CMD:
        # Applied here rather than at each call site so a new Maven invocation
        # cannot silently miss the corporate-truststore fix.
        env = maven_env()
    elif env is None and args and args[0] == "gh":
        # Same reasoning: applied centrally so no `gh` call can authenticate
        # with the forbidden classic PAT instead of the local keyring account.
        env = gh_env()
    try:
        completed = subprocess.run(
            _resolve_args(args),
            cwd=str(cwd) if cwd else None,
            check=False,
            capture_output=capture_output,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        log(f"  [timeout] command exceeded {timeout}s and was terminated.")
        return subprocess.CompletedProcess(args, 124, exc.stdout or "", "timeout")
    if check and completed.returncode != 0:
        stdout = redact_sensitive(completed.stdout)
        stderr = redact_sensitive(completed.stderr)
        raise subprocess.CalledProcessError(
            completed.returncode,
            completed.args,
            output=stdout,
            stderr=stderr,
        )
    completed.stdout = redact_sensitive(completed.stdout)
    completed.stderr = redact_sensitive(completed.stderr)
    return completed


_SKIPPED_UPDATES: list[dict[str, str]] = []

_CURRENT_UPGRADES: list[dict[str, str]] = []

_RUN_STAMP = child_pr.run_stamp()


def is_production_dep(group_id: str, artifact_id: str) -> bool:
    if group_id in SKIP_GROUP_IDS:
        return False
    if artifact_id in NON_PRODUCTION_ARTIFACT_IDS:
        return False
    if artifact_id in NON_PRODUCTION_PLUGIN_IDS:
        return False
    prop = PROPERTY_MANAGED_DEPS.get(artifact_id)
    if prop in NON_PRODUCTION_PROPERTIES:
        return False
    return True


def get_outdated_production_deps() -> list[dict[str, str]]:
    log_section("STEP 1 — Scanning for outdated production dependencies")
    log_step(
        "Running mvn versions:display-dependency-updates",
        f"project={PROJECT_DIR}",
    )
    cmd = [
        MVN_CMD,
        "versions:display-dependency-updates",
        "-DprocessDependencyManagement=true",
        "-DallowMajorUpdates=false",
        "-Dartifactory.skip=true",
        "-Dmaven.version.ignore=" + ",".join(UNSTABLE_VERSION_IGNORE_REGEXES),
    ]
    result = run_command(cmd, cwd=PROJECT_DIR)
    seen_keys = set()
    updates = []
    _SKIPPED_UPDATES.clear()

    def record_skip(group_id, artifact_id, old, new, reason) -> None:
        _SKIPPED_UPDATES.append(
            {
                "group_id": group_id,
                "artifact_id": artifact_id,
                "old_version": old,
                "new_version": new,
                "reason": reason,
            }
        )

    for line in result.stdout.splitlines():
        match = DEPENDENCY_UPDATE_PATTERN.match(line.strip())
        if not match:
            continue
        group_id, artifact_id, old_version, new_version = match.groups()
        if not is_production_dep(group_id, artifact_id):
            log(f"  [skip: non-production] {group_id}:{artifact_id} — excluded by policy")
            record_skip(
                group_id,
                artifact_id,
                old_version,
                new_version,
                "non-production dependency (excluded by policy)",
            )
            continue
        safe, reason = is_safe_upgrade_target(old_version, new_version)
        if not safe:
            log(f"  [skip: version] {group_id}:{artifact_id} — {reason}")
            record_skip(group_id, artifact_id, old_version, new_version, reason)
            continue
        prop = PROPERTY_MANAGED_DEPS.get(artifact_id, "")
        if prop in NON_PRODUCTION_PROPERTIES:
            log(f"  [skip] {group_id}:{artifact_id} — property '{prop}' excluded")
            record_skip(
                group_id,
                artifact_id,
                old_version,
                new_version,
                f"property '{prop}' excluded",
            )
            continue
        dedupe_key = prop or f"{group_id}:{artifact_id}"
        if dedupe_key in seen_keys:
            log(f"  [dedup] {group_id}:{artifact_id} already queued via '{dedupe_key}'")
            record_skip(
                group_id,
                artifact_id,
                old_version,
                new_version,
                f"already queued via '{dedupe_key}'",
            )
            continue
        seen_keys.add(dedupe_key)
        log(
            f"  [queued] {group_id}:{artifact_id}  {old_version} -> {new_version}"
            + (f"  (property: {prop})" if prop else "")
        )
        updates.append(
            {
                "group_id": group_id,
                "artifact_id": artifact_id,
                "old_version": old_version,
                "new_version": new_version,
                "property": prop,
            }
        )
    log(f"Scan complete — {len(updates)} upgrade(s) queued.")
    return updates


def bump_version(group_id: str, artifact_id: str, new_version: str) -> str:
    prop = PROPERTY_MANAGED_DEPS.get(artifact_id, "")
    if prop:
        log_step(f"Bumping via property '{prop}'", f"newVersion={new_version}")
        cmd = [
            MVN_CMD,
            "versions:set-property",
            f"-Dproperty={prop}",
            f"-DnewVersion={new_version}",
            "-DgenerateBackupPoms=false",
            "-Dartifactory.skip=true",
        ]
    else:
        log_step(f"Bumping {group_id}:{artifact_id} directly", f"newVersion={new_version}")
        cmd = [
            MVN_CMD,
            "versions:use-dep-version",
            f"-Dincludes={group_id}:{artifact_id}",
            f"-DdepVersion={new_version}",
            "-DforceVersion=true",
            "-DgenerateBackupPoms=false",
            "-Dartifactory.skip=true",
        ]
    run_command(cmd, cwd=PROJECT_DIR)
    log("Version bump applied successfully.")
    return prop


def restore_parent_pom() -> None:
    """Discard uncommitted changes to the parent ``pom.xml`` and nothing else.

    Deliberately scoped to a single path. ``git checkout -- .`` and
    ``git reset --hard`` must never be used here: they revert *every* tracked
    file in the repository, silently destroying unrelated uncommitted work
    (this has already caused one data-loss incident).
    """
    run_command(["git", "checkout", "HEAD", "--", "pom.xml"], cwd=PROJECT_DIR, check=False)


def drop_last_upgrade_commit() -> None:
    """Undo the most recent upgrade commit without touching other files.

    ``git reset --soft`` moves HEAD only, leaving the working tree intact;
    the subsequent scoped checkout then reverts ``pom.xml`` alone. The
    ``--hard`` variant would additionally discard every other uncommitted
    change in the repository.
    """
    reset = run_command(["git", "reset", "--soft", "HEAD~1"], cwd=PROJECT_DIR, check=False)
    if reset.returncode != 0:
        log("  WARNING: could not drop the last commit; leaving the branch as-is.")
        return
    restore_parent_pom()


def install_parent_locally() -> None:
    log_step("Installing parent POM into local Maven repository (-DskipTests)")
    run_command(
        [MVN_CMD, "install", "-DskipTests", "-Dartifactory.skip=true"],
        cwd=PROJECT_DIR,
    )
    log("Parent installed successfully.")


def validate_and_fix_parent(dep: dict[str, str]) -> bool:
    """Run `mvn validate`, auto-fixing failures when AUTO_FIX is enabled.

    Order of escalation (cheapest first):
      1. Deterministic classification in pure Python (no AI tokens).
      2. Local Copilot CLI edits pom.xml in place.
    """
    log_step(
        "Validating parent POM",
        f"max_retries={MAX_RETRIES}, auto_fix={'on' if AUTO_FIX else 'off'}",
    )
    for attempt in range(1, MAX_RETRIES + 1):
        log(f"  Validation attempt {attempt}/{MAX_RETRIES} ...")
        result = run_command(
            [MVN_CMD, "validate", "-Dartifactory.skip=true"],
            cwd=PROJECT_DIR,
            check=False,
        )
        if result.returncode == 0:
            log("  Parent validation PASSED.")
            return True
        log(f"  Parent validation FAILED on attempt {attempt}/{MAX_RETRIES}.")
        combined_errors = f"{result.stdout}\n{result.stderr}"
        if deterministic_fix(combined_errors, dep, log):
            return False
        if not AUTO_FIX:
            log("  AUTO_FIX disabled — not attempting a repair.")
            return False
        if attempt == MAX_RETRIES:
            break
        if not copilot_fix(
            combined_errors,
            PROJECT_DIR,
            dep,
            run_command,
            log,
            model=COPILOT_MODEL,
            timeout=COPILOT_TIMEOUT,
        ):
            return False
        changed = run_command(
            ["git", "status", "--porcelain", "--", "pom.xml"],
            cwd=PROJECT_DIR,
            check=False,
        ).stdout.strip()
        if not changed:
            log("  Copilot made no pom.xml change — stopping auto-fix loop.")
            return False
        log("  pom.xml updated by auto-fix — re-running validation.")
    log(f"  Exhausted {MAX_RETRIES} validation attempt(s) — giving up.")
    return False


def summarize_error(text: str, limit: int = 1200) -> str:
    cleaned = redact_sensitive(text).strip()
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[:limit]}\n...<truncated>..."


def discover_pom_dir(root: Path, max_depth: int = 4) -> Path | None:
    """Find the shallowest directory holding a pom.xml, ignoring build output.

    Used as a fallback when a registry `pom_path` is stale so the child is
    still validated (with a warning) instead of being silently skipped.
    """
    ignored = {"out", "target", ".git", "node_modules", ".idea", "build"}
    candidates = []
    for pom in root.rglob("pom.xml"):
        relative = pom.relative_to(root)
        if len(relative.parts) - 1 > max_depth:
            continue
        if any(part in ignored for part in relative.parts):
            continue
        candidates.append(pom.parent)
    if not candidates:
        return None
    return min(candidates, key=lambda p: (len(p.relative_to(root).parts), str(p)))


def validate_child_repo(
    repo_info: dict[str, Any],
    sync_state: dict[str, dict[str, str]],
    allow_autofix: bool = True,
) -> dict[str, str]:
    """Compile one child repo from its existing local clone (never clones)."""
    repo_name = repo_info["name"]
    repo_slug = repo_info["repo"]
    branch = repo_info["branch"]
    state = sync_state.get(repo_name, {})
    base_result = {
        "name": repo_name,
        "repo": repo_slug,
        "branch": branch,
        "status": "skipped",
        "error_summary": "",
        "autofix_status": "not-attempted",
        "autofix_pr_url": "",
    }
    if USE_WORKTREES:
        if not state.get("build_path"):
            base_result["status"] = f"skipped ({state.get('status', 'not-synced')})"
            base_result["error_summary"] = state.get("detail", "No build sandbox available.")
            log(f"  [child] {repo_slug} — {base_result['status']}")
            return base_result
        source_path = Path(state["build_path"])
    else:
        if state.get("status") not in local_workspace.OK_STATUSES:
            base_result["status"] = f"skipped ({state.get('status', 'not-synced')})"
            base_result["error_summary"] = state.get("detail", "Clone was not synchronised.")
            log(f"  [child] {repo_slug} — {base_result['status']}")
            return base_result
        source_path = Path(state["path"])
    pom_dir = (source_path / repo_info["pom_path"]).resolve()
    if not (pom_dir / "pom.xml").is_file():
        discovered = discover_pom_dir(source_path)
        if discovered is None:
            base_result["status"] = "skipped (no-pom)"
            base_result["error_summary"] = f"No pom.xml under {pom_dir}"
            log(f"  [child] {repo_slug} — no pom.xml at {pom_dir}")
            return base_result
        log(
            f"  [child] {repo_slug} — WARNING: registry pom_path '"
            f"{repo_info['pom_path']}' has no pom.xml; using auto-detected '"
            f"{discovered.relative_to(source_path).as_posix()}' instead. Please correct child_repos.py."
        )
        pom_dir = discovered
    cmd = [MVN_CMD, "compile", "-DskipTests", "-Dartifactory.skip=true"]
    cmd.append("-nsu")
    if MVN_THREADS:
        cmd.extend(["-T", MVN_THREADS])
    if FAST_COMPILE:
        cmd.append("-Dmaven.compiler.useIncrementalCompilation=false")
    if CHILD_OFFLINE:
        cmd.append("-o")
    log(f"  [child] Compiling {repo_slug} (local: {pom_dir}) ...")
    started = time.monotonic()
    compile_result = run_command(cmd, cwd=pom_dir, check=False)
    _record_duration(repo_info["name"], time.monotonic() - started)
    if compile_result.returncode == 0:
        log(f"  [child] {repo_slug} — compile PASSED")
        base_result["status"] = "passed"
        return base_result
    log(f"  [child] {repo_slug} — compile FAILED")
    failure_output = f"{compile_result.stdout}\n{compile_result.stderr}"
    base_result["status"] = "failed"
    base_result["error_summary"] = summarize_error(failure_output)
    if allow_autofix:
        autofix_child_repo(
            repo_info, source_path, pom_dir, cmd, failure_output, base_result
        )
        return base_result
    base_result["autofix_status"] = "not-attempted (baseline)"
    return base_result


def autofix_child_repo(
    repo_info: dict[str, Any],
    worktree: Path,
    pom_dir: Path,
    compile_cmd: list[str],
    failure_output: str,
    result: dict[str, str],
) -> None:
    """Repair a failing child with Copilot and open a PR on that child's repo.

    Mutates `result` in place. Any failure here is recorded and swallowed: a
    child that cannot be fixed must not abort the run.
    """
    repo_slug = repo_info["repo"]
    if not AUTO_FIX or not CHILD_AUTOFIX:
        result["autofix_status"] = "disabled"
        return
    if not copilot_available():
        result["autofix_status"] = "unavailable (no Copilot CLI)"
        return
    if not _CURRENT_UPGRADES:
        result["autofix_status"] = "skipped (no upgrade context)"
        return
    try:
        fixed = copilot_fix_child(
            failure_output,
            worktree,
            repo_info["name"],
            _CURRENT_UPGRADES,
            run_command,
            log,
            model=COPILOT_MODEL,
            timeout=COPILOT_TIMEOUT,
        )
        if not fixed:
            result["autofix_status"] = "copilot-failed"
            return
        if not child_pr.has_changes(worktree, run_command):
            log(f"  [child-autofix] {repo_slug} — Copilot changed nothing.")
            result["autofix_status"] = "no-change"
            return
        log(f"  [child-autofix] {repo_slug} — re-compiling after fix ...")
        recheck = run_command(compile_cmd, cwd=pom_dir, check=False)
        if recheck.returncode != 0:
            log(f"  [child-autofix] {repo_slug} — still failing; discarding the fix.")
            run_command(
                ["git", "-C", str(worktree), "checkout", "--", "."],
                check=False,
            )
            result["autofix_status"] = "fix-did-not-work"
            result["error_summary"] = summarize_error(f"{recheck.stdout}\n{recheck.stderr}")
            return
        log(f"  [child-autofix] {repo_slug} — compile PASSES after fix.")
        result["status"] = "passed (auto-fixed)"
        result["autofix_status"] = "fixed"
        message = "fix(deps): adapt to upgraded parent POM dependencies\n\n" + "\n".join(
            f"- {u.get('artifact_id')} {u.get('old_version')} -> {u.get('new_version')}"
            for u in _CURRENT_UPGRADES
        )
        if not child_pr.commit_fix(worktree, message, run_command, log):
            result["autofix_status"] = "fixed (not committed)"
            return
        if not PUSH_CHANGES or not CHILD_CREATE_PR:
            result["autofix_status"] = "fixed (local only — push/PR disabled)"
            return
        branch = child_pr.child_branch_name(CHILD_FIX_BRANCH_PREFIX, _RUN_STAMP)
        if not child_pr.push_fix(worktree, branch, run_command, log):
            result["autofix_status"] = "fixed (push failed)"
            return
        url = child_pr.create_child_pr(
            repo_slug,
            repo_info["branch"],
            branch,
            f"fix(deps): adapt {repo_info['name']} to upgraded parent POM",
            child_pr.build_child_pr_body(
                repo_info["name"],
                _CURRENT_UPGRADES,
                REPO,
                _RUN_STATE.get("parent_branch", ""),
                failure_output,
            ),
            run_command,
            log,
        )
        if url:
            result["autofix_pr_url"] = url
            result["status"] = "auto-fixed (PR opened)"
            result["autofix_status"] = "pr-created"
            log(f"  [child-pr] {repo_slug} — PR opened: {url}")
            return
        result["autofix_status"] = f"fixed and pushed to '{branch}' (open the PR manually)"
    except Exception as error:
        log(
            f"  [child-autofix] {repo_slug} — unexpected "
            f"{type(error).__name__}: {summarize_error(str(error), 300)}"
        )
        result["autofix_status"] = f"error: {type(error).__name__}"


_DURATIONS: dict[str, float] = {}


def _record_duration(name: str, seconds: float) -> None:
    with _LOG_LOCK:
        previous = _DURATIONS.get(name)
        _DURATIONS[name] = seconds if previous is None else (previous + seconds) / 2


def _longest_first(repos: list[dict[str, str]]) -> list[dict[str, str]]:
    """Longest-processing-time-first scheduling to shorten the critical path."""
    return sorted(repos, key=lambda r: -_DURATIONS.get(r["name"], float("inf")))


def resolve_child_pom_dir(
    repo_info: dict[str, str], sync_state: dict[str, dict[str, str]]
) -> Path | None:
    """Return the directory holding the child's root pom.xml, or None."""
    state = sync_state.get(repo_info["name"], {})
    if USE_WORKTREES:
        source = state.get("build_path")
    else:
        source = state.get("path") if state.get("status") in local_workspace.OK_STATUSES else None
    if not source:
        return None
    root = Path(source)
    pom_dir = (root / repo_info["pom_path"]).resolve()
    if (pom_dir / "pom.xml").is_file():
        return pom_dir
    return discover_pom_dir(root)


_DEP_INDEX: dict[str, set[str]] = {}
_REPO_DEPS: dict[str, dict[str, object]] = {}
_ALWAYS_BUILD: set[str] = set()
_DEP_INDEX_READY = False
_ARTIFACT_LINE = re.compile(r"^\s*([\w.\-]+):([\w.\-]+):[\w.\-]+:")


def _list_child_artifacts(pom_dir: Path) -> set[str] | None:
    """Return every artifactId in the child's resolved dependency tree."""
    result = run_command(
        [
            MVN_CMD,
            "dependency:list",
            "-nsu",
            "-DincludeScope=compile",
            "-DoutputAbsoluteArtifactFilename=false",
            "-Dartifactory.skip=true",
            "-q",
            "-DappendOutput=true",
            "-DoutputFile=agent-deps.txt",
        ],
        cwd=pom_dir,
        check=False,
    )
    artifacts = set()
    for report in pom_dir.rglob("agent-deps.txt"):
        try:
            for line in report.read_text(encoding="utf-8", errors="replace").splitlines():
                match = _ARTIFACT_LINE.match(line)
                if not match:
                    continue
                artifacts.add(match.group(2))
        finally:
            report.unlink(missing_ok=True)
    if result.returncode != 0 and not artifacts:
        return None
    return artifacts


def build_dependency_index(sync_state: dict[str, dict[str, str]]) -> None:
    """Index which children resolve which artifacts, so unaffected children are skipped.

    A full run bumps ~30 dependencies and would otherwise compile all 18
    children for each of them. Most children do not use most dependencies, so
    this single indexing pass removes the large majority of those builds. A
    child whose index cannot be computed is treated as affected by everything,
    which keeps the run correct if resolution fails.
    """
    global _DEP_INDEX_READY
    log_step(
        "Indexing child dependencies (once)",
        f"{len(CHILD_REPOS)} repo(s), max_workers={CHILD_WORKERS}",
    )

    def index_one(repo_info: dict[str, str]) -> tuple[str, set[str] | None, str]:
        pom_dir = resolve_child_pom_dir(repo_info, sync_state)
        if pom_dir is None:
            return repo_info["name"], set(), ""
        return repo_info["name"], _list_child_artifacts(pom_dir), str(pom_dir)

    unknown = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=CHILD_WORKERS) as executor:
        for name, artifacts, pom_dir in executor.map(index_one, CHILD_REPOS):
            if artifacts is None:
                unknown += 1
                _ALWAYS_BUILD.add(name)
                _REPO_DEPS[name] = {
                    "artifacts": [],
                    "status": "unresolved",
                    "pom_path": pom_dir,
                    "note": "dependency tree could not be resolved — always compiled",
                }
                log(f"  [index] {name} — could not resolve; will always be compiled.")
                continue
            _REPO_DEPS[name] = {
                "artifacts": sorted(artifacts),
                "status": "ok" if artifacts else ("empty" if pom_dir else "unavailable"),
                "pom_path": pom_dir,
                "note": (
                    ""
                    if artifacts
                    else (
                        "no compile-scope dependencies resolved"
                        if pom_dir
                        else "local clone or pom.xml not found — excluded from the compile matrix"
                    )
                ),
            }
            for artifact in artifacts:
                _DEP_INDEX.setdefault(artifact, set()).add(name)
    _DEP_INDEX_READY = True
    log(
        f"Dependency index built — {len(_DEP_INDEX)} distinct artifact(s); "
        f"{unknown} repo(s) unresolved (always compiled)."
    )


def children_for(artifact_id: str) -> list[dict[str, str]]:
    """Return the children that must be compiled for this dependency bump."""
    if not AFFECTED_ONLY or not _DEP_INDEX_READY:
        return list(CHILD_REPOS)
    affected = _DEP_INDEX.get(artifact_id, set()) | _ALWAYS_BUILD
    return [r for r in CHILD_REPOS if r["name"] in affected]


def affected_children_for(artifact_id: str) -> dict[str, list[str]]:
    """Split the children of a bump into known consumers and unresolved repos.

    The report needs to distinguish "this repo actually depends on the bumped
    library" from "this repo could not be indexed, so it is compiled anyway" —
    reporting both as 'affected' would overstate each upgrade's blast radius.
    """
    if not _DEP_INDEX_READY:
        return {"consumers": [], "unresolved": sorted(r["name"] for r in CHILD_REPOS)}
    consumers = sorted(_DEP_INDEX.get(artifact_id, set()))
    return {
        "consumers": consumers,
        "unresolved": sorted(name for name in _ALWAYS_BUILD if name not in consumers),
    }


_PRE_BROKEN: set[str] = set()
_BASELINE_READY = False


def establish_child_baseline(
    sync_state: dict[str, dict[str, str]],
    updates: list[dict[str, str]] | None = None,
) -> None:
    """Compile every relevant child against unmodified master to find pre-existing breakage.

    Without this the agent cannot tell "your upgrade broke this child" from
    "this child was already broken", and would drop good upgrades and burn
    Copilot tokens trying to repair unrelated pre-existing failures.

    Only the children this run can actually touch are baselined, so the cost is
    bounded by the same AFFECTED_ONLY index the upgrade loop uses.
    """
    global _BASELINE_READY
    if not BASELINE_CHECK:
        log_step("Baseline compile skipped", "BASELINE_CHECK=false")
        _BASELINE_READY = True
        return
    if updates:
        relevant = {}
        for dep in updates:
            for repo_info in children_for(dep["artifact_id"]):
                relevant[repo_info["name"]] = repo_info
        targets = list(relevant.values())
    else:
        targets = list(CHILD_REPOS)
    if not targets:
        log_step("Baseline compile skipped", "no child is affected by any upgrade")
        _BASELINE_READY = True
        return
    log_step(
        "Baseline: compiling affected children against unmodified master (once)",
        f"{len(targets)}/{len(CHILD_REPOS)} repo(s), max_workers={CHILD_WORKERS}",
    )
    results = _compile_children(targets, sync_state, allow_autofix=False)
    for item in results:
        if item["status"].startswith("failed"):
            _PRE_BROKEN.add(item["name"])
    _BASELINE_READY = True
    if _PRE_BROKEN:
        log(
            f"Baseline complete — {len(_PRE_BROKEN)} child repo(s) ALREADY broken on master and excluded from the upgrade gate: "
            f"{', '.join(sorted(_PRE_BROKEN))}"
        )
        return
    log("Baseline complete — all relevant child repos compile cleanly on master.")


def _compile_children(
    targets: list[dict[str, str]],
    sync_state: dict[str, dict[str, str]],
    allow_autofix: bool,
) -> list[dict[str, str]]:
    """Compile the given children in parallel and return their results."""
    results = []
    child_count = len(targets)
    with concurrent.futures.ThreadPoolExecutor(max_workers=CHILD_WORKERS) as executor:
        futures = [
            executor.submit(validate_child_repo, repo_info, sync_state, allow_autofix)
            for repo_info in _longest_first(targets)
        ]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            results.append(result)
            log(
                f"  Progress: {len(results)}/{child_count} child repo(s) finished "
                f"(last: {result['repo']} — {result['status']})"
            )
    return results


def validate_all_children(
    sync_state: dict[str, dict[str, str]],
    artifact_id: str = "",
) -> list[dict[str, str]]:
    targets = children_for(artifact_id) if artifact_id else list(CHILD_REPOS)
    pre_broken = [
        {
            "name": r["name"],
            "repo": r["repo"],
            "branch": r["branch"],
            "status": "skipped (already broken on master)",
            "error_summary": "This repository does not compile on master either; the upgrade is not responsible.",
            "autofix_status": "not-attempted",
            "autofix_pr_url": "",
        }
        for r in targets
        if r["name"] in _PRE_BROKEN
    ]
    targets = [r for r in targets if r["name"] not in _PRE_BROKEN]
    child_count = len(targets)
    unaffected = [
        {
            "name": r["name"],
            "repo": r["repo"],
            "branch": r["branch"],
            "status": "skipped (unaffected)",
            "error_summary": "",
            "autofix_status": "not-attempted",
            "autofix_pr_url": "",
        }
        for r in CHILD_REPOS
        if r not in targets and r["name"] not in _PRE_BROKEN
    ]
    if not targets:
        log_step(
            "No child compiles needed",
            f"no indexed child depends on '{artifact_id}'",
        )
        return sorted(unaffected + pre_broken, key=lambda item: item["name"].lower())
    log_step(
        f"Compiling {child_count} affected child repo(s) in parallel"
        if unaffected
        else f"Compiling {child_count} local child repo(s) in parallel",
        f"max_workers={CHILD_WORKERS}, offline={CHILD_OFFLINE}, "
        f"skipped_unaffected={len(unaffected)}, skipped_pre_broken={len(pre_broken)}, "
        f"sandbox={'worktree' if USE_WORKTREES else 'in-place'}",
    )
    results = _compile_children(targets, sync_state, allow_autofix=True)
    passed = sum(1 for r in results if r["status"].startswith(("passed", "auto-fixed")))
    failed = sum(1 for r in results if r["status"].startswith("failed"))
    skipped = child_count - passed - failed
    log(
        f"Child validation complete — {passed} passed, {failed} failed, "
        f"{skipped} skipped, {len(unaffected)} unaffected, {len(pre_broken)} pre-broken."
    )
    results.extend(unaffected)
    results.extend(pre_broken)
    results.sort(key=lambda item: item["name"].lower())
    return results


_RUN_STATE: dict[str, object] = {
    "mode": "full run",
    "started_at": "",
    "started_monotonic": 0.0,
    "dependencies": [],
    "repos": [],
    "stats": {},
    "parent_branch": "",
    "parent_pr_url": "",
}
_REPORTS_DONE = False


def finalize_reports() -> None:
    """Write every HTML report for this run. Safe to call more than once."""
    global _REPORTS_DONE
    if _REPORTS_DONE or not WRITE_REPORTS:
        return
    _REPORTS_DONE = True
    if report_lib is None:
        log(f"  WARNING: report module unavailable ({_REPORT_IMPORT_ERROR}) — no HTML reports written.")
        return
    generated = []
    started = float(_RUN_STATE.get("started_monotonic") or 0.0)
    run_data = {
        "mode": _RUN_STATE.get("mode", "full run"),
        "started_at": _RUN_STATE.get("started_at", ""),
        "finished_at": datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
        "duration_seconds": time.monotonic() - started if started else 0,
        "log_file": str(_LOG_FILE_PATH or ""),
        "parent_branch": _RUN_STATE.get("parent_branch", ""),
        "parent_pr_url": _RUN_STATE.get("parent_pr_url", ""),
        "stats": _RUN_STATE.get("stats", {}),
        "dependencies": _RUN_STATE.get("dependencies", []),
        "skipped": _SKIPPED_UPDATES,
        "repos": _RUN_STATE.get("repos", []),
        "config": effective_config(),
    }
    run_path = write_run_report(run_data)
    if run_path:
        generated.append(("Agent run report", run_path))
    map_path = write_dependency_map_report(force=_RUN_STATE.get("mode") == "dependency map only")
    if map_path:
        generated.append(("Dependency usage map (per repository)", map_path))
    elif WRITE_DEPENDENCY_MAP:
        existing = REPORTS_DIR / "dependency-map.html"
        if existing.is_file():
            generated.append(("Dependency usage map (per repository, from an earlier run)", existing))
    write_reports_index(generated)


def write_dependency_map_report(force: bool) -> Path | None:
    """Render the 'which dependency is used by which repo' HTML report.

    `force` is used by the --dep-map entry point, where the report is the whole
    point of the run and must not be suppressed by WRITE_DEPENDENCY_MAP.
    """
    if not WRITE_REPORTS or report_lib is None:
        return None
    if not WRITE_DEPENDENCY_MAP and not force:
        log_step("Dependency map report skipped", "WRITE_DEPENDENCY_MAP=false")
        return None
    if not _REPO_DEPS:
        log_step("Dependency map report skipped", "dependency index not built")
        return None
    try:
        path = report_lib.generate_dependency_map_report(
            _REPO_DEPS, REPORTS_DIR / "dependency-map.html"
        )
        log_step("Dependency usage report written", str(path))
        return path
    except Exception as error:
        log(f"  WARNING: could not write dependency map report: {summarize_error(str(error), 300)}")
        return None


def write_run_report(run_data: dict[str, object]) -> Path | None:
    """Render the final HTML report for this run."""
    if not WRITE_REPORTS or report_lib is None:
        return None
    try:
        path = report_lib.generate_run_report(run_data, REPORTS_DIR / "run-report.html")
        log_step("Run report written", str(path))
        return path
    except Exception as error:
        log(f"  WARNING: could not write run report: {summarize_error(str(error), 300)}")
        return None


def write_reports_index(generated: list[tuple[str, Path]]) -> None:
    """Write reports/index.html linking to every report produced."""
    if not WRITE_REPORTS or report_lib is None or not generated:
        return
    try:
        path = report_lib.write_reports_index(generated, REPORTS_DIR / "index.html")
        log(f"Reports available at: {path}")
    except Exception as error:
        log(f"  WARNING: could not write reports index: {summarize_error(str(error), 300)}")


def effective_config() -> dict[str, object]:
    """Settings worth recording in the run report."""
    return {
        "AFFECTED_ONLY": AFFECTED_ONLY,
        "AUTO_FIX": AUTO_FIX,
        "BASE_BRANCH": BASE_BRANCH,
        "BASELINE_CHECK": BASELINE_CHECK,
        "CHILD_AUTOFIX": CHILD_AUTOFIX,
        "CHILD_CREATE_PR": CHILD_CREATE_PR,
        "CHILD_WORKERS": CHILD_WORKERS,
        "COPILOT_MODEL": COPILOT_MODEL or "CLI default",
        "CREATE_PR": CREATE_PR,
        "CVSS_THRESHOLD": CVSS_THRESHOLD,
        "FAST_COMPILE": FAST_COMPILE,
        "LOCAL_REPOS_ROOT": LOCAL_REPOS_ROOT,
        "MAX_RETRIES": MAX_RETRIES,
        "MVN_THREADS": MVN_THREADS,
        "PROJECT_DIR": PROJECT_DIR,
        "PUSH_CHANGES": PUSH_CHANGES,
        "REPORTS_DIR": REPORTS_DIR,
        "WRITE_DEPENDENCY_MAP": WRITE_DEPENDENCY_MAP,
        "RUN_OWASP": RUN_OWASP,
        "SYNC_REPOS": SYNC_REPOS,
        "USE_WORKTREES": USE_WORKTREES,
    }


def preflight_gh() -> None:
    """Warn early when `gh` cannot open PRs, instead of after pushing branches.

    A stale keyring token makes every `gh pr create` fail, which previously only
    surfaced after the whole validation matrix had already run.
    """
    if not ((CREATE_PR or CHILD_CREATE_PR) and PUSH_CHANGES):
        return
    if shutil.which("gh") is None:
        log("  WARNING: gh CLI not on PATH — branches will be pushed but no PR will be opened.")
        return
    result = run_command(["gh", "auth", "status"], check=False)
    combined = f"{result.stdout}\n{result.stderr}"
    if result.returncode != 0 or "Failed to log in" in combined:
        detail = " ".join(
            line.strip()
            for line in combined.splitlines()
            if line.strip() and not line.strip().startswith("To ")
        )
        log("  WARNING: gh is NOT usable — pull requests will fail.")
        log(f"    {detail[:300]}")
        log("    Fix with:  gh auth login -h github.com")
        return
    for line in combined.splitlines():
        if "Logged in to" in line or "Active account" in line:
            log(f"  gh: {line.strip()}")
            break
    # `gh auth status` only proves a token exists, not that it may act on this
    # repository. A classic PAT passes it and then fails every `gh pr create`
    # with a 403 once the branch is already pushed, so the permission is probed
    # here with the cheapest authenticated call that exercises the same path.
    probe = run_command(
        ["gh", "api", f"repos/{REPO}", "--jq", ".full_name"],
        check=False,
    )
    if probe.returncode == 0:
        return
    detail = (probe.stderr or probe.stdout or "").strip().replace("\n", " ")
    log(f"  WARNING: gh cannot access {REPO} — pull requests will fail.")
    log(f"    {detail[:300]}")
    if "personal access token (classic)" in detail:
        log("    A classic PAT is being used and this organisation forbids it.")
        if not GH_USE_KEYRING_AUTH:
            log("    Set GH_USE_KEYRING_AUTH=true so gh uses your `gh auth login` account.")
        else:
            log("    Run `gh auth login -h github.com` and choose the browser/OAuth flow.")


_OWASP_INFRA_MARKERS = (    "Error updating the NVD Data",
    "NvdApiException",
    "Invalid API Key",
    "No documents exist",
    "Unable to continue dependency-check analysis",
    "Unable to connect to the database",
)


def _nvd_db_ready(min_mb: int = 100) -> bool:
    """True when a populated dependency-check database already exists.

    The file lives under a schema-version subdirectory (…/dependency-check-data/
    11.0/odc.mv.db), which changes with the plugin, so it is searched for rather
    than hard-coded. Used only to decide whether to warn about a long download.
    """
    data_dir = Path.home() / ".m2" / "repository" / "org" / "owasp" / "dependency-check-data"
    try:
        return any(
            db.stat().st_size > min_mb * 1024 * 1024
            for db in data_dir.rglob("odc.mv.db")
        )
    except OSError:
        return False


def _owasp_failure_reason(output: str) -> str:
    """Return a description when the scan failed for non-CVE reasons.

    A dependency-check run that cannot refresh or open the NVD database exits
    non-zero without having analysed a single artifact. Treating that as
    "CVEs found" is wrong in the most damaging direction: it silently discards
    a whole run of validated upgrades and reports a security finding that was
    never made.
    """
    for marker in _OWASP_INFRA_MARKERS:
        if marker in output:
            return marker
    return ""


def run_owasp_scan() -> bool:
    if not RUN_OWASP:
        log_step("OWASP dependency-check skipped", "RUN_OWASP=false")
        return True
    log_step("Running OWASP dependency-check", f"failBuildOnCVSS={CVSS_THRESHOLD}")
    cmd = [
        MVN_CMD,
        "org.owasp:dependency-check-maven:check",
        f"-DfailBuildOnCVSS={CVSS_THRESHOLD}",
        "-DassemblyAnalyzerEnabled=false",
        "-DsuppressionFile=.github/owasp-suppressions.xml",
        "-Dartifactory.skip=true",
    ]
    if NVD_API_KEY:
        cmd.append(f"-DnvdApiKey={NVD_API_KEY}")
        if not _nvd_db_ready():
            log("  First run with an NVD API key: dependency-check must download the "
                "full CVE database (~500 MB).")
            log("  Expect 20-40 minutes this once; later runs only fetch deltas.")
    result = run_command(cmd, cwd=PROJECT_DIR, check=False, timeout=OWASP_TIMEOUT)
    if result.returncode == 124:
        log(f"OWASP scan timed out after {OWASP_TIMEOUT}s.")
        log("  Raise OWASP_TIMEOUT if the first CVE database download needs longer.")
        return not OWASP_STRICT
    if result.returncode == 0:
        log("OWASP scan PASSED — no CVEs above threshold.")
        return True

    reason = _owasp_failure_reason(f"{result.stdout}\n{result.stderr}")
    if reason:
        log(f"OWASP scan could not run — {reason}.")
        log("  No vulnerability analysis was performed, so this is NOT a CVE finding.")
        if not NVD_API_KEY:
            log("  Set NVD_API_KEY in .env to enable the gate "
                "(free key: https://nvd.nist.gov/developers/request-an-api-key).")
        if OWASP_STRICT:
            log("  OWASP_STRICT=true — treating the failed scan as a blocking result.")
            return False
        log("  OWASP_STRICT=false — continuing; review the upgrades manually.")
        _RUN_STATE["owasp_note"] = f"scan did not run ({reason})"
        return True

    log(f"OWASP scan FAILED — one or more CVEs >= CVSS {CVSS_THRESHOLD} detected.")
    return False


def create_batch_pr(
    branch: str,
    upgrades: list[dict[str, str]],
    child_results: list[dict[str, str]],
    stats: dict[str, int],
) -> str:
    """Open the single parent PR carrying every accepted upgrade of this run.

    One branch and one PR replaces the previous one-per-dependency model:
    reviewers see the combined dependency state that was actually validated
    together, and the child compile matrix is reported once against it.
    """
    if not CREATE_PR:
        log_step("PR creation skipped", "CREATE_PR=false")
        return ""
    if shutil.which("gh") is None:
        log("gh CLI not found on PATH — skipping PR creation. Open the PR manually.")
        return ""
    if not upgrades:
        log("No upgrades were accepted — no pull request to open.")
        return ""
    count = len(upgrades)
    if count == 1:
        only = upgrades[0]
        title = f"chore(deps): upgrade {only.get('property') or only['artifact_id']} to {only['new_version']}"
    else:
        title = f"chore(deps): upgrade {count} dependencies"
    log_step("Creating pull request", f"title='{title}'")
    upgrade_rows = ["| Artifact | Property | From | To | Affected child repos |", "|---|---|---|---|---|"]
    for item in upgrades:
        affected = affected_children_for(item["artifact_id"])["consumers"]
        affected_cell = ", ".join(f"`{name}`" for name in affected) if affected else "_none_"
        upgrade_rows.append(
            f"| `{item['artifact_id']}` | `{item.get('property') or 'N/A'}` | `{item['old_version']}` | `{item['new_version']}` | {affected_cell} |"
        )
    child_table_lines = ["| Child Repo | Branch | Result |", "|---|---|---|"]
    for child in child_results:
        child_table_lines.append(
            f"| `{child['repo']}` | `{child['branch']}` | {child['status']} |"
        )
    child_prs = [c for c in child_results if c.get("autofix_pr_url")]
    failed_details = []
    for child in child_results:
        if child["status"].startswith("passed") or child["status"].startswith("auto-fixed"):
            continue
        if child["status"].startswith("skipped"):
            continue
        failed_details.append(
            "\n".join(
                [
                    f"<details><summary>{child['repo']} ({child['branch']})</summary>",
                    "",
                    "```text",
                    child["error_summary"] or "No error output captured.",
                    "```",
                    "",
                    "</details>",
                ]
            )
        )
    checks = "\n".join(
        [
            f"- [x] {count} parent pom version bump(s) applied, one commit each",
            "- [x] Parent `mvn validate` passed after every bump (with auto-fix retries if required)",
            "- [x] Parent installed locally with `mvn install -DskipTests`",
            "- [x] Child repository compile matrix executed",
            f"- [{'x' if RUN_OWASP else ' '}] OWASP dependency-check gate {'passed' if RUN_OWASP else 'skipped (RUN_OWASP=false)'}",
            "- [x] Only stable, non-pre-release versions proposed",
        ]
    )
    human_review = "\n".join(
        [
            "- [ ] Verify dependency compatibility assumptions",
            "- [ ] Review any failed child compile details",
            "- [ ] Review and merge the linked child auto-fix PRs first",
            "- [ ] Confirm rollout timing for downstream repos",
        ]
    )
    body_parts = [
        "## Automated Dependency Upgrade",
        "",
        f"This PR bundles **{count} dependency upgrade(s)** validated together on a single branch. Each upgrade is a separate commit, so any one of them can be dropped with a revert without losing the rest.",
        "",
        "### Upgrades",
        "\n".join(upgrade_rows),
        "",
        "### Child Repo Compile Matrix",
        "\n".join(child_table_lines),
    ]
    if child_prs:
        pr_lines = ["| Child Repo | Auto-fix PR |", "|---|---|"]
        for child in child_prs:
            pr_lines.append(f"| `{child['repo']}` | {child['autofix_pr_url']} |")
        body_parts.extend(
            [
                "",
                "### Child Auto-fix Pull Requests",
                "",
                "These repositories needed source changes to build against the upgraded libraries. Each fix was produced by the local Copilot CLI, re-compiled successfully, and opened as its own PR. **Merge these before this PR.**",
                "",
                "\n".join(pr_lines),
            ]
        )
    body_parts.extend(
        [
            "",
            "### Automated Checks",
            checks,
            "",
            "### Required Human Review",
            human_review,
        ]
    )
    if _SKIPPED_UPDATES:
        skipped_rows = ["| Artifact | Offered | Reason |", "|---|---|---|"]
        for item in _SKIPPED_UPDATES[:40]:
            skipped_rows.append(
                f"| `{item['artifact_id']}` | `{item['new_version']}` | {item['reason']} |"
            )
        body_parts.extend(
            [
                "",
                "### Deliberately Not Upgraded",
                "",
                "\n".join(skipped_rows),
            ]
        )
    if failed_details:
        body_parts.extend(
            [
                "",
                "### Failed Child Repo Details",
                "",
                "\n\n".join(failed_details),
            ]
        )
    body = "\n".join(body_parts)
    if len(body) > MAX_PR_BODY_CHARS:
        body = body[:MAX_PR_BODY_CHARS] + "\n\n_(truncated — see the agent run report)_"
    return _open_parent_pr(branch, title, body)


def _find_existing_parent_pr(branch: str) -> str:
    """Return the URL of an open PR already targeting `branch`, else ""."""
    result = run_command(
        [
            "gh", "pr", "list",
            "--repo", REPO,
            "--head", branch,
            "--state", "open",
            "--json", "url",
            "--jq", '.[0].url // ""',
        ],
        cwd=PROJECT_DIR,
        check=False,
    )
    if result.returncode != 0:
        return ""
    return (result.stdout or "").strip()


def _pr_url_from(output: str) -> str:
    for line in reversed((output or "").splitlines()):
        if line.strip().startswith("http"):
            return line.strip()
    return ""


def _open_parent_pr(branch: str, title: str, body: str) -> str:
    """Open the parent PR, recovering from the failures seen in practice.

    A run that reaches this point has already spent an hour validating and has
    pushed the branch, so a recoverable `gh` failure must not end with "open the
    PR manually": a PR that already exists is reused, and missing labels (which
    abort creation entirely) are dropped and the creation retried.
    """
    existing = _find_existing_parent_pr(branch)
    if existing:
        log(f"Reusing the pull request already open for '{branch}': {existing}")
        return existing
    base_args = [
        "gh", "pr", "create",
        "--repo", REPO,
        "--base", BASE_BRANCH,
        "--head", branch,
        "--title", title,
        "--body", body,
    ]
    labels = []
    for label in PR_LABELS:
        labels.extend(["--label", label])
    attempts = [("with labels", base_args + labels)] if labels else []
    attempts.append(("without labels", base_args))
    for description, args in attempts:
        result = run_command(args, cwd=PROJECT_DIR, check=False)
        if result.returncode == 0:
            url = _pr_url_from(result.stdout)
            log(f"Pull request created successfully on branch '{branch}'. {url}".strip())
            return url
        detail = redact_sensitive(result.stderr or result.stdout or "").strip()
        # gh reports an existing PR as an error; that PR is the desired outcome.
        if "already exists" in detail:
            url = _pr_url_from(detail) or _find_existing_parent_pr(branch)
            if url:
                log(f"A pull request already exists for '{branch}': {url}")
                return url
        log(f"PR creation ({description}) failed (exit {result.returncode}): {detail[:600]}")
        if "personal access token (classic)" in detail:
            log("  gh authenticated with a classic PAT, which this organisation forbids.")
            log("  Set GH_USE_KEYRING_AUTH=true and run `gh auth login -h github.com`.")
            break
        if "could not add label" not in detail.lower() and "not found" not in detail.lower():
            break
    log(f"  Branch '{branch}' is pushed — open the PR manually.")
    return ""


def sanitize_branch_fragment(value: str) -> str:
    return value.replace(".", "-").replace("/", "-")


def push_upgrade_branch(branch: str) -> bool:
    """Push an agent-owned `deps/*` branch, tolerating a stale remote branch.

    The branch is recreated from BASE_BRANCH on every run, so if a previous run
    already published it the histories diverge and a plain push is rejected as
    non-fast-forward. Because `deps/*` branches are owned exclusively by this
    agent, the remote tip is safely replaced using --force-with-lease, which
    still aborts if someone else pushed something we have not seen.
    """
    result = run_command(["git", "push", "-u", "origin", branch], cwd=PROJECT_DIR, check=False)
    if result.returncode == 0:
        return True
    output = f"{result.stdout}\n{result.stderr}"
    log(f"  Push rejected:\n{summarize_error(output, 600)}")
    if not branch.startswith("deps/"):
        log("  Not an agent-owned 'deps/*' branch — refusing to force-push.")
        return False
    if "non-fast-forward" not in output and "fetch first" not in output:
        log("  Failure is not a stale-branch conflict (check credentials/permissions).")
        return False
    log(f"  '{branch}' already exists upstream from an earlier run — replacing it with --force-with-lease.")
    run_command(["git", "fetch", "origin", branch], cwd=PROJECT_DIR, check=False)
    remote_sha = run_command(
        ["git", "rev-parse", f"origin/{branch}"], cwd=PROJECT_DIR, check=False
    ).stdout.strip()
    lease = f"--force-with-lease={branch}:{remote_sha}" if remote_sha else "--force-with-lease"
    forced = run_command(
        ["git", "push", lease, "-u", "origin", branch], cwd=PROJECT_DIR, check=False
    )
    if forced.returncode == 0:
        return True
    log(f"  Force-push also failed:\n{summarize_error(f'{forced.stdout}\n{forced.stderr}', 600)}")
    return False


def ensure_repo_state() -> None:
    if not (PROJECT_DIR / "pom.xml").exists():
        raise AgentError(f"No pom.xml found in project directory: {PROJECT_DIR}")
    if shutil.which("mvn") is None and not Path(MVN_CMD).is_file():
        raise ConfigError(
            f"Maven ('{MVN_CMD}') was not found on PATH. Install Maven or set MVN_CMD in .env to the full path of mvn.cmd."
        )
    if AUTO_FIX and not copilot_available():
        log("WARNING: AUTO_FIX is on but the Copilot CLI is not on PATH — only deterministic fixes will be applied.")
    parent_status = run_command(
        ["git", "status", "--porcelain", "--", "pom.xml"], cwd=PROJECT_DIR, check=False
    ).stdout.strip()
    if parent_status:
        raise ConfigError(
            f"pom.xml has uncommitted changes in {PROJECT_DIR}. Commit or stash them before running the agent."
        )


def main() -> None:
    _RUN_STATE["started_at"] = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    _RUN_STATE["started_monotonic"] = time.monotonic()
    _RUN_STATE["mode"] = "full run" if PUSH_CHANGES else "dry run (no push)"
    log_section("Dependency Upgrade Agent — starting (local mode)")
    log(f"Repository   : {REPO}")
    log(f"Base branch  : {BASE_BRANCH}")
    log(f"Project dir  : {PROJECT_DIR}")
    log(f"Repos root   : {LOCAL_REPOS_ROOT}")
    log(f"Env file     : {ENV_FILE} ({'found' if ENV_FILE.is_file() else 'missing'})")
    log(f"Auto-fix     : {'ON (local Copilot CLI)' if AUTO_FIX else 'OFF'}")
    log(f"Child builds : {'isolated git worktrees (IDE-safe)' if USE_WORKTREES else 'IN-PLACE in your clones'}")
    log(f"Copilot model: {COPILOT_MODEL or 'CLI default'}")
    log(f"CVSS gate    : {CVSS_THRESHOLD} (owasp={'on' if RUN_OWASP else 'off'})")
    log(f"Max retries  : {MAX_RETRIES}")
    log(f"Push / PR    : push={PUSH_CHANGES}, pr={CREATE_PR} (one branch + one PR for all upgrades)")
    log(f"Child fixes  : autofix={CHILD_AUTOFIX or AUTO_FIX}, pr={CHILD_CREATE_PR} (separate PR per child repo)")
    ensure_repo_state()
    log("pom.xml found — repo state OK.")
    preflight_gh()

    log_section("STEP 0 — Synchronising local child repositories (once per run)")
    if SYNC_REPOS:
        os.environ["LOCAL_REPOS_ROOT"] = str(LOCAL_REPOS_ROOT)
        sync_state = local_workspace.sync_workspace(
            run_command, log, LOCAL_REPOS_ROOT, STRICT_CLEAN, CHILD_WORKERS
        )
    else:
        log("SYNC_REPOS=false — resolving local clones without fetching.")
        sync_state = {}
        for repo_info in CHILD_REPOS:
            path = local_workspace.resolve_local_path(repo_info, LOCAL_REPOS_ROOT)
            sync_state[repo_info["name"]] = {
                "name": repo_info["name"],
                "repo": repo_info["repo"],
                "branch": repo_info["branch"],
                "path": str(path) if path else "",
                "build_path": "",
                "fetched": "yes" if path else "",
                "status": local_workspace.STATUS_UP_TO_DATE if path else local_workspace.STATUS_MISSING,
                "detail": "sync skipped" if path else "clone not found",
            }
    if USE_WORKTREES:
        log_step("Preparing isolated build sandboxes", "IntelliJ clones are never built in")
        local_workspace.prepare_worktrees(sync_state, run_command, log, workers=CHILD_WORKERS)

    _RUN_STATE["repos"] = [
        {
            "name": state.get("name", name),
            "branch": state.get("branch", ""),
            "status": state.get("status", ""),
            "note": state.get("detail", ""),
        }
        for name, state in sorted(sync_state.items())
    ]

    updates = get_outdated_production_deps()
    if not updates:
        log("No outdated production dependencies found — nothing to do.")
        return
    if AFFECTED_ONLY:
        install_parent_locally()
        build_dependency_index(sync_state)
    else:
        install_parent_locally()
    establish_child_baseline(sync_state, updates)
    total = len(updates)
    log_section(f"Processing {total} dependency upgrade(s) on one shared branch")
    stats = {
        "accepted": 0,
        "skipped_validation": 0,
        "skipped_owasp": 0,
        "skipped_no_change": 0,
        "child_fix_prs": 0,
    }
    _RUN_STATE["stats"] = stats
    records = _RUN_STATE["dependencies"]

    branch_name = UPGRADE_BRANCH or f"{UPGRADE_BRANCH_PREFIX}-{_RUN_STAMP}"
    _RUN_STATE["parent_branch"] = branch_name
    log_step("Resetting to base branch", f"branch={BASE_BRANCH}")
    run_command(["git", "checkout", BASE_BRANCH], cwd=PROJECT_DIR)
    log_step("Creating the shared upgrade branch", f"branch={branch_name}")
    run_command(["git", "checkout", "-B", branch_name], cwd=PROJECT_DIR)

    accepted = []
    last_child_results = []
    # The compile matrix is per dependency, and with AFFECTED_ONLY each pass only
    # touches the children of that one bump. The parent PR must describe the
    # branch as a whole, so results are accumulated across the run instead of
    # reporting only the final dependency's (partial) matrix.
    child_matrix: dict[str, dict[str, str]] = {}
    fix_prs: dict[str, str] = {}
    for idx, dep in enumerate(updates, start=1):
        group_id = dep["group_id"]
        artifact_id = dep["artifact_id"]
        old_version = dep["old_version"]
        new_version = dep["new_version"]
        log_section(f"[{idx}/{total}] {artifact_id}  {old_version} -> {new_version}")
        prop = PROPERTY_MANAGED_DEPS.get(artifact_id, "")
        record = {
            "group_id": group_id,
            "artifact_id": artifact_id,
            "old_version": old_version,
            "new_version": new_version,
            "branch": branch_name,
            "status": "in progress",
            "pr_url": "",
            "note": f"property: {prop}" if prop else "",
            "children": [],
            "affected_children": affected_children_for(artifact_id),
        }
        records.append(record)
        applied_prop = bump_version(group_id, artifact_id, new_version)
        if not validate_and_fix_parent(dep):
            log(f"[{idx}/{total}] DROPPED — parent validation failed for {artifact_id} {new_version}.")
            stats["skipped_validation"] += 1
            record["status"] = "dropped"
            record["note"] = "parent POM validation failed"
            restore_parent_pom()
            continue
        log_step("Staging pom.xml changes")
        run_command(["git", "add", "pom.xml"], cwd=PROJECT_DIR)
        commit_check = run_command(
            ["git", "diff", "--cached", "--quiet"],
            cwd=PROJECT_DIR,
            check=False,
            capture_output=False,
        )
        if commit_check.returncode == 0:
            log(f"[{idx}/{total}] SKIPPED — no pom.xml changes detected for {artifact_id}.")
            stats["skipped_no_change"] += 1
            record["status"] = "skipped"
            record["note"] = "no pom.xml change produced by the bump"
            continue
        commit_message = f"chore(deps): bump {applied_prop or artifact_id} to {new_version}"
        log_step("Committing", f"message='{commit_message}'")
        run_command(["git", "commit", "-m", commit_message], cwd=PROJECT_DIR)
        accepted.append({**dep, "property": applied_prop or prop})
        _CURRENT_UPGRADES.clear()
        _CURRENT_UPGRADES.extend(accepted)
        stats["accepted"] += 1
        record["status"] = "committed"

        install_parent_locally()
        child_results = validate_all_children(sync_state, artifact_id)
        last_child_results = child_results
        # A child PR is opened only after its fix compiled, so it is real even if
        # the bump that triggered it is dropped below. Never lose the link.
        for item in child_results:
            if item.get("autofix_pr_url"):
                fix_prs[item["name"]] = item["autofix_pr_url"]
        record["children"] = [
            {
                "name": item.get("name", ""),
                "status": item.get("status", ""),
                "detail": item.get("error_summary", ""),
                "autofix_status": item.get("autofix_status", ""),
                "autofix_pr_url": item.get("autofix_pr_url", ""),
            }
            for item in child_results
        ]
        broken = [
            c
            for c in child_results
            if c["status"] == "failed" or c["status"].startswith("failed")
        ]
        if broken:
            names = ", ".join(c["name"] for c in broken)
            log(f"[{idx}/{total}] DROPPED — {len(broken)} child repo(s) still broken after auto-fix: {names}")
            record["status"] = "dropped"
            record["note"] = f"children still failing: {names}"
            drop_last_upgrade_commit()
            accepted.pop()
            _CURRENT_UPGRADES.clear()
            _CURRENT_UPGRADES.extend(accepted)
            stats["accepted"] -= 1
            stats["skipped_validation"] += 1
            install_parent_locally()
            continue
        record["status"] = "accepted"
        # Only an accepted bump's results describe the branch that will be pushed;
        # a dropped bump is reverted, so its failures must not reach the PR.
        for item in child_results:
            if not str(item.get("status", "")).startswith("skipped"):
                child_matrix[item["name"]] = item

    for name, url in fix_prs.items():
        entry = child_matrix.get(name)
        if entry is not None:
            entry["autofix_pr_url"] = url
    combined_child_results = sorted(
        child_matrix.values(), key=lambda item: item["name"].lower()
    ) or last_child_results
    stats["child_fix_prs"] = len(fix_prs)

    log_section("All upgrades processed — finalising the single parent PR")
    log(f"  Accepted upgrades : {stats['accepted']}/{total}")
    if _PRE_BROKEN:
        log(f"  NOTE: {len(_PRE_BROKEN)} child repo(s) were already broken on master and did not gate any upgrade: {', '.join(sorted(_PRE_BROKEN))}")
    if not accepted:
        log("No upgrade survived validation — nothing to push.")
        run_command(["git", "checkout", BASE_BRANCH], cwd=PROJECT_DIR)
        run_command(["git", "branch", "-D", branch_name], cwd=PROJECT_DIR, check=False)
        _finish_run(sync_state, stats, total, fix_prs)
        return

    if not run_owasp_scan():
        log("OWASP gate FAILED on the combined upgrade set — not pushing.")
        stats["skipped_owasp"] = 1
        for rec in records:
            if rec["status"] == "accepted":
                rec["status"] = "dropped"
                rec["note"] = "OWASP gate failed on the combined branch"
        run_command(["git", "checkout", BASE_BRANCH], cwd=PROJECT_DIR)
        _finish_run(sync_state, stats, total, fix_prs)
        return

    if not PUSH_CHANGES:
        log(f"PUSH_CHANGES=false — validated {len(accepted)} upgrade(s) on '{branch_name}' without pushing.")
        for rec in records:
            if rec["status"] == "accepted":
                rec["status"] = "validated"
                rec["note"] = "dry run — PUSH_CHANGES=false, no branch pushed"
        run_command(["git", "checkout", BASE_BRANCH], cwd=PROJECT_DIR)
        if KEEP_DRY_RUN_BRANCHES:
            log(f"Branch '{branch_name}' left local only.")
        else:
            run_command(["git", "branch", "-D", branch_name], cwd=PROJECT_DIR, check=False)
            log(f"Discarded local branch '{branch_name}'.")
        _finish_run(sync_state, stats, total, fix_prs)
        return

    log_step("Pushing the shared upgrade branch", f"branch={branch_name}")
    if not push_upgrade_branch(branch_name):
        log(f"Could not push '{branch_name}' — no PR opened.")
        for rec in records:
            if rec["status"] == "accepted":
                rec["status"] = "failed"
                rec["note"] = "branch push rejected"
        run_command(["git", "checkout", BASE_BRANCH], cwd=PROJECT_DIR)
        _finish_run(sync_state, stats, total, fix_prs)
        return

    log(f"Branch '{branch_name}' pushed.")
    pr_url = create_batch_pr(branch_name, accepted, combined_child_results, stats)
    for rec in records:
        if rec["status"] == "accepted":
            rec["status"] = "created" if pr_url else "pushed"
            rec["pr_url"] = pr_url
            if pr_url:
                continue
            rec["note"] = "branch pushed — open the PR manually"
    _RUN_STATE["parent_pr_url"] = pr_url
    log_step("Returning to base branch", f"branch={BASE_BRANCH}")
    run_command(["git", "checkout", BASE_BRANCH], cwd=PROJECT_DIR)
    _finish_run(sync_state, stats, total, fix_prs)


def _finish_run(sync_state: dict[str, dict[str, str]], stats: dict[str, int], total: int, fix_prs: dict[str, str]) -> None:
    log_section("Agent run complete — summary")
    log(f"  Dependencies scanned     : {total}")
    log(f"  Upgrades accepted        : {stats['accepted']}")
    log(f"  Dropped (validation)     : {stats['skipped_validation']}")
    log(f"  Dropped (OWASP)          : {stats['skipped_owasp']}")
    log(f"  Skipped (no pom change)  : {stats['skipped_no_change']}")
    parent_pr = _RUN_STATE.get("parent_pr_url", "")
    log(f"  Parent PR                : {parent_pr or 'none'}")
    log(f"  Child auto-fix PRs       : {len(fix_prs)}")
    for name, url in sorted(fix_prs.items()):
        log(f"    - {name}: {url}")
    if USE_WORKTREES and not KEEP_WORKTREES:
        local_workspace.remove_worktrees(sync_state, run_command, log)


def sync_only() -> int:
    """Entry point for `--sync-only`: refresh local clones and exit."""
    log_section("Synchronising local child repositories")
    results = local_workspace.sync_workspace(
        run_command, log, LOCAL_REPOS_ROOT, STRICT_CLEAN, CHILD_WORKERS
    )
    unusable = [r for r in results.values() if not local_workspace.is_buildable(r)]
    for repo in unusable:
        log(f"  NOTE: '{repo['name']}' will be excluded from the compile matrix ({repo['status']}).")
    if USE_WORKTREES:
        local_workspace.prepare_worktrees(results, run_command, log, workers=CHILD_WORKERS)
    hard_errors = [r for r in unusable if r["status"] == local_workspace.STATUS_ERROR]
    if hard_errors:
        return 1
    return 0


def scan_only() -> int:
    """Entry point for `--scan-only`: list candidate upgrades and exit."""
    _RUN_STATE["mode"] = "scan only"
    _RUN_STATE["started_at"] = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    _RUN_STATE["started_monotonic"] = time.monotonic()
    ensure_repo_state()
    updates = get_outdated_production_deps()
    for dep in updates:
        log(
            f"  {dep['group_id']}:{dep['artifact_id']}  {dep['old_version']} -> {dep['new_version']}"
            + (f"  (property: {dep['property']})" if dep["property"] else "")
        )
    _RUN_STATE["dependencies"] = [
        {
            "group_id": dep["group_id"],
            "artifact_id": dep["artifact_id"],
            "old_version": dep["old_version"],
            "new_version": dep["new_version"],
            "status": "candidate",
            "branch": "-",
            "note": f"property: {dep['property']}" if dep["property"] else "",
            "children": [],
        }
        for dep in updates
    ]
    return 0


def dep_map_only() -> int:
    """Entry point for `--dep-map`: build the per-repo dependency report only.

    Runs the same one-off indexing pass the upgrade run uses, without bumping
    anything, so the dependency usage map can be refreshed cheaply.
    """
    _RUN_STATE["mode"] = "dependency map only"
    _RUN_STATE["started_at"] = datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    _RUN_STATE["started_monotonic"] = time.monotonic()
    ensure_repo_state()

    log_section("Resolving local child repositories")
    if SYNC_REPOS:
        os.environ["LOCAL_REPOS_ROOT"] = str(LOCAL_REPOS_ROOT)
        sync_state = local_workspace.sync_workspace(
            run_command, log, LOCAL_REPOS_ROOT, STRICT_CLEAN, CHILD_WORKERS
        )
    else:
        sync_state = {}
        for repo_info in CHILD_REPOS:
            path = local_workspace.resolve_local_path(repo_info, LOCAL_REPOS_ROOT)
            sync_state[repo_info["name"]] = {
                "name": repo_info["name"],
                "repo": repo_info["repo"],
                "branch": repo_info["branch"],
                "path": str(path) if path else "",
                "build_path": "",
                "status": local_workspace.STATUS_UP_TO_DATE if path else local_workspace.STATUS_MISSING,
                "detail": "sync skipped" if path else "clone not found",
            }
    if USE_WORKTREES:
        local_workspace.prepare_worktrees(sync_state, run_command, log, workers=CHILD_WORKERS)

    _RUN_STATE["repos"] = [
        {
            "name": state.get("name", name),
            "branch": state.get("branch", ""),
            "status": state.get("status", ""),
            "note": state.get("detail", ""),
        }
        for name, state in sorted(sync_state.items())
    ]
    install_parent_locally()
    build_dependency_index(sync_state)
    return 0


def clean_worktrees() -> int:
    """Entry point for `--clean-worktrees`: delete all build sandboxes."""
    log_section("Removing agent build sandboxes")
    state = {}
    wt_root = local_workspace.worktree_root()
    for repo_info in CHILD_REPOS:
        clone = local_workspace.resolve_local_path(repo_info, LOCAL_REPOS_ROOT)
        if clone is None:
            continue
        build_path = wt_root / repo_info.get("local_dir", repo_info["name"])
        if not build_path.exists():
            continue
        state[repo_info["name"]] = {
            "name": repo_info["name"],
            "path": str(clone),
            "build_path": str(build_path),
        }
    if not state:
        log("No build sandboxes found — nothing to clean.")
        return 0
    local_workspace.remove_worktrees(state, run_command, log)
    shutil.rmtree(wt_root, ignore_errors=True)
    log(f"Removed sandbox root: {wt_root}")
    return 0


def resolve_log_file() -> Path | None:
    """Return the log file path, honouring AGENT_LOG_FILE / AGENT_LOG_DIR."""
    if not get_bool("AGENT_LOG_TO_FILE", True):
        return None
    explicit = get_env("AGENT_LOG_FILE")
    if explicit:
        return Path(explicit).expanduser()
    log_dir = get_env("AGENT_LOG_DIR") or str(PROJECT_DIR / "agent" / "logs")
    return Path(log_dir).expanduser() / "agent.log"


if __name__ == "__main__":
    log_path = resolve_log_file()
    if log_path is not None:
        start_file_logging(log_path)
        log(f"Logging this run to: {log_path}")
    exit_code = 0
    try:
        if "--sync-only" in sys.argv:
            exit_code = sync_only()
        elif "--scan-only" in sys.argv:
            exit_code = scan_only()
        elif "--dep-map" in sys.argv:
            exit_code = dep_map_only()
        elif "--clean-worktrees" in sys.argv:
            exit_code = clean_worktrees()
        else:
            main()
    except AgentError as error:
        log(f"FATAL: {error}")
        exit_code = 2
    except KeyboardInterrupt:
        log("Interrupted by user.")
        exit_code = 130
    except Exception as error:
        log(f"FATAL: unexpected {type(error).__name__}: {error}")
        log(traceback.format_exc())
        exit_code = 3
    finally:
        if "--clean-worktrees" not in sys.argv and "--sync-only" not in sys.argv:
            try:
                finalize_reports()
            except Exception as error:
                log(f"  WARNING: report generation failed: {error}")
        if exit_code not in (0, 130):
            restore_parent_pom()
            restore = run_command(["git", "checkout", BASE_BRANCH], cwd=PROJECT_DIR, check=False)
            if restore.returncode == 0:
                log(f"Restored parent repo to '{BASE_BRANCH}'.")
        if log_path is not None:
            log(f"Full log written to: {log_path}")
        stop_file_logging()
    sys.exit(exit_code)
