from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from config import (
    AgentError,
    COPILOT_CLI_BIN,
    COPILOT_CLI_TIMEOUT,
    COPILOT_CLI_USER,
    COPILOT_FIX_ATTEMPT_TIMEOUT,
    COPILOT_GITHUB_TOKEN,
    COPILOT_GITHUB_TOKEN_SOURCE,
    COPILOT_MODEL,
    GITHUB_TOKEN,
    LLM_API_BASE,
    LLM_MODEL,
    MAX_BATCH_PR_ERROR_SNIPPET_CHARS,
    MAX_RETRIES,
    PROJECT_DIR,
    _AUTOFIX_DISABLED,
    _AUTOFIX_DISABLED_LOCK,
    _AUTOFIX_REQUEST_LOCK,
)
from utils import (
    _maven_env,
    log,
    log_step,
    redact_sensitive,
    run_command,
    run_command_streamed,
    summarize_error,
)

# Sentinel returned by run_copilot_fix() when a Copilot permission/access
# denial (or auth rejection) is detected. Callers should treat this as a
# terminal signal and STOP retrying auto-fix for the rest of the run, since
# retrying with the same unauthorized token cannot succeed.
COPILOT_PERMISSION_DENIED = "copilot-permission-denied"


def _reset_autofix_circuit_breaker() -> None:
    with _AUTOFIX_DISABLED_LOCK:
        _AUTOFIX_DISABLED["value"] = False
        _AUTOFIX_DISABLED["reason"] = ""
        _AUTOFIX_DISABLED["logged"] = False


def _get_autofix_disabled_reason() -> str:
    with _AUTOFIX_DISABLED_LOCK:
        if not _AUTOFIX_DISABLED["value"]:
            return ""
        return str(_AUTOFIX_DISABLED["reason"])


def _disable_autofix(reason: str) -> None:
    message = redact_sensitive(reason).strip() or "authentication failure"
    should_log = False
    with _AUTOFIX_DISABLED_LOCK:
        if not _AUTOFIX_DISABLED["value"]:
            _AUTOFIX_DISABLED["value"] = True
            _AUTOFIX_DISABLED["reason"] = message
        if not _AUTOFIX_DISABLED["logged"]:
            _AUTOFIX_DISABLED["logged"] = True
            should_log = True
    if should_log:
        log(
            "  [child] NOTE: disabling LLM auto-fix for the rest of this run "
            f"after GitHub Models auth failure: {message[:200]}"
        )


def _is_llm_auth_failure(status_code: int, body: str) -> bool:
    normalized = redact_sensitive(body).lower()
    if status_code in {401, 403}:
        return True
    if status_code != 400:
        return False
    auth_markers = (
        "personal access tokens are not supported",
        "not supported for this endpoint",
        "checking third-party user token",
        "bad credentials",
        "requires models",
        "unauthorized",
        "forbidden",
    )
    return any(marker in normalized for marker in auth_markers)


# SECURITY_NOTE: These markers are matched case-insensitively against the
# (already redacted) Copilot CLI stdout/stderr to detect an authorization /
# permission failure. They intentionally avoid generic words like "denied"
# on their own so a tool-permission prompt (e.g. an allow/deny decision for a
# shell command) is NOT mistaken for a Copilot access denial.
_COPILOT_PERMISSION_DENIED_MARKERS = (
    "permission denied",
    "access denied",
    "access to this resource is denied",
    "not authorized",
    "unauthorized",
    "forbidden",
    "403",
    "401",
    "you do not have access",
    "does not have access",
    "no access to copilot",
    "copilot access",
    "copilot is not enabled",
    "not entitled",
    "quota",
    "bad credentials",
    "authentication failed",
    "token was rejected",
    "sso",
)


def _is_copilot_permission_denied(output: str) -> bool:
    """Best-effort detection of a Copilot permission/access denial in CLI output.

    Returns True only when the output contains an unambiguous authorization
    marker. Kept conservative so a normal tool-permission prompt is not
    misclassified as an access denial.
    """
    if not output:
        return False
    normalized = redact_sensitive(output).lower()
    return any(marker in normalized for marker in _COPILOT_PERMISSION_DENIED_MARKERS)


def _copilot_env() -> dict[str, str]:
    env = dict(os.environ)
    maven_env = _maven_env()
    if maven_env is not None:
        env.update(maven_env)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if COPILOT_GITHUB_TOKEN:
        env["COPILOT_GITHUB_TOKEN"] = COPILOT_GITHUB_TOKEN
        env["GH_TOKEN"] = COPILOT_GITHUB_TOKEN
    return env


def _copilot_model_args() -> list[str]:
    return ["--model", COPILOT_MODEL] if COPILOT_MODEL else []


def _copilot_secret_env_vars_arg() -> str:
    return "COPILOT_GITHUB_TOKEN,GH_TOKEN,ARTIFACTORY_PASSWORD"


def _copilot_tool_permission_args() -> list[str]:
    return [
        "--allow-all-tools",
        "--allow-tool=write",
        "--allow-tool=shell(mvn:*)",
        "--allow-tool=shell(git:*)",
        "--deny-tool=shell(git push)",
        "--deny-tool=shell(git checkout)",
        "--deny-tool=shell(git reset)",
        "--no-ask-user",
    ]


def _copilot_allowed_path_args(child_dir: Path) -> list[str]:
    # Prefer least privilege path scoping for child workspaces over --allow-all-paths.
    return ["--add-dir", str(child_dir)]


def _restore_parent_pom_if_needed(parent_pom: Path, original_bytes: bytes | None) -> None:
    if original_bytes is None:
        return
    try:
        if parent_pom.read_bytes() != original_bytes:
            parent_pom.write_bytes(original_bytes)
            log("  [child] Parent pom.xml protection: restored unexpected parent pom change.")
    except Exception as exc:
        log(f"  [child] Parent pom.xml protection warning: {summarize_error(str(exc), limit=200)}")

def extract_patch_block(raw_response: str) -> str:
    content = raw_response.strip()
    fenced = re.search(r"```(?:diff|patch)?\n(.*?)```", content, flags=re.DOTALL)
    if fenced:
        return fenced.group(1).strip() + "\n"
    return content + "\n"


def ask_llm_for_fix(
    errors: str,
    diff: str,
    *,
    task_prompt: str | None = None,
    validate_command: str = "mvn validate",
) -> str:
    """Call the GitHub Models chat completions API to generate a patch.

    Authentication uses GITHUB_TOKEN from the environment. The endpoint is
    OpenAI-compatible, so callers can override both the base URL and the model
    catalog ID via environment variables.
    """
    log_step("Calling GitHub Models LLM for auto-fix patch", f"model={LLM_MODEL}")
    truncated_errors = redact_sensitive(errors)[:8000]
    truncated_diff = redact_sensitive(diff)[:4000]

    prompt = (
        (task_prompt or "You are fixing Maven validation failures in a Java parent pom project.")
        + " Return ONLY a unified diff patch that can be applied with patch -p1. "
        + f"Only modify files that are required to pass `{validate_command}`.\n\n"
        + f"Validation Errors:\n{truncated_errors}\n\n"
        + f"Current Diff:\n{truncated_diff}\n"
    )

    payload = {
        "model": LLM_MODEL,
        "messages": [
            {"role": "system", "content": "Return patch only."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0,
    }

    api_base = LLM_API_BASE.rstrip("/")
    request = urllib.request.Request(
        f"{api_base}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": "Bearer " + GITHUB_TOKEN,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )

    with _AUTOFIX_REQUEST_LOCK:
        disabled_reason = _get_autofix_disabled_reason()
        if disabled_reason:
            raise AgentError(f"LLM auto-fix disabled: {disabled_reason}")
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                response_data = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                body = redact_sensitive(exc.read().decode("utf-8", errors="replace"))[:500]
            except Exception:
                body = "(response body unavailable)"
            if _is_llm_auth_failure(exc.code, body):
                _disable_autofix(f"HTTP {exc.code}: {body}")
            raise AgentError(
                f"GitHub Models request failed: {exc} "
                f"(model={LLM_MODEL!r}, base={api_base!r}) - {body}"
            ) from exc
        except urllib.error.URLError as exc:
            raise AgentError(f"GitHub Models request failed: {exc}") from exc

    log("LLM response received - extracting patch block.")
    content = response_data["choices"][0]["message"]["content"]
    return extract_patch_block(content)

def classify_token(tok: str) -> dict[str, Any]:
    """Return non-sensitive metadata about a token for diagnostics.

    SECURITY_NOTE: never returns or logs the token value. Only length, last-4,
    and a coarse format classification derived from the well-known prefixes.
    """
    token = (tok or "").strip()
    token_format = "other"
    if not token:
        token_format = "absent"
    elif token.startswith("ghp_"):
        token_format = "classic(ghp_)"
    elif token.startswith("github_pat_"):
        token_format = "fine-grained(github_pat_)"
    elif token.startswith("gho_"):
        token_format = "oauth(gho_)"
    return {
        "source": COPILOT_GITHUB_TOKEN_SOURCE or "none",
        "format": token_format,
        "length": len(token),
        "last4": token[-4:] if token else "",
    }


def resolve_token_identity(tok: str) -> None:
    """Best-effort: call GitHub REST /user with the token to log the identity.

    SECURITY_NOTE: the token is sent ONLY in the Authorization header over HTTPS
    with certificate verification; it is NEVER logged or placed on a command line.
    Non-fatal: any error here must not raise out of preflight. Only non-sensitive
    fields are logged (login, id, type, selected headers). Body is redacted.
    """
    token = (tok or "").strip()
    if not token:
        log("Copilot identity: lookup skipped (no token resolved)")
        return

    request = urllib.request.Request(
        "https://api.github.com/user",
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            body = json.loads(response.read().decode("utf-8"))
            scopes = (response.headers.get("x-oauth-scopes") or "").strip()
            sso = (response.headers.get("x-github-sso") or "").strip()
    except urllib.error.HTTPError as exc:
        request_id = (exc.headers.get("x-github-request-id") if exc.headers else "") or "-"
        log(
            "Copilot identity: lookup failed "
            f"status={exc.code} request-id={request_id} "
            "(token rejected by GitHub or lacking access)"
        )
        return
    except Exception as exc:
        log(f"Copilot identity: lookup error {summarize_error(str(exc), limit=300)}")
        return

    suffix_bits = []
    if scopes:
        suffix_bits.append(f"scopes={scopes}")
    if sso:
        suffix_bits.append(f"sso={sso}")
    suffix = f" {' '.join(suffix_bits)}" if suffix_bits else ""
    log(
        f"Copilot identity: login={body.get('login', '')} "
        f"id={body.get('id', '')} type={body.get('type', '')}{suffix}"
    )


def copilot_preflight() -> bool:
    """Return True if the Copilot CLI is present and usable, else False.

    SECURITY_NOTE: argument list only; no secrets on the command line. The
    CLI token is provided via the environment (COPILOT_GITHUB_TOKEN / GH_TOKEN),
    never as an argument. Output is redacted before logging.
    """
    token_details = classify_token(COPILOT_GITHUB_TOKEN)
    log(
        "Copilot token   : "
        f"source={token_details['source']} "
        f"format={token_details['format']} "
        f"len={token_details['length']} "
        f"last4={token_details['last4']}"
    )
    if token_details["format"] == "classic(ghp_)":
        log("Copilot token hint: classic PATs are rejected by Copilot; use a fine-grained github_pat_ token.")
    elif token_details["format"] == "absent":
        log("Copilot token hint: no Copilot token resolved; a fine-grained github_pat_ token is required.")
    resolve_token_identity(COPILOT_GITHUB_TOKEN)

    try:
        version_result = run_command(
            [COPILOT_CLI_BIN, "--version"],
            cwd=PROJECT_DIR,
            check=False,
            timeout=20,
            env=_copilot_env(),
        )
    except FileNotFoundError:
        log(f"Copilot CLI preflight failed: binary '{COPILOT_CLI_BIN}' not found on PATH.")
        return False
    except Exception as exc:
        log(f"Copilot CLI preflight failed: {summarize_error(str(exc), limit=300)}")
        return False

    if version_result.returncode != 0:
        log(
            "Copilot CLI preflight failed: `--version` returned non-zero - "
            + summarize_error(f"{version_result.stdout}\n{version_result.stderr}", limit=300)
        )
        return False

    probe_args = [
        COPILOT_CLI_BIN,
        "-p",
        "Reply with OK.",
        "--allow-all-tools",
        "-s",
        "--no-color",
        "--log-level",
        "error",
        "--secret-env-vars",
        _copilot_secret_env_vars_arg(),
    ]
    try:
        probe_result = run_command(
            probe_args,
            cwd=PROJECT_DIR,
            check=False,
            timeout=30,
            env=_copilot_env(),
        )
    except Exception as exc:
        log(f"Copilot CLI preflight probe failed: {summarize_error(str(exc), limit=300)}")
        return False
    if probe_result.returncode != 0:
        probe_output = f"{probe_result.stdout}\n{probe_result.stderr}"
        # If the probe failed specifically due to a permission/access denial,
        # trip the shared circuit breaker so the whole run treats Copilot
        # auto-fix as unavailable (no per-child retries).
        if _is_copilot_permission_denied(probe_output):
            _disable_autofix(
                "Copilot CLI preflight probe rejected: permission/access denied "
                f"({summarize_error(probe_output, limit=200)})"
            )
        log(
            "Copilot CLI preflight probe failed - disabling child auto-fix for this run: "
            + summarize_error(probe_output, limit=300)
        )
        return False
    return True


def run_copilot_fix(
    child_clone_dir: str,
    group_id: str,
    artifact_id: str,
    new_version: str,
    property_name: str | None,
    compile_error_tail: str,
    *,
    repo_slug: str | None = None,
    attempt: int = 1,
    max_retries: int = MAX_RETRIES,
) -> bool | str:
    """Invoke Copilot CLI to fix a child compile failure for one dependency.

    Returns:
        True  - the Copilot CLI completed successfully (a fix may have been made).
        False - the CLI failed for a transient/other reason; the caller may retry.
        COPILOT_PERMISSION_DENIED - a Copilot permission/access denial was
            detected. The shared auto-fix circuit breaker is tripped and the
            caller MUST stop retrying auto-fix for the rest of the run.

    SECURITY_NOTE: subprocess is invoked with an argument list (no shell). The
    prompt text is passed via -p as a single argument. Secrets are NEVER placed
    on the command line: the CLI token is passed through the environment
    (COPILOT_GITHUB_TOKEN / GH_TOKEN) and named in --secret-env-vars so the
    CLI redacts it from tool env and output. git push is denied at the CLI
    layer (--deny-tool=shell(git push)) so only the agent controls pushes.
    """
    # If a prior attempt (in this or another child) already detected a Copilot
    # permission/access denial, short-circuit immediately: retrying with the
    # same unauthorized token cannot succeed.
    if _get_autofix_disabled_reason():
        log(
            "  [child] Skipping Copilot auto-fix - auto-fix already disabled for "
            f"this run: {_get_autofix_disabled_reason()[:200]}"
        )
        return COPILOT_PERMISSION_DENIED

    child_dir = Path(child_clone_dir).resolve()
    parent_pom = PROJECT_DIR / "pom.xml"
    parent_pom_original: bytes | None = None
    if parent_pom.exists():
        try:
            parent_pom_original = parent_pom.read_bytes()
        except Exception as exc:
            log(f"  [child] Parent pom.xml guard pre-read failed: {summarize_error(str(exc), limit=200)}")

    prompt = "\n".join(
        [
            "You are fixing a Maven child repository compile failure after a dependency bump.",
            f"Child clone directory: {child_dir}",
            "Work ONLY within this directory; edit only files under it.",
            f"Dependency upgraded in parent: {group_id}:{artifact_id} -> {new_version}",
            f"Property-managed version: {property_name or 'N/A'}",
            "Constraints:",
            "- Make the minimal source/pom changes needed for compile success.",
            "- Do NOT change dependency versions or edit any parent pom.xml.",
            "- Do NOT commit, push, or run git checkout/reset.",
            "- Do NOT call the GitHub API, do NOT fetch web URLs, and do NOT run the project's test suite; you have no network access.",
            "- Do NOT modify CI/workflow files.",
            "- Stop immediately after the minimal compile fix is made in this child repo.",
            "",
            "Maven compile error tail:",
            summarize_error(compile_error_tail, limit=MAX_BATCH_PR_ERROR_SNIPPET_CHARS * 8),
        ]
    )
    args = [
        COPILOT_CLI_BIN,
        "-p",
        prompt,
        "-C",
        str(child_dir),
        *_copilot_model_args(),
        *_copilot_allowed_path_args(child_dir),
        *_copilot_tool_permission_args(),
        "--disable-builtin-mcps",
        "--disable-mcp-server",
        "github-mcp-server",
        "--no-remote",
        "--no-remote-export",
        "-s",
        "--no-color",
        "--log-level",
        "info",
        "--secret-env-vars",
        _copilot_secret_env_vars_arg(),
    ]
    group_target = repo_slug or child_clone_dir
    print(f"::group::Copilot auto-fix {group_target} attempt {attempt}/{max_retries}", flush=True)
    result: subprocess.CompletedProcess[str] | None = None
    try:
        try:
            result = run_command_streamed(
                args,
                cwd=child_dir,
                timeout=min(COPILOT_CLI_TIMEOUT, COPILOT_FIX_ATTEMPT_TIMEOUT),
                env=_copilot_env(),
                prefix="[copilot]",
            )
        finally:
            print("::endgroup::", flush=True)
    except FileNotFoundError:
        log(f"  [child] Copilot CLI unavailable: binary '{COPILOT_CLI_BIN}' not found.")
        return False
    except Exception as exc:
        log(f"  [child] Copilot CLI invocation failed: {summarize_error(str(exc), limit=300)}")
        return False
    finally:
        _restore_parent_pom_if_needed(parent_pom, parent_pom_original)

    assert result is not None
    combined_output = f"{result.stdout}\n{result.stderr}"
    if result.returncode != 0:
        # If the failure is a Copilot permission/access denial, trip the shared
        # circuit breaker and signal callers to stop retrying auto-fix.
        if _is_copilot_permission_denied(combined_output):
            _disable_autofix(
                "Copilot CLI reported permission/access denied "
                f"({summarize_error(combined_output, limit=200)})"
            )
            log(
                "  [child] Copilot CLI permission/access denied - disabling auto-fix "
                "for the rest of this run (no further attempts): "
                + summarize_error(combined_output, limit=300)
            )
            return COPILOT_PERMISSION_DENIED
        log(
            "  [child] Copilot CLI exited non-zero: "
            + summarize_error(combined_output, limit=400)
        )
        return False
    return True
