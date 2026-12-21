"""Auto-fix helpers for Maven failures during a local agent run.

Two-stage design, cheapest first, to keep Copilot token consumption low:

1. `deterministic_fix()` — pure Python.  Handles the failure modes that have a
   known, mechanical answer (mainly "the version we just bumped to does not
   exist in any configured repository").  No AI call, no tokens.
2. `copilot_fix()` — delegates to the locally installed GitHub Copilot CLI in
   non-interactive mode (`copilot -p ... --allow-all-tools`).  The local CLI
   uses the developer's existing Copilot session, so no GITHUB_TOKEN or any
   other API key is required.

The prompt is deliberately short and the Maven log is truncated, because every
character sent to the CLI is billable context.
"""

from __future__ import annotations

import os
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Callable

# Maven emits these when an artifact/version cannot be resolved anywhere.
_UNRESOLVABLE_PATTERNS = (
    re.compile(r"Could not (?:find|resolve) artifact ([\w.-]+):([\w.-]+):[\w.-]*:([\w.\-+]+)"),
    re.compile(r"The following artifacts could not be resolved: ([\w.-]+):([\w.-]+):[\w:.-]*:([\w.\-+]+)"),
)

MAX_LOG_CHARS = 4000


def copilot_available() -> bool:
    return shutil.which("copilot") is not None


def find_unresolvable_artifacts(maven_output: str) -> list[tuple[str, str, str]]:
    """Return (group_id, artifact_id, version) triples Maven could not resolve."""
    found: list[tuple[str, str, str]] = []
    for pattern in _UNRESOLVABLE_PATTERNS:
        for match in pattern.finditer(maven_output):
            triple = match.groups()
            if triple not in found:
                found.append(triple)  # type: ignore[arg-type]
    return found


def deterministic_fix(
    maven_output: str,
    dep: dict[str, str],
    log: Callable[[str], None],
) -> str:
    """Classify a failure that needs no AI call.

    Returns a machine-readable reason ('unresolvable-version' | '') so the
    caller can abandon the upgrade instead of paying for an AI round-trip.
    """
    unresolvable = find_unresolvable_artifacts(maven_output)
    for group_id, artifact_id, version in unresolvable:
        if artifact_id == dep.get("artifact_id") and version == dep.get("new_version"):
            log(
                f"  [deterministic] {group_id}:{artifact_id}:{version} does not exist in any "
                "configured repository — abandoning this upgrade without an AI call."
            )
            return "unresolvable-version"
    return ""


def _truncate(text: str, limit: int = MAX_LOG_CHARS) -> str:
    text = text.strip()
    if len(text) <= limit:
        return text
    # Maven puts the useful part at the end of the log.
    return "...<truncated>...\n" + text[-limit:]


def _run_with_prompt_file(
    prompt: str,
    work_dir: Path,
    runner: Callable[..., Any],
    model: str,
    timeout: int,
) -> Any:
    """Invoke the Copilot CLI with the prompt supplied via a temporary file.

    On Windows the CLI is `copilot.CMD`, which subprocess can only launch
    through `cmd.exe /c`. Passing the prompt as an argument therefore hands
    Maven's output to the command interpreter, where it is actively harmful:

      * `&`, `|` and `>` split the prompt and execute the remainder as
        commands (`>` can even overwrite files);
      * `%VAR%` is expanded, leaking environment values into the prompt;
      * newlines truncate the prompt at the first line;
      * long logs risk the 8191-character command-line limit.

    Writing the prompt to a file and telling the CLI to read it keeps the
    command line short, fixed and free of untrusted text.
    """
    tmp_dir = Path(tempfile.mkdtemp(prefix="copilot-prompt-"))
    prompt_file = tmp_dir / "instructions.md"
    try:
        prompt_file.write_text(prompt, encoding="utf-8")
        args = [
            "copilot",
            "-p",
            f"Read the file {prompt_file.name} in {tmp_dir} "
            "and carry out the instructions it contains.",
            "--allow-all-tools",
            "--add-dir",
            str(tmp_dir),
            "--no-ask-user",
            "--silent",
            "--no-color",
            "-C",
            str(work_dir),
        ]
        if model:
            args.extend(["--model", model])
        return runner(args, cwd=work_dir, check=False, timeout=timeout)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def copilot_fix(
    maven_output: str,
    project_dir: Path,
    dep: dict[str, str],
    runner: Callable[..., Any],
    log: Callable[[str], None],
    model: str = "",
    timeout: int = 900,
) -> bool:
    """Ask the local Copilot CLI to repair the parent pom in place.

    Returns True when the CLI exited successfully.  The caller re-runs Maven to
    decide whether the fix actually worked.
    """
    if not copilot_available():
        log("  [autofix] Copilot CLI not found on PATH — skipping AI auto-fix.")
        return False

    prompt = (
        "You are fixing a Maven build failure in this parent POM project.\n"
        f"Dependency just bumped: {dep.get('group_id')}:{dep.get('artifact_id')} "
        f"{dep.get('old_version')} -> {dep.get('new_version')}"
        + (f" (property {dep['property']})" if dep.get("property") else "")
        + ".\n"
        "Edit pom.xml (and only pom.xml) minimally so that `mvn validate` passes. "
        "Do not change unrelated dependency versions, do not revert the bump, and "
        "do not run long Maven builds. Reply with one short line describing the fix.\n\n"
        "Maven output:\n"
        f"{_truncate(maven_output)}\n"
    )

    model = model or os.getenv("COPILOT_MODEL", "").strip()
    log(f"  [autofix] Invoking local Copilot CLI (model={model or 'default'}) ...")
    result = _run_with_prompt_file(prompt, project_dir, runner, model, timeout)
    if result.returncode != 0:
        log(f"  [autofix] Copilot CLI exited with code {result.returncode}.")
        return False
    summary = (result.stdout or "").strip().splitlines()
    if summary:
        log(f"  [autofix] Copilot: {summary[-1][:200]}")
    return True


def copilot_fix_child(
    maven_output: str,
    child_dir: Path,
    repo_name: str,
    upgrades: list[dict[str, str]],
    runner: Callable[..., Any],
    log: Callable[[str], None],
    model: str = "",
    timeout: int = 900,
) -> bool:
    """Ask the local Copilot CLI to repair a *child* repo in its build sandbox.

    Unlike the parent fix, source files may legitimately need to change here:
    a child breaks because an upgraded library changed its API, so the child's
    Java code (or its own pom) must be adapted. The parent POM is never edited
    from this call - `child_dir` is an isolated worktree of the child repo.

    Returns True when the CLI exited successfully. The caller re-compiles to
    decide whether the fix actually worked.
    """
    if not copilot_available():
        log(f"  [child-autofix] {repo_name} — Copilot CLI not found on PATH; skipping.")
        return False

    bumps = "\n".join(
        f"  - {item.get('group_id')}:{item.get('artifact_id')} "
        f"{item.get('old_version')} -> {item.get('new_version')}"
        for item in upgrades
    ) or "  (none recorded)"

    prompt = (
        f"You are fixing a Maven compile failure in the '{repo_name}' repository.\n"
        "It consumes a shared parent POM whose dependency versions were just "
        "upgraded:\n"
        f"{bumps}\n\n"
        "The upgrade itself is correct and must NOT be reverted or overridden. "
        "Adapt THIS repository's own source code (and, only if truly required, "
        "its own pom.xml) to the upgraded library APIs so that `mvn compile "
        "-DskipTests` passes.\n"
        "Rules:\n"
        "- Do not pin or downgrade the upgraded versions to make the error go away.\n"
        "- Do not add <dependencyManagement> overrides for the upgraded artifacts.\n"
        "- Make the smallest change that fixes the compile errors.\n"
        "- Do not reformat or refactor unrelated code.\n"
        "- Do not run long Maven builds; a single targeted compile is fine.\n"
        "Reply with one short line describing the fix.\n\n"
        "Maven output:\n"
        f"{_truncate(maven_output)}\n"
    )

    model = model or os.getenv("COPILOT_MODEL", "").strip()
    log(f"  [child-autofix] {repo_name} — invoking local Copilot CLI "
        f"(model={model or 'default'}) ...")
    result = _run_with_prompt_file(prompt, child_dir, runner, model, timeout)
    if result.returncode != 0:
        log(f"  [child-autofix] {repo_name} — Copilot CLI exited with code "
            f"{result.returncode}.")
        return False
    summary = (result.stdout or "").strip().splitlines()
    if summary:
        log(f"  [child-autofix] {repo_name} — Copilot: {summary[-1][:200]}")
    return True
