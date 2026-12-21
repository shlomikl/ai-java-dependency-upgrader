from __future__ import annotations

import concurrent.futures
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

import config
from child_repos import CHILD_REPOS
from dependency_mapper import _find_pom_xml as _find_pom
from exclusions import (
    NON_PRODUCTION_ARTIFACT_IDS,
    NON_PRODUCTION_PLUGIN_IDS,
    NON_PRODUCTION_PROPERTIES,
    SKIP_GROUP_IDS,
    UNSTABLE_VERSION_IGNORE_REGEXES,
    is_prerelease_version,
    is_safe_upgrade_target,
)
from config import (
    BASE_BRANCH,
    DEPENDENCY_UPDATE_PATTERN,
    ENABLE_CHILD_AUTOFIX,
    GITHUB_TOKEN,
    MAX_RETRIES,
    PROJECT_DIR,
    PROPERTY_MANAGED_DEPS,
    REPO,
)
from copilot import (
    COPILOT_PERMISSION_DENIED,
    _get_autofix_disabled_reason,
    ask_llm_for_fix,
    run_copilot_fix,
)
from git_pr import create_child_fix_pr, reset_child_clone, sanitize_branch_fragment
from utils import _maven_env, log, log_section, log_step, run_command, run_command_with_retry, summarize_error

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
    log_section("STEP 1 - Scanning for outdated production dependencies")
    log_step("Running mvn versions:display-dependency-updates", f"project={PROJECT_DIR}")
    cmd = [
        "mvn",
        "versions:display-dependency-updates",
        "-DprocessDependencyManagement=true",
        "-DallowMajorUpdates=false",
        "-Dartifactory.skip=true",
        # First of two independent guards: make Maven itself discard
        # pre-release/variant candidates so they are never even reported.
        "-Dmaven.version.ignore=" + ",".join(UNSTABLE_VERSION_IGNORE_REGEXES),
    ]
    result = run_command(cmd, cwd=PROJECT_DIR, env=_maven_env())
    seen_keys: set[str] = set()
    updates: list[dict[str, str]] = []

    for line in result.stdout.splitlines():
        match = DEPENDENCY_UPDATE_PATTERN.match(line.strip())
        if not match:
            continue
        group_id, artifact_id, old_version, new_version = match.groups()
        if not is_production_dep(group_id, artifact_id):
            log(f"  [skip] {group_id}:{artifact_id} - non-production, excluded")
            continue
        if is_prerelease_version(new_version):
            log(f"  [skip] {group_id}:{artifact_id} - target {new_version} is a pre-release/milestone, excluded")
            continue
        # Second guard: also rejects release-qualifier switches such as
        # 1.18.11 -> 1.18.11-jdk5 or 33.6.0-jre -> 33.6.0-android, which are
        # variants rather than upgrades.
        safe, why = is_safe_upgrade_target(old_version, new_version)
        if not safe:
            log(f"  [skip] {group_id}:{artifact_id} - {why}")
            continue
        prop = PROPERTY_MANAGED_DEPS.get(artifact_id, "")
        if prop in NON_PRODUCTION_PROPERTIES:
            log(f"  [skip] {group_id}:{artifact_id} - property '{prop}' excluded")
            continue
        dedupe_key = prop or f"{group_id}:{artifact_id}"
        if dedupe_key in seen_keys:
            log(f"  [dedup] {group_id}:{artifact_id} already queued via '{dedupe_key}'")
            continue
        seen_keys.add(dedupe_key)
        log(f"  [queued] {group_id}:{artifact_id}  {old_version} -> {new_version}"
            + (f"  (property: {prop})" if prop else ""))
        updates.append(
            {
                "group_id": group_id,
                "artifact_id": artifact_id,
                "old_version": old_version,
                "new_version": new_version,
                "property": prop,
            }
        )

    log(f"Scan complete - {len(updates)} upgrade(s) queued.")
    return updates


def bump_version(group_id: str, artifact_id: str, new_version: str) -> str:
    prop = PROPERTY_MANAGED_DEPS.get(artifact_id, "")
    if prop:
        log_step(f"Bumping via property '{prop}'", f"newVersion={new_version}")
        cmd = [
            "mvn",
            "versions:set-property",
            f"-Dproperty={prop}",
            f"-DnewVersion={new_version}",
            "-DgenerateBackupPoms=false",
            "-Dartifactory.skip=true",
        ]
    else:
        log_step(f"Bumping {group_id}:{artifact_id} directly", f"newVersion={new_version}")
        cmd = [
            "mvn",
            "versions:use-dep-version",
            f"-Dincludes={group_id}:{artifact_id}",
            f"-DdepVersion={new_version}",
            "-DforceVersion=true",
            "-DgenerateBackupPoms=false",
            "-Dartifactory.skip=true",
        ]
    run_command(cmd, cwd=PROJECT_DIR, env=_maven_env())
    log(f"Version bump applied successfully.")
    return prop


def install_parent_locally() -> None:
    log_step("Installing parent POM into local Maven repository (-DskipTests)")
    run_command(
        ["mvn", "install", "-DskipTests", "-Dartifactory.skip=true"],
        cwd=PROJECT_DIR,
        env=_maven_env(),
    )
    log("Parent installed successfully.")

def validate_and_fix_parent() -> bool:
    log_step("Validating parent POM", f"max_retries={MAX_RETRIES}")
    for attempt in range(1, MAX_RETRIES + 1):
        log(f"  Validation attempt {attempt}/{MAX_RETRIES} ...")
        result = run_command(
            ["mvn", "validate", "-Dartifactory.skip=true"],
            cwd=PROJECT_DIR,
            check=False,
            env=_maven_env(),
        )
        if result.returncode == 0:
            log("  Parent validation PASSED.")
            return True

        log(f"  Parent validation FAILED on attempt {attempt}/{MAX_RETRIES}.")
        combined_errors = f"{result.stdout}\n{result.stderr}"
        log("  Fetching current pom.xml diff for LLM context ...")
        diff = run_command(["git", "diff", "--", "pom.xml"], cwd=PROJECT_DIR).stdout
        patch_text = ask_llm_for_fix(combined_errors, diff)

        patch_dir = Path(tempfile.mkdtemp(prefix="parent-fix-", dir=tempfile.gettempdir()))
        try:
            patch_file = patch_dir / "fix.patch"
            patch_file.write_text(patch_text, encoding="utf-8")
            log(f"  Applying LLM-generated patch ({len(patch_text)} chars) ...")
            apply_result = run_command(
                ["patch", "-p1", "-i", str(patch_file)],
                cwd=PROJECT_DIR,
                check=False,
            )
            if apply_result.returncode != 0:
                log("  LLM patch did not apply cleanly - stopping auto-fix loop.")
                return False
            log("  Patch applied cleanly - re-running validation.")
        finally:
            shutil.rmtree(patch_dir, ignore_errors=True)

    log(f"  Exhausted {MAX_RETRIES} validation attempt(s) - giving up.")
    return False

def validate_child_repo(
    repo_info: dict[str, Any],
    clone_dir: Path,
    *,
    prepared_status: str = "ready",
    group_id: str = "",
    artifact_id: str = "",
    property_name: str = "",
    new_version: str = "",
) -> dict[str, str]:
    """Validate a child repo using a **pre-existing** persistent clone.

    The clone must have been created by ``prepare_child_workspaces`` before
    this call.  This function does **not** clone or delete the directory —
    the caller owns the lifetime of *clone_dir*.

    Before each use the clone is reset to a pristine checkout of its base
    branch via ``reset_child_clone`` so that a prior iteration's autofix
    branch/commit cannot contaminate this compile.

    SECURITY_NOTE: All subprocess calls use argument lists (no shell=True).
    The persistent clone dir is NOT removed here; ``main()`` removes the
    entire workspace root once at run end via ``shutil.rmtree``.
    """
    repo_name = repo_info["name"]
    repo_slug = repo_info["repo"]
    branch = repo_info["branch"]

    # If the pre-clone already failed, surface the failure without touching
    # the (potentially non-existent) clone dir.
    if prepared_status == "clone-failed":
        log(f"  [child] {repo_slug} - skipping (clone pre-failed during workspace preparation)")
        return {
            "name": repo_name,
            "repo": repo_slug,
            "branch": branch,
            "status": "clone-failed",
            "error_summary": "Clone failed during workspace preparation.",
            "autofix_status": "not-attempted",
            "autofix_pr_url": "",
        }

    # Reset the clone to a pristine state before each use so that a prior
    # iteration's autofix branch / uncommitted changes cannot contaminate
    # this dependency's compile.
    # SECURITY_NOTE: git commands use argument lists only (no shell=True).
    shallow = not ENABLE_CHILD_AUTOFIX
    reset_ok = reset_child_clone(clone_dir, branch, shallow=shallow)
    if not reset_ok:
        log(f"  [child] {repo_slug} - SKIPPED (clone reset to {branch} failed)")
        return {
            "name": repo_name,
            "repo": repo_slug,
            "branch": branch,
            "status": "failed",
            "error_summary": "Failed to reset persistent clone to pristine state.",
            "autofix_status": "not-attempted",
            "autofix_pr_url": "",
        }

    try:
        configured_pom_path = repo_info.get("pom_path", ".") or "."
        configured_pom_dir = clone_dir / configured_pom_path
        configured_pom_file = configured_pom_dir / "pom.xml"
        if configured_pom_file.is_file():
            pom_dir = configured_pom_dir
            resolved_pom_path = os.path.relpath(pom_dir, clone_dir)
        else:
            discovered_pom = _find_pom(str(clone_dir), configured_pom_path)
            if not discovered_pom:
                log(
                    f"  [child] {repo_slug} - pom.xml not found after clone "
                    f"(configured pom_path='{configured_pom_path}')"
                )
                return {
                    "name": repo_name,
                    "repo": repo_slug,
                    "branch": branch,
                    "status": "failed",
                    "error_summary": (
                        f"pom.xml not found in cloned repository (configured pom_path='{configured_pom_path}')"
                    ),
                    "autofix_status": "not-attempted",
                    "autofix_pr_url": "",
                }
            pom_dir = Path(discovered_pom).parent
            resolved_pom_path = os.path.relpath(pom_dir, clone_dir)
            if os.path.normpath(resolved_pom_path) != os.path.normpath(configured_pom_path):
                log(
                    f"  [child] NOTE: {repo_slug} - discovered pom.xml at "
                    f"'{resolved_pom_path}' (configured pom_path='{configured_pom_path}')"
                )
        if resolved_pom_path == ".":
            resolved_pom_path = "."
        if not pom_dir.is_dir():
            log(
                f"  [child] {repo_slug} - pom directory '{resolved_pom_path}' not found "
                f"after clone (expected: {pom_dir})"
            )
            return {
                "name": repo_name,
                "repo": repo_slug,
                "branch": branch,
                "status": "failed",
                "error_summary": (
                    f"pom directory '{resolved_pom_path}' not found in cloned repository"
                ),
                "autofix_status": "not-attempted",
                "autofix_pr_url": "",
            }
        log(f"  [child] Compiling {repo_slug} (pom_path={resolved_pom_path}) ...")
        compile_result = run_command(
            ["mvn", "compile", "-DskipTests", "-Dartifactory.skip=true"],
            cwd=pom_dir,
            check=False,
            env=_maven_env(),
        )

        if compile_result.returncode == 0:
            log(f"  [child] {repo_slug} - compile PASSED")
            return {
                "name": repo_name,
                "repo": repo_slug,
                "branch": branch,
                "status": "passed",
                "error_summary": "",
                "autofix_status": "not-needed",
                "autofix_pr_url": "",
            }

        log(f"  [child] {repo_slug} - compile FAILED")
        compile_errors = f"{compile_result.stdout}\n{compile_result.stderr}"
        if not ENABLE_CHILD_AUTOFIX:
            return {
                "name": repo_name,
                "repo": repo_slug,
                "branch": branch,
                "status": "failed",
                "error_summary": summarize_error(compile_errors),
                "autofix_status": "disabled",
                "autofix_pr_url": "",
            }
        if not config.CHILD_AUTOFIX_AVAILABLE:
            log(f"  [child] {repo_slug} - skipping Copilot auto-fix (preflight unavailable)")
            return {
                "name": repo_name,
                "repo": repo_slug,
                "branch": branch,
                "status": "failed",
                "error_summary": summarize_error(compile_errors),
                "autofix_status": "disabled-preflight",
                "autofix_pr_url": "",
            }
        # If a prior iteration already tripped the auto-fix circuit breaker
        # (e.g. Copilot permission/access denied), do not attempt again.
        disabled_reason = _get_autofix_disabled_reason()
        if disabled_reason:
            log(
                f"  [child] {repo_slug} - skipping Copilot auto-fix "
                f"(auto-fix disabled for this run: {disabled_reason[:200]})"
            )
            return {
                "name": repo_name,
                "repo": repo_slug,
                "branch": branch,
                "status": "failed",
                "error_summary": summarize_error(compile_errors),
                "autofix_status": "disabled-permission-denied",
                "autofix_pr_url": "",
            }

        log(
            f"  [child] {repo_slug} - attempting Copilot CLI compile auto-fix "
            f"(max_retries={MAX_RETRIES})"
        )
        latest_errors = compile_errors
        try:
            for attempt in range(1, MAX_RETRIES + 1):
                log(f"  [child] {repo_slug} - autofix attempt {attempt}/{MAX_RETRIES}")
                fix_outcome = run_copilot_fix(
                    str(clone_dir),
                    group_id,
                    artifact_id,
                    new_version,
                    property_name,
                    latest_errors,
                    repo_slug=repo_slug,
                    attempt=attempt,
                    max_retries=MAX_RETRIES,
                )
                # A Copilot permission/access denial is terminal for the whole
                # run: stop retrying immediately instead of exhausting all
                # attempts against the same unauthorized token.
                if fix_outcome == COPILOT_PERMISSION_DENIED:
                    log(
                        f"  [child] {repo_slug} - Copilot permission/access denied; "
                        "aborting further auto-fix attempts for this run."
                    )
                    return {
                        "name": repo_name,
                        "repo": repo_slug,
                        "branch": branch,
                        "status": "failed",
                        "error_summary": summarize_error(latest_errors),
                        "autofix_status": "permission-denied",
                        "autofix_pr_url": "",
                    }
                if not fix_outcome:
                    continue

                compile_result = run_command(
                    ["mvn", "compile", "-DskipTests", "-Dartifactory.skip=true"],
                    cwd=pom_dir,
                    check=False,
                    env=_maven_env(),
                )
                if compile_result.returncode == 0:
                    pr_result = create_child_fix_pr(
                        repo_info,
                        clone_dir,
                        artifact_id,
                        new_version,
                        latest_errors,
                    )
                    status = (
                        "autofix-pr-created"
                        if pr_result["status"] == "pr-created"
                        else ("passed" if pr_result["status"] == "pr-tool-missing" else "failed")
                    )
                    if pr_result["status"] == "pr-created":
                        log(
                            f"  [child] {repo_slug} - compile fixed, PR opened: "
                            f"{pr_result['pr_url'] or '(url unavailable)'}"
                        )
                    elif pr_result["status"] == "pr-tool-missing":
                        log(
                            f"  [child] {repo_slug} - compile fixed; branch pushed, "
                            "open PR manually (gh unavailable)."
                        )
                    else:
                        log(
                            f"  [child] {repo_slug} - compile fixed but PR flow failed: "
                            f"{pr_result['status']}"
                        )
                    return {
                        "name": repo_name,
                        "repo": repo_slug,
                        "branch": branch,
                        "status": status,
                        "error_summary": summarize_error(latest_errors),
                        "autofix_status": pr_result["status"],
                        "autofix_pr_url": pr_result["pr_url"],
                    }
                latest_errors = f"{compile_result.stdout}\n{compile_result.stderr}"
        except Exception as exc:
            log(f"  [child] {repo_slug} - autofix exception: {summarize_error(str(exc), limit=300)}")
            return {
                "name": repo_name,
                "repo": repo_slug,
                "branch": branch,
                "status": "failed",
                "error_summary": summarize_error(latest_errors),
                "autofix_status": "attempt-error",
                "autofix_pr_url": "",
            }
        return {
            "name": repo_name,
            "repo": repo_slug,
            "branch": branch,
            "status": "failed",
            "error_summary": summarize_error(latest_errors),
            "autofix_status": "attempted-no-fix",
            "autofix_pr_url": "",
        }
    except Exception as exc:
        log(
            f"  [child] {repo_slug} - unexpected error during validation: "
            f"{summarize_error(str(exc), limit=300)}"
        )
        return {
            "name": repo_name,
            "repo": repo_slug,
            "branch": branch,
            "status": "failed",
            "error_summary": summarize_error(str(exc)),
            "autofix_status": "not-attempted",
            "autofix_pr_url": "",
        }
    # NOTE: No finally: shutil.rmtree — the persistent clone is reused across
    # iterations and is removed once at run end by main().


def validate_affected_children(
    affected_repo_names: list[str],
    *,
    group_id: str = "",
    artifact_id: str = "",
    property_name: str = "",
    new_version: str = "",
    workspace: "dict[str, dict[str, Any]] | None" = None,
) -> list[dict[str, str]]:
    """Validate only the child repos whose names appear in *affected_repo_names*.

    Filters CHILD_REPOS to the requested subset, then runs compile validation
    in parallel (max 6 workers).

    If *workspace* is provided (a pre-prepared mapping from repo name to
    workspace-state dict returned by ``prepare_child_workspaces``), the
    persistent clone dirs are reused and **no temp dir is created or deleted
    by this call** — the caller owns the lifetime of those clones.

    If *workspace* is ``None`` (standalone / legacy call), a local workspace
    is created for this call and removed when the call returns.

    If *affected_repo_names* is empty, returns an empty list immediately.
    """
    repos_to_validate = [r for r in CHILD_REPOS if r["name"] in affected_repo_names]
    if not repos_to_validate:
        log("  No affected child repos to validate - skipping.")
        return []

    child_count = len(repos_to_validate)
    log_step(
        f"Validating {child_count} affected child repo(s) in parallel",
        "max_workers=6",
    )

    # When no workspace is supplied, create a local one for this call only.
    # SECURITY_NOTE: the local workspace is cleaned up in the finally block.
    _owns_workspace = workspace is None
    _local_work_root: Path | None = None
    effective_workspace: dict[str, dict[str, Any]]
    if _owns_workspace:
        _local_work_root = Path(
            tempfile.mkdtemp(prefix="child-repos-", dir=tempfile.gettempdir())
        )
        effective_workspace = prepare_child_workspaces(
            [r["name"] for r in repos_to_validate], _local_work_root
        )
    else:
        effective_workspace = workspace  # type: ignore[assignment]

    try:
        results: list[dict[str, str]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
            future_to_repo = {
                executor.submit(
                    validate_child_repo,
                    repo_info,
                    effective_workspace.get(repo_info["name"], {}).get(
                        "clone_dir", _local_work_root / repo_info["name"]
                        if _local_work_root else Path("/nonexistent")
                    ),
                    prepared_status=effective_workspace.get(
                        repo_info["name"], {}
                    ).get("status", "clone-failed"),
                    group_id=group_id,
                    artifact_id=artifact_id,
                    property_name=property_name,
                    new_version=new_version,
                ): repo_info
                for repo_info in repos_to_validate
            }
            for future in concurrent.futures.as_completed(future_to_repo):
                result = future.result()
                results.append(result)
                done = len(results)
                log(
                    f"  Progress: {done}/{child_count} child repo(s) finished "
                    f"(last: {result['repo']} - {result['status']})"
                )
        results.sort(key=lambda item: item["name"].lower())
        passed = sum(1 for r in results if r["status"] == "passed")
        autofix_pr_created = sum(1 for r in results if r["status"] == "autofix-pr-created")
        failed = child_count - passed - autofix_pr_created
        log(f"Child validation complete - {passed} passed, {failed} failed.")
        if autofix_pr_created:
            log(f"  Child autofix PRs created: {autofix_pr_created}")
        return results
    finally:
        # Only clean up if we own the workspace (standalone/legacy call path).
        if _owns_workspace and _local_work_root is not None:
            shutil.rmtree(_local_work_root, ignore_errors=True)


def validate_all_children(
    workspace: "dict[str, dict[str, Any]] | None" = None,
) -> list[dict[str, str]]:
    """Validate all child repos (used as fallback when dependency map is unavailable)."""
    child_count = len(CHILD_REPOS)
    log_step(
        f"Validating {child_count} child repo(s) in parallel",
        "max_workers=6",
    )
    return validate_affected_children(
        [r["name"] for r in CHILD_REPOS],
        workspace=workspace,
    )

def ensure_repo_state() -> None:
    if not (PROJECT_DIR / "pom.xml").exists():
        raise AgentError(f"No pom.xml found in project directory: {PROJECT_DIR}")
