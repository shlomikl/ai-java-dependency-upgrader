from __future__ import annotations

import datetime
import concurrent.futures
import json
import os
import re
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from child_repos import CHILD_REPOS
from config import BASE_BRANCH, DEFAULT_PR_LABELS, ENABLE_CHILD_AUTOFIX, GITHUB_TOKEN, PROJECT_DIR, REPO
from report import build_batch_pr_body
from utils import log, log_step, redact_sensitive, run_command, run_command_with_retry, summarize_error

def _extract_pr_url(pr_output: str) -> str:
    for line in pr_output.splitlines():
        candidate = line.strip()
        if candidate.startswith("http://") or candidate.startswith("https://"):
            return candidate
    return ""


def _github_api_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    *,
    timeout: int = 20,
) -> tuple[int, dict[str, Any] | list[Any] | None, dict[str, str]]:
    """Perform a GitHub REST API request and return (status, parsed_json, headers).

    SECURITY_NOTE: GITHUB_TOKEN is sent ONLY in the Authorization header over
    HTTPS with certificate verification; it is NEVER logged or placed on a
    command line.
    """
    data = None
    headers = {
        "Authorization": "Bearer " + GITHUB_TOKEN,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    request = urllib.request.Request(
        url,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body_text = response.read().decode("utf-8")
            parsed_body = json.loads(body_text) if body_text.strip() else None
            return response.getcode(), parsed_body, dict(response.headers.items())
    except urllib.error.HTTPError as exc:
        parsed_body: dict[str, Any] | list[Any] | None = None
        try:
            raw_error = exc.read().decode("utf-8", errors="replace")
            if raw_error.strip():
                parsed_body = json.loads(raw_error)
        except (json.JSONDecodeError, UnicodeDecodeError):
            parsed_body = None
        return exc.code, parsed_body, dict(exc.headers.items()) if exc.headers else {}


def _api_error_mentions_existing_pr(body: dict[str, Any] | list[Any] | None) -> bool:
    if isinstance(body, dict):
        message = str(body.get("message", "")).lower()
        if "pull request already exists" in message:
            return True
        for entry in body.get("errors", []):
            if isinstance(entry, dict):
                candidate = str(entry.get("message", "")).lower()
            else:
                candidate = str(entry).lower()
            if "pull request already exists" in candidate:
                return True
    elif isinstance(body, list):
        return any("pull request already exists" in str(item).lower() for item in body)
    return False


def _open_or_update_pr_via_api(
    repo_slug: str,
    head_branch: str,
    base_branch: str,
    title: str,
    body: str,
    labels: tuple[str, ...] | list[str] | None = None,
) -> tuple[bool, str] | None:
    """Create or update a PR via GitHub REST API.

    Returns (True, html_url) on success, (False, "") on definitive API failure,
    and None if no GITHUB_TOKEN is available so callers can fall back to gh.

    SECURITY_NOTE: token only in Authorization header over HTTPS (cert
    verification); never logged/argv. All error text is redacted/summarized.
    """
    token = (GITHUB_TOKEN or "").strip()
    if not token:
        return None

    if "/" not in repo_slug:
        log(f"  [warn] Invalid repository slug for PR API call: {summarize_error(repo_slug, limit=120)}")
        return False, ""
    owner, repo_name = repo_slug.split("/", 1)
    base_url = f"https://api.github.com/repos/{owner}/{repo_name}"

    def find_existing_open_pr() -> tuple[int | None, str]:
        query = urllib.parse.urlencode(
            {
                "head": f"{owner}:{head_branch}",
                "base": base_branch,
                "state": "open",
            }
        )
        status, response_body, headers = _github_api_json(
            "GET",
            f"{base_url}/pulls?{query}",
            timeout=20,
        )
        if status != 200 or not isinstance(response_body, list):
            request_id = headers.get("x-github-request-id", "-")
            log(
                "  [warn] GitHub REST PR lookup failed "
                f"(status={status}, request-id={request_id}) for {repo_slug}."
            )
            return None, ""
        if not response_body:
            return None, ""
        first = response_body[0] if isinstance(response_body[0], dict) else {}
        try:
            return int(first.get("number")), str(first.get("html_url", "") or "")
        except (TypeError, ValueError):
            return None, str(first.get("html_url", "") or "")

    def apply_labels_non_fatal(pr_number: int) -> None:
        for label in labels or ():
            try:
                status, _, headers = _github_api_json(
                    "POST",
                    f"{base_url}/issues/{pr_number}/labels",
                    payload={"labels": [label]},
                    timeout=20,
                )
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                log(
                    f"  [warn] Could not add label '{label}' via REST API: "
                    f"{summarize_error(str(exc), limit=300)}"
                )
                continue
            if status not in {200, 201}:
                request_id = headers.get("x-github-request-id", "-")
                log(
                    f"  [warn] Could not add label '{label}' via REST API "
                    f"(status={status}, request-id={request_id}); label may not exist in the repo."
                )

    try:
        existing_pr_number, existing_pr_url = find_existing_open_pr()
        if existing_pr_number is not None:
            patch_status, _, patch_headers = _github_api_json(
                "PATCH",
                f"{base_url}/pulls/{existing_pr_number}",
                payload={"title": title, "body": body},
                timeout=20,
            )
            if patch_status not in {200, 201}:
                request_id = patch_headers.get("x-github-request-id", "-")
                log(
                    f"  [warn] PR #{existing_pr_number} update via REST returned status={patch_status} "
                    f"(request-id={request_id}); PR body may be stale but run continues."
                )
            apply_labels_non_fatal(existing_pr_number)
            return True, existing_pr_url

        create_status, create_body, create_headers = _github_api_json(
            "POST",
            f"{base_url}/pulls",
            payload={
                "title": title,
                "head": head_branch,
                "base": base_branch,
                "body": body,
            },
            timeout=20,
        )
        if create_status == 201 and isinstance(create_body, dict):
            created_url = str(create_body.get("html_url", "") or "")
            pr_number = create_body.get("number")
            if isinstance(pr_number, int):
                apply_labels_non_fatal(pr_number)
            return True, created_url

        if create_status == 422 and _api_error_mentions_existing_pr(create_body):
            existing_pr_number, existing_pr_url = find_existing_open_pr()
            if existing_pr_number is not None:
                apply_labels_non_fatal(existing_pr_number)
                return True, existing_pr_url

        request_id = create_headers.get("x-github-request-id", "-")
        create_error_text = summarize_error(json.dumps(create_body or {}), limit=300)
        log(
            "  [warn] GitHub REST PR create/update failed "
            f"(status={create_status}, request-id={request_id}): {create_error_text}"
        )
        return False, ""
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        log(f"  [warn] GitHub REST PR create/update error: {summarize_error(str(exc), limit=300)}")
        return False, ""


def _gh_pr_write_with_body(
    args_without_body: list[str],
    body: str,
    cwd: Path,
) -> subprocess.CompletedProcess[str]:
    """Invoke gh with --body-file using a temporary UTF-8 markdown file.

    SECURITY_NOTE: Uses argument-list subprocess calls only; gh reads the token
    from the environment, and the temporary file contains only already-redacted
    markdown content generated by this agent.
    """
    body_dir = Path(tempfile.mkdtemp(prefix="gh-pr-body-", dir=tempfile.gettempdir()))
    try:
        body_path = body_dir / "body.md"
        body_path.write_text(body, encoding="utf-8")
        return run_command(
            [*args_without_body, "--body-file", str(body_path)],
            cwd=cwd,
            check=False,
        )
    finally:
        shutil.rmtree(body_dir, ignore_errors=True)


def create_child_fix_pr(
    repo_info: dict[str, Any],
    clone_target: Path,
    artifact_id: str,
    new_version: str,
    compile_error: str,
) -> dict[str, str]:
    repo_slug = repo_info["repo"]
    base_branch = repo_info["branch"]
    repo_fragment = sanitize_branch_fragment(repo_info["name"]).lower()
    artifact_fragment = sanitize_branch_fragment(artifact_id or "dependency").lower()
    version_fragment = sanitize_branch_fragment(new_version or "unknown").lower()
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
    fix_branch = f"deps/child-autofix-{repo_fragment}-{artifact_fragment}-{version_fragment}-{timestamp}"

    # SECURITY_NOTE: Always create and push a dedicated non-base branch for
    # child fixes; this agent never pushes to protected/base branches and never
    # merges PRs automatically.
    run_command(["git", "checkout", "-B", fix_branch], cwd=clone_target)
    run_command(["git", "add", "-A"], cwd=clone_target)
    commit_check = run_command(
        ["git", "diff", "--cached", "--quiet"],
        cwd=clone_target,
        check=False,
        capture_output=False,
    )
    if commit_check.returncode == 0:
        return {
            "status": "no-changes",
            "pr_url": "",
            "error_summary": "Autofix generated no file changes.",
        }

    run_command(["git", "config", "user.name", "dependency-upgrade-agent"], cwd=clone_target)
    run_command(
        ["git", "config", "user.email", "dependency-upgrade-agent@users.noreply.github.com"],
        cwd=clone_target,
    )

    commit_message = (
        f"fix: compile break after parent {artifact_id or 'dependency'} "
        f"upgrade to {new_version or 'unknown'}"
    )
    run_command(["git", "commit", "-m", commit_message], cwd=clone_target)
    push_result = run_command(
        ["git", "push", "--force-with-lease", "-u", "origin", fix_branch],
        cwd=clone_target,
        check=False,
    )
    if push_result.returncode != 0:
        return {
            "status": "push-failed",
            "pr_url": "",
            "error_summary": summarize_error(f"{push_result.stdout}\n{push_result.stderr}"),
        }

    title = (
        f"fix(deps): compile fix after parent "
        f"{artifact_id or 'dependency'} upgrade to {new_version or 'unknown'}"
    )
    body = "\n".join(
        [
            "## Automated Child Compile Auto-fix",
            "",
            f"- Parent dependency upgrade: `{artifact_id or 'unknown'}` -> `{new_version or 'unknown'}`",
            f"- Base branch: `{base_branch}`",
            f"- Generated by: `HON-HCE/cyber-java-parent` dependency-upgrade agent",
            "",
            "### Compile Error Summary",
            "```text",
            summarize_error(compile_error),
            "```",
            "",
            "### Required Human Review",
            "- [ ] Review generated code changes for correctness",
            "- [ ] Run repository-specific CI and integration tests",
            "- [ ] Merge only after manual approval",
        ]
    )

    api_result = _open_or_update_pr_via_api(
        repo_slug,
        fix_branch,
        base_branch,
        title,
        body,
        DEFAULT_PR_LABELS,
    )
    if api_result is not None:
        ok, pr_url = api_result
        if ok:
            return {
                "status": "pr-created",
                "pr_url": pr_url,
                "error_summary": "",
            }
        return {
            "status": "pr-failed",
            "pr_url": "",
            "error_summary": "GitHub REST API PR create/update failed.",
        }

    try:
        pr_result = _gh_pr_write_with_body(
            [
                "gh",
                "pr",
                "create",
                "--repo",
                repo_slug,
                "--base",
                base_branch,
                "--head",
                fix_branch,
                "--title",
                title,
            ],
            body,
            clone_target,
        )
    except FileNotFoundError:
        log(
            f"  [warn] gh CLI not found. Child branch '{fix_branch}' was pushed; "
            f"open a PR manually for {repo_slug}."
        )
        return {
            "status": "pr-tool-missing",
            "pr_url": "",
            "error_summary": "Branch pushed; open PR manually (gh CLI unavailable).",
        }
    if pr_result.returncode != 0:
        return {
            "status": "pr-failed",
            "pr_url": "",
            "error_summary": summarize_error(f"{pr_result.stdout}\n{pr_result.stderr}"),
        }

    created_url = _extract_pr_url(pr_result.stdout)
    for label in DEFAULT_PR_LABELS:
        try:
            label_result = run_command(
                ["gh", "pr", "edit", fix_branch, "--repo", repo_slug, "--add-label", label],
                cwd=clone_target,
                check=False,
            )
        except FileNotFoundError:
            break
        if label_result.returncode != 0:
            log(
                f"  [warn] Could not add label '{label}' to child PR on branch '{fix_branch}' "
                f"(rc={label_result.returncode}); label may not exist in the repo."
            )

    return {
        "status": "pr-created",
        "pr_url": created_url,
        "error_summary": "",
    }


def reset_child_clone(
    clone_dir: Path,
    base_branch: str,
    *,
    shallow: bool = False,
) -> bool:
    """Reset a persistent clone to a pristine checkout of *base_branch*.

    Runs (all as argument-list subprocess calls, ``check=False``):
      1. ``git checkout -f <base_branch>``          — switch to base branch
      2. ``git reset --hard origin/<base_branch>``  — sync with remote ref
         (falls back to ``git reset --hard`` for shallow clones where the
         remote-tracking ref may be absent)
      3. ``git clean -fdx``                         — drop untracked files / build output
      4. Delete any local ``deps/child-autofix-*`` branches so branch names
         created by a prior autofix attempt do not collide on reuse.

    Returns ``True`` if the reset succeeded well enough for a compile, or
    ``False`` if it failed badly enough that this iteration should be skipped.

    SECURITY_NOTE: All git commands use argument lists only (no shell=True).
    """
    log(f"  [workspace] Resetting clone at {clone_dir.name} to {base_branch} ...")

    # Step 1: checkout base branch (force to handle dirty working tree)
    checkout_result = run_command(
        ["git", "checkout", "-f", base_branch],
        cwd=clone_dir,
        check=False,
    )
    if checkout_result.returncode != 0:
        log(
            f"  [workspace] Reset step 1 (checkout -f {base_branch}) failed: "
            f"{summarize_error(checkout_result.stderr, limit=200)}"
        )
        return False

    # Step 2: hard reset — use remote-tracking ref when available (full clone),
    # fall back to a plain reset for shallow clones.
    if not shallow:
        reset_result = run_command(
            ["git", "reset", "--hard", f"origin/{base_branch}"],
            cwd=clone_dir,
            check=False,
        )
        if reset_result.returncode != 0:
            # Fallback: reset without remote ref (e.g. remote ref unavailable)
            reset_result = run_command(
                ["git", "reset", "--hard"],
                cwd=clone_dir,
                check=False,
            )
    else:
        # Shallow clone: origin/<base_branch> may not exist; plain reset is enough.
        reset_result = run_command(
            ["git", "reset", "--hard"],
            cwd=clone_dir,
            check=False,
        )
    if reset_result.returncode != 0:
        log(
            f"  [workspace] Reset step 2 (reset --hard) failed: "
            f"{summarize_error(reset_result.stderr, limit=200)}"
        )
        return False

    # Step 3: clean untracked files and build output
    clean_result = run_command(
        ["git", "clean", "-fdx"],
        cwd=clone_dir,
        check=False,
    )
    if clean_result.returncode != 0:
        # Non-fatal: log but continue; subsequent compile may still succeed.
        log(
            f"  [workspace] Reset step 3 (clean -fdx) failed (non-fatal): "
            f"{summarize_error(clean_result.stderr, limit=200)}"
        )

    # Step 4: remove any local deps/child-autofix-* branches left by a prior
    # autofix iteration so branch names don't collide on the next attempt.
    if not shallow:
        list_result = run_command(
            ["git", "branch", "--list", "deps/child-autofix-*"],
            cwd=clone_dir,
            check=False,
        )
        if list_result.returncode == 0 and list_result.stdout.strip():
            for local_branch in list_result.stdout.splitlines():
                b = local_branch.strip().lstrip("* ")
                if b:
                    run_command(
                        ["git", "branch", "-D", b],
                        cwd=clone_dir,
                        check=False,
                    )
                    log(f"  [workspace] Deleted stale local branch: {b}")

    log(f"  [workspace] Reset complete for {clone_dir.name}.")
    return True


def prepare_child_workspaces(
    child_repo_names: list[str],
    work_root: Path,
) -> dict[str, dict[str, Any]]:
    """Clone each affected child repo once into *work_root*, in parallel.

    Returns a mapping of ``repo_name -> workspace-state`` dict::

        {
            "repo_info":  dict,           # entry from CHILD_REPOS
            "clone_dir":  Path,           # location of the persistent clone
            "status":     "ready" | "clone-failed",
            "error":      str,            # non-empty only on clone-failed
        }

    Clone depth:
    - ``ENABLE_CHILD_AUTOFIX=True``  → full clone (no ``--depth=1``) so the
      child-autofix path can create a branch and push it.
    - ``ENABLE_CHILD_AUTOFIX=False`` → shallow ``--depth=1`` clone (leaner).

    Clone failures are recorded as ``status="clone-failed"`` and are **non-
    fatal** — the rest of the run proceeds.  A repo with ``clone-failed``
    status will produce a ``clone-failed`` validation result when reached.

    SECURITY_NOTE: GITHUB_TOKEN is embedded only in the git remote URL, which
    is passed as a single argument-list element — never shell-interpolated or
    written to logs (``redact_sensitive`` strips it from all output).
    """
    repos_to_clone = [r for r in CHILD_REPOS if r["name"] in child_repo_names]
    if not repos_to_clone:
        log("  No child repos to pre-clone.")
        return {}

    shallow = not ENABLE_CHILD_AUTOFIX
    depth_note = "--depth=1 (shallow)" if shallow else "full clone"
    log_step(
        f"Pre-cloning {len(repos_to_clone)} child repo(s) into persistent workspace",
        f"depth={depth_note}, max_workers=6",
    )

    def _clone_one(repo_info: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        repo_name = repo_info["name"]
        repo_slug = repo_info["repo"]
        branch = repo_info["branch"]
        clone_target = work_root / repo_name
        log(f"  [workspace] Cloning {repo_slug}@{branch} ({depth_note}) ...")
        clone_args: list[str] = ["git", "clone"]
        if shallow:
            clone_args += ["--depth=1"]
        clone_args += [
            "--branch", branch,
            # SECURITY_NOTE: token in URL arg only — never logged or shell-expanded
            f"https://x-access-token:{GITHUB_TOKEN}@github.com/{repo_slug}.git",
            str(clone_target),
        ]
        clone_result = run_command_with_retry(
            clone_args,
            check=False,
            max_retries=3,
        )
        if clone_result.returncode != 0:
            log(
                f"  [workspace] CLONE FAILED for {repo_slug}@{branch} "
                f"(rc={clone_result.returncode})"
            )
            log(f"          Error: {summarize_error(clone_result.stderr, limit=200)}")
            return repo_name, {
                "repo_info": repo_info,
                "clone_dir": clone_target,
                "status": "clone-failed",
                "error": summarize_error(
                    f"{clone_result.stdout}\n{clone_result.stderr}"
                ),
            }
        log(f"  [workspace] Cloned {repo_slug} OK -> {clone_target}")
        return repo_name, {
            "repo_info": repo_info,
            "clone_dir": clone_target,
            "status": "ready",
            "error": "",
        }

    workspace: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as executor:
        future_map = {
            executor.submit(_clone_one, repo_info): repo_info
            for repo_info in repos_to_clone
        }
        for future in concurrent.futures.as_completed(future_map):
            repo_name, state = future.result()
            workspace[repo_name] = state

    ready = sum(1 for s in workspace.values() if s["status"] == "ready")
    failed_count = len(workspace) - ready
    log(
        f"Child workspaces prepared: {ready} ready"
        + (f", {failed_count} failed" if failed_count else "")
        + "."
    )
    return workspace

def _upsert_parent_pr(branch: str, title: str, body: str) -> tuple[bool, str]:
    """Create or update a parent repo PR for *branch* (idempotent, non-fatal)."""
    api_result = _open_or_update_pr_via_api(
        REPO,
        branch,
        BASE_BRANCH,
        title,
        body,
        DEFAULT_PR_LABELS,
    )
    if api_result is not None:
        ok, pr_url = api_result
        if ok:
            log(
                f"Pull request created/updated successfully on branch '{branch}'."
                + (f" URL: {pr_url}" if pr_url else "")
            )
        return api_result

    try:
        check_result = run_command(
            [
                "gh", "pr", "list",
                "--repo", REPO,
                "--head", branch,
                "--state", "open",
                "--json", "number,url",
            ],
            cwd=PROJECT_DIR,
            check=False,
        )
    except FileNotFoundError:
        log("  [warn] gh CLI not found; parent branch pushed but PR must be opened manually.")
        return False, ""

    existing_pr_number: int | None = None
    existing_pr_url = ""
    if check_result.returncode == 0 and check_result.stdout.strip():
        try:
            prs = json.loads(check_result.stdout)
            if prs:
                existing_pr_number = int(prs[0]["number"])
                existing_pr_url = str(prs[0].get("url", ""))
        except (json.JSONDecodeError, IndexError, KeyError, ValueError):
            pass

    if existing_pr_number is not None:
        log(
            f"  Open PR #{existing_pr_number} already exists for branch '{branch}'"
            + (f" ({existing_pr_url})" if existing_pr_url else "")
            + ". Updating instead of creating."
        )
        try:
            edit_result = _gh_pr_write_with_body(
                [
                    "gh", "pr", "edit", str(existing_pr_number),
                    "--repo", REPO,
                    "--title", title,
                ],
                body,
                PROJECT_DIR,
            )
        except FileNotFoundError:
            log("  [warn] gh CLI not found while updating parent PR; branch remains pushed.")
            return False, existing_pr_url
        if edit_result.returncode != 0:
            log(
                f"  [warn] PR #{existing_pr_number} update returned rc={edit_result.returncode}; "
                "PR body may be stale but run continues."
            )
        for label in DEFAULT_PR_LABELS:
            try:
                label_result = run_command(
                    ["gh", "pr", "edit", str(existing_pr_number), "--repo", REPO, "--add-label", label],
                    cwd=PROJECT_DIR,
                    check=False,
                )
            except FileNotFoundError:
                break
            if label_result.returncode != 0:
                log(
                    f"  [warn] Could not add label '{label}' to PR on branch '{branch}' "
                    f"(rc={label_result.returncode}); label may not exist in the repo."
                )
        return True, existing_pr_url

    try:
        create_result = _gh_pr_write_with_body(
            [
                "gh", "pr", "create",
                "--repo", REPO,
                "--base", BASE_BRANCH,
                "--head", branch,
                "--title", title,
            ],
            body,
            PROJECT_DIR,
        )
    except FileNotFoundError:
        log("  [warn] gh CLI not found; parent branch pushed but PR must be opened manually.")
        return False, ""
    if create_result.returncode != 0:
        log(
            f"  [warn] PR creation failed for branch '{branch}' "
            f"(rc={create_result.returncode}): "
            + redact_sensitive(create_result.stderr or create_result.stdout)[:300]
            + "; continuing with remaining upgrades."
        )
        return False, ""

    created_url = _extract_pr_url(create_result.stdout or "")
    log(
        f"Pull request created successfully on branch '{branch}'."
        + (f" URL: {created_url}" if created_url else "")
    )
    for label in DEFAULT_PR_LABELS:
        try:
            label_result = run_command(
                ["gh", "pr", "edit", branch, "--repo", REPO, "--add-label", label],
                cwd=PROJECT_DIR,
                check=False,
            )
        except FileNotFoundError:
            break
        if label_result.returncode != 0:
            log(
                f"  [warn] Could not add label '{label}' to PR on branch '{branch}' "
                f"(rc={label_result.returncode}); label may not exist in the repo."
            )
    return True, created_url

def create_batch_pr(
    branch: str,
    run_records: list[dict[str, Any]],
    stats: dict[str, int],
    *,
    total_scanned: int,
    batch_date: str,
) -> tuple[bool, str]:
    title = (
        f"dependency-upgrade-agent: batch upgrade {stats.get('applied', 0)} "
        f"production dependencies ({batch_date})"
    )
    log_step("Creating or updating batch pull request", f"title='{title}'")
    body = build_batch_pr_body(run_records, stats, total_scanned=total_scanned)
    return _upsert_parent_pr(branch, title, body)


def create_pr(
    branch: str,
    artifact_id: str,
    old_ver: str,
    new_ver: str,
    prop: str,
    child_results: list[dict[str, str]],
) -> bool:
    """Backward-compatible single-upgrade PR helper."""
    run_records = [
        {
            "artifact": artifact_id,
            "property": prop,
            "old_version": old_ver,
            "new_version": new_ver,
            "gate_result": "OK",
            "disposition": "applied",
            "child_results": child_results,
            "reason": "",
        }
    ]
    stats = {
        "applied": 1,
        "skipped_validation": 0,
        "skipped_no_change": 0,
        "blocked_cve": 0,
        "lookup_error": 0,
    }
    ok, _ = create_batch_pr(
        branch,
        run_records,
        stats,
        total_scanned=1,
        batch_date=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
    )
    return ok


def sanitize_branch_fragment(value: str) -> str:
    return value.replace(".", "-").replace("/", "-")
