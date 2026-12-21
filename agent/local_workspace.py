"""Local workspace management for the dependency upgrade agent.

The agent runs on a developer machine where every child repository is already
cloned under a single root (default: C:/git).  Nothing is cloned and no token
is required: the developer's existing git credential helper is used.

Responsibilities:
- Resolve each registry entry to an existing local clone (case-insensitive).
- Synchronise every clone exactly once per agent run: fetch, switch to the
  target branch (master unless the registry documents an exception) and
  fast-forward.

Safety rules:
- Local modifications are never discarded. The agent attempts checkout/pull and
  lets git itself refuse when the operation would overwrite local work; such a
  repository is reported as `dirty-blocked` and excluded from the run.
- Untracked files (build output, local data dirs) do not make a repo dirty.
- Set STRICT_CLEAN=true to skip any repository with tracked modifications
  instead of attempting the sync.
- Only fast-forward pulls are performed (`git pull --ff-only`); the agent never
  merges, rebases or resets a local clone.

IDE-safety:
- Maven never builds inside the developer's clone. Each child is compiled in a
  detached `git worktree` created under AGENT_WORKTREE_ROOT, so `target/`,
  `.idea/` and the working tree that IntelliJ has open are never written to.
- Worktrees are checked out at `origin/<branch>`, i.e. exactly the up-to-date
  state, which also lets repositories with local modifications be validated.
"""

from __future__ import annotations

import concurrent.futures
import os
from pathlib import Path
from typing import Any, Callable

from child_repos import CHILD_REPOS

DEFAULT_REPOS_ROOT = Path(os.getenv("LOCAL_REPOS_ROOT", r"C:\git"))

# Build sandboxes live outside every clone so IntelliJ never sees them.
DEFAULT_WORKTREE_ROOT = (
    Path(os.getenv("LOCALAPPDATA", os.getenv("TEMP", "."))) / "cyber-java-parent-agent" / "worktrees"
)

# Statuses produced by sync_workspace().
STATUS_SYNCED = "synced"
STATUS_UP_TO_DATE = "up-to-date"
STATUS_DIRTY = "dirty-blocked"
STATUS_MISSING = "missing"
STATUS_ERROR = "error"

OK_STATUSES = {STATUS_SYNCED, STATUS_UP_TO_DATE}


def repos_root() -> Path:
    return Path(os.getenv("LOCAL_REPOS_ROOT", str(DEFAULT_REPOS_ROOT))).resolve()


def resolve_local_path(repo_info: dict[str, Any], root: Path | None = None) -> Path | None:
    """Return the existing clone directory for a registry entry, or None.

    Matching is case-insensitive because the registry uses GitHub casing while
    local clones often use lower-case directory names.
    """
    base = (root or repos_root())
    candidates = [
        repo_info.get("local_dir", ""),
        repo_info.get("name", ""),
        repo_info.get("repo", "").split("/")[-1],
    ]
    for candidate in candidates:
        if not candidate:
            continue
        path = base / candidate
        if (path / ".git").exists():
            return path
    if not base.is_dir():
        return None
    wanted = {c.lower() for c in candidates if c}
    for entry in base.iterdir():
        if entry.is_dir() and entry.name.lower() in wanted and (entry / ".git").exists():
            return entry
    return None


def _git(
    runner: Callable[..., Any],
    args: list[str],
    path: Path,
) -> Any:
    return runner(["git", "-C", str(path), *args], check=False)


def sync_repo(
    repo_info: dict[str, Any],
    runner: Callable[..., Any],
    root: Path,
    strict_clean: bool = False,
) -> dict[str, str]:
    """Fetch + fast-forward one clone onto its target branch."""
    name = repo_info["name"]
    branch = repo_info.get("branch", "master")
    result: dict[str, str] = {
        "name": name,
        "repo": repo_info["repo"],
        "branch": branch,
        "path": "",
        "build_path": "",
        "fetched": "",
        "status": STATUS_MISSING,
        "detail": "",
    }

    path = resolve_local_path(repo_info, root)
    if path is None:
        result["detail"] = f"No clone found under {root} (expected '{repo_info.get('local_dir')}')."
        return result
    result["path"] = str(path)

    # Untracked files (build output, local data dirs) are ignored on purpose.
    status = _git(runner, ["status", "--porcelain", "--untracked-files=no"], path)
    if status.returncode != 0:
        result["status"] = STATUS_ERROR
        result["detail"] = (status.stderr or status.stdout).strip()[:500]
        return result
    modified = bool(status.stdout.strip())
    if modified and strict_clean:
        result["status"] = STATUS_DIRTY
        result["detail"] = "Tracked modifications present and STRICT_CLEAN=true — skipped."
        return result

    fetch = _git(runner, ["fetch", "--prune", "origin"], path)
    if fetch.returncode != 0:
        result["status"] = STATUS_ERROR
        result["detail"] = (fetch.stderr or fetch.stdout).strip()[:500]
        return result
    # origin/<branch> is now current, so the repo can be validated in a
    # worktree even if the working copy itself cannot be updated.
    result["fetched"] = "yes"

    current = _git(runner, ["rev-parse", "--abbrev-ref", "HEAD"], path).stdout.strip()
    switched = False
    if current != branch:
        # git refuses the checkout when it would overwrite local modifications,
        # which is exactly the protection we want.
        checkout = _git(runner, ["checkout", branch], path)
        if checkout.returncode != 0:
            result["status"] = STATUS_DIRTY if modified else STATUS_ERROR
            result["detail"] = f"Cannot switch '{current}' -> '{branch}': " + (
                (checkout.stderr or checkout.stdout).strip()[:400]
            )
            return result
        switched = True

    before = _git(runner, ["rev-parse", "HEAD"], path).stdout.strip()
    pull = _git(runner, ["pull", "--ff-only", "origin", branch], path)
    if pull.returncode != 0:
        result["status"] = STATUS_DIRTY if modified else STATUS_ERROR
        result["detail"] = (pull.stderr or pull.stdout).strip()[:500]
        return result
    after = _git(runner, ["rev-parse", "HEAD"], path).stdout.strip()

    result["status"] = STATUS_SYNCED if (switched or before != after) else STATUS_UP_TO_DATE
    result["detail"] = f"{current} -> {branch} @ {after[:8]}" + (
        "  (local modifications kept)" if modified else ""
    )
    return result


# ---------------------------------------------------------------------------
# Build sandboxes (git worktrees) — keep IntelliJ's working copy untouched
# ---------------------------------------------------------------------------

def worktree_root() -> Path:
    return Path(os.getenv("AGENT_WORKTREE_ROOT", str(DEFAULT_WORKTREE_ROOT))).resolve()


def is_buildable(state: dict[str, str]) -> bool:
    """A repo can be validated whenever origin/<branch> was fetched."""
    return bool(state.get("fetched")) and bool(state.get("path"))


def prepare_worktree(
    state: dict[str, str],
    runner: Callable[..., Any],
    wt_root: Path,
    local_dir: str,
) -> dict[str, str]:
    """Create/refresh a detached worktree at origin/<branch> for one repo.

    Maven then compiles there instead of inside the clone, so `target/` never
    appears in the directory IntelliJ has open. The worktree is reused between
    runs, which keeps incremental compiles fast.
    """
    clone = Path(state["path"])
    ref = f"origin/{state['branch']}"
    target = wt_root / local_dir

    if (target / ".git").exists():
        checkout = runner(
            ["git", "-C", str(target), "checkout", "--force", "--detach", ref], check=False
        )
        if checkout.returncode == 0:
            state["build_path"] = str(target)
            return state
        # Stale or broken worktree: drop it and recreate below.
        runner(["git", "-C", str(clone), "worktree", "remove", "--force", str(target)], check=False)

    wt_root.mkdir(parents=True, exist_ok=True)
    runner(["git", "-C", str(clone), "worktree", "prune"], check=False)
    add = runner(
        ["git", "-C", str(clone), "worktree", "add", "--detach", "--force", str(target), ref],
        check=False,
    )
    if add.returncode != 0:
        state["build_path"] = ""
        state["detail"] = (
            f"{state.get('detail', '')} | worktree failed: "
            + (add.stderr or add.stdout).strip()[:300]
        )
        return state
    state["build_path"] = str(target)
    return state


def prepare_worktrees(
    sync_state: dict[str, dict[str, str]],
    runner: Callable[..., Any],
    log: Callable[[str], None],
    wt_root: Path | None = None,
    workers: int = 6,
) -> None:
    """Create one build sandbox per fetched repository (in place, on sync_state)."""
    base = wt_root or worktree_root()
    log(f"Build sandboxes (git worktrees) root: {base}")
    by_name = {repo["name"]: repo for repo in CHILD_REPOS}
    todo = [name for name, state in sync_state.items() if is_buildable(state)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = {
            executor.submit(
                prepare_worktree,
                sync_state[name],
                runner,
                base,
                by_name[name].get("local_dir", name),
            ): name
            for name in todo
        }
        for future in concurrent.futures.as_completed(futures):
            state = future.result()
            mark = "ready" if state["build_path"] else "failed"
            log(f"  [worktree {mark}] {state['name']} @ origin/{state['branch']}")
    ready = sum(1 for name in todo if sync_state[name]["build_path"])
    log(f"Build sandboxes ready: {ready}/{len(CHILD_REPOS)} "
        "(developer clones are never built in).")


def remove_worktrees(
    sync_state: dict[str, dict[str, str]],
    runner: Callable[..., Any],
    log: Callable[[str], None],
) -> None:
    """Delete the build sandboxes and prune the metadata from every clone."""
    for state in sync_state.values():
        build_path = state.get("build_path")
        if not build_path:
            continue
        runner(
            ["git", "-C", state["path"], "worktree", "remove", "--force", build_path],
            check=False,
        )
        runner(["git", "-C", state["path"], "worktree", "prune"], check=False)
        state["build_path"] = ""
    log("Build sandboxes removed.")


def sync_workspace(
    runner: Callable[..., Any],
    log: Callable[[str], None],
    root: Path | None = None,
    strict_clean: bool = False,
    workers: int = 6,
) -> dict[str, dict[str, str]]:
    """Synchronise every registered child clone once. Returns name -> result."""
    base = (root or repos_root())
    log(f"Local repository root: {base}")
    results: dict[str, dict[str, str]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = {
            executor.submit(sync_repo, repo_info, runner, base, strict_clean): repo_info
            for repo_info in CHILD_REPOS
        }
        for future in concurrent.futures.as_completed(futures):
            outcome = future.result()
            results[outcome["name"]] = outcome
            log(f"  [{outcome['status']:<12}] {outcome['name']} — {outcome['detail']}")
    counts: dict[str, int] = {}
    for outcome in results.values():
        counts[outcome["status"]] = counts.get(outcome["status"], 0) + 1
    log("Workspace sync summary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    return results
