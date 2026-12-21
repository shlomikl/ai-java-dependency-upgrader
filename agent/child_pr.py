"""Publish Copilot auto-fixes for child repositories as their own PRs.

Design constraints this module respects:

- **Never pollute the developer's clone.** Commits are made in the detached
  build worktree and pushed with ``git push origin HEAD:refs/heads/<branch>``,
  so no local branch is ever created in the clone IntelliJ has open.
- **One branch and PR per child repo per run**, not per dependency. Later fixes
  in the same run stack onto the same branch and update the same PR, so a run
  that bumps 10 libraries cannot open 10 PRs against the same child.
- **No token handling.** ``git`` and ``gh`` use the credentials already
  configured on the workstation; nothing is read from or written to .env here.
"""

from __future__ import annotations

import datetime
import re
from pathlib import Path
from typing import Any, Callable


def sanitize(value: str) -> str:
    """Reduce a value to a git-ref-safe fragment."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value or "")
    return cleaned.strip("-.") or "x"


def child_branch_name(prefix: str, run_stamp: str) -> str:
    return f"{prefix}-{sanitize(run_stamp)}"


def run_stamp() -> str:
    return datetime.datetime.now().strftime("%Y%m%d-%H%M")


def has_changes(worktree: Path, runner: Callable[..., Any]) -> bool:
    """True when the sandbox has uncommitted work (the Copilot fix)."""
    status = runner(
        ["git", "-C", str(worktree), "status", "--porcelain"],
        check=False,
    )
    return bool((status.stdout or "").strip())


def commit_fix(
    worktree: Path,
    message: str,
    runner: Callable[..., Any],
    log: Callable[[str], None],
) -> bool:
    """Commit the auto-fix inside the detached worktree.

    Only tracked-file modifications and new source files are added; build
    output is excluded by each repo's own .gitignore.
    """
    runner(["git", "-C", str(worktree), "add", "-A"], check=False)
    staged = runner(
        ["git", "-C", str(worktree), "diff", "--cached", "--name-only"],
        check=False,
    )
    if not (staged.stdout or "").strip():
        log("  [child-pr] nothing staged after auto-fix — no commit made.")
        return False
    result = runner(
        ["git", "-C", str(worktree), "commit", "-m", message],
        check=False,
    )
    if result.returncode != 0:
        log(f"  [child-pr] commit failed: {(result.stderr or result.stdout or '')[:300]}")
        return False
    return True


def push_fix(
    worktree: Path,
    branch: str,
    runner: Callable[..., Any],
    log: Callable[[str], None],
) -> bool:
    """Push the detached HEAD to `branch` on origin without creating a local branch.

    --force-with-lease is safe here: the branch namespace is owned by this agent
    and the only writer is this run, which stacks its own commits.
    """
    result = runner(
        [
            "git",
            "-C",
            str(worktree),
            "push",
            "--force-with-lease",
            "origin",
            f"HEAD:refs/heads/{branch}",
        ],
        check=False,
    )
    if result.returncode != 0:
        log(f"  [child-pr] push failed: "
            f"{(result.stderr or result.stdout or '')[:400]}")
        return False
    return True


def find_existing_pr(
    repo_slug: str,
    branch: str,
    runner: Callable[..., Any],
) -> str:
    """Return the URL of an open PR for `branch`, or "" when there is none."""
    result = runner(
        [
            "gh", "pr", "list",
            "--repo", repo_slug,
            "--head", branch,
            "--state", "open",
            "--json", "url",
            "--jq", ".[0].url // \"\"",
        ],
        check=False,
    )
    if result.returncode != 0:
        return ""
    return (result.stdout or "").strip()


def build_child_pr_body(
    repo_name: str,
    upgrades: list[dict[str, str]],
    parent_repo: str,
    parent_branch: str,
    error_excerpt: str,
) -> str:
    rows = "\n".join(
        f"| `{item.get('artifact_id')}` | `{item.get('old_version')}` | "
        f"`{item.get('new_version')}` |"
        for item in upgrades
    )
    body = [
        "## Adapt to upgraded parent POM dependencies",
        "",
        f"`{repo_name}` no longer compiled against the upgraded shared parent "
        f"POM. This branch contains the minimal source changes needed to build "
        f"against the new library versions.",
        "",
        "### Parent upgrades that triggered this",
        "",
        "| Artifact | From | To |",
        "|---|---|---|",
        rows or "| - | - | - |",
        "",
        f"Parent PR branch: `{parent_branch}` in `{parent_repo}`.",
        "",
        "### How this was produced",
        "",
        "1. The dependency upgrade agent bumped the parent POM.",
        "2. This repository failed `mvn compile -DskipTests` against it.",
        "3. The local Copilot CLI produced the fix below.",
        "4. The compile was re-run and passed before this PR was opened.",
        "",
        "### Required human review",
        "",
        "- [ ] The fix adapts to the new API rather than pinning the old version",
        "- [ ] Behaviour is unchanged (check any semantic differences)",
        "- [ ] Tests still pass (the agent compiles only, it does not run tests)",
        "- [ ] Merge order: this PR should merge together with the parent PR",
    ]
    if error_excerpt.strip():
        body.extend(
            [
                "",
                "<details><summary>Original compile failure</summary>",
                "",
                "```",
                error_excerpt.strip()[:3000],
                "```",
                "",
                "</details>",
            ]
        )
    return "\n".join(body)


def create_child_pr(
    repo_slug: str,
    base_branch: str,
    branch: str,
    title: str,
    body: str,
    runner: Callable[..., Any],
    log: Callable[[str], None],
) -> str:
    """Open a PR on the child repo, reusing one that already exists.

    Returns the PR URL, or "" when no PR could be created.
    """
    existing = find_existing_pr(repo_slug, branch, runner)
    if existing:
        log(f"  [child-pr] reusing existing PR: {existing}")
        return existing

    result = runner(
        [
            "gh", "pr", "create",
            "--repo", repo_slug,
            "--base", base_branch,
            "--head", branch,
            "--title", title,
            "--body", body,
        ],
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        log(f"  [child-pr] PR creation failed for {repo_slug}: {detail[:400]}")
        # The branch is pushed, so a PR opened by hand loses nothing.
        return ""
    for line in reversed((result.stdout or "").splitlines()):
        if line.strip().startswith("http"):
            return line.strip()
    return ""
