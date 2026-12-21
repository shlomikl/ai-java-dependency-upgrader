---
name: local-repo-sync
description: Synchronise the locally cloned HON-HCE child repositories under C:/git — fetch, switch to the target branch (master) and fast-forward pull. Use when asked to update, refresh or bring local repos up to date before an analysis, build or dependency upgrade run.
---

# Local Repo Sync

All child repositories are already cloned under `LOCAL_REPOS_ROOT`
(default `C:\git`). They must never be re-cloned.

## Do it with the script

```powershell
.\agent\run_local.ps1 -SyncOnly
```

or directly:

```powershell
python agent\parent_pom_upgrade_agent.py --sync-only
```

Never loop over repositories manually in the conversation — the script does it
in one pass and costs no tokens.

## What the script does per repository

1. Resolve the clone directory from `local_dir` in `agent/child_repos.py`
   (case-insensitive fallback on repo/name).
2. `git status --porcelain --untracked-files=no` — untracked build output is
   ignored on purpose.
3. `git fetch --prune origin`.
4. `git checkout <target-branch>` — `master` for every repo except the
   documented exceptions in the registry.
5. `git pull --ff-only origin <target-branch>` — fast-forward only; the agent
   never merges, rebases or resets. Git itself refuses any operation that would
   overwrite tracked local changes, and that repo is reported `dirty-blocked`.
6. Create/refresh a detached `git worktree` at `origin/<branch>` under
   `AGENT_WORKTREE_ROOT`. **All Maven builds happen there**, never in the clone,
   so IntelliJ's open project never receives agent-generated `target/` output or
   a forced reindex.

## Result statuses

| Status | Meaning |
|---|---|
| `synced` | Branch switched and/or new commits pulled |
| `up-to-date` | Already on the target branch at origin's tip |
| `dirty-blocked` | Clone not updated (tracked local changes) — its sandbox still builds `origin/<branch>` |
| `missing` | No clone found under the repos root |
| `error` | fetch failed (detail in the log) |

A repository is included in the compile matrix as soon as its fetch succeeded
and its worktree was created; `missing` repos are reported as skipped.

## Never do this

- Never build, run Maven, or create files inside `C:\git\<repo>` — that is the
  developer's IntelliJ workspace.
- Never `git reset`, `checkout --force`, `clean` or stash in a clone.
- Never delete a clone or re-clone a repository.

## Cleaning up

```powershell
.\agent\run_local.ps1 -CleanWorktrees
```

## Adding a repository

Add an entry to `agent/child_repos.py` with `repo`, `local_dir`, `branch` and
`pom_path`, then clone it under the repos root. No other file needs to change.
