---
name: parent-pom-upgrade
description: Run the local cyber-java-parent dependency upgrade agent — scans the parent pom for outdated production dependencies, bumps them, validates the parent, compiles all local child repos and opens PRs. Use when asked to upgrade parent POM dependencies, run the dependency upgrade agent, or check which child repos break after a bump.
---

# Parent POM Upgrade (local mode)

The whole workflow is already implemented as a script. **Run the script — do not
re-implement any of its steps in the conversation.** Every step performed
manually costs tokens that the script does not.

## Run it

```powershell
# Full run (auto-fix ON by default, pushes branches and opens PRs)
.\agent\run_local.ps1

# Local-only rehearsal: no push, no PR
.\agent\run_local.ps1 -DryRun

# Refresh the local clones only
.\agent\run_local.ps1 -SyncOnly

# List candidate upgrades only (changes nothing)
.\agent\run_local.ps1 -ScanOnly

# Rebuild the per-repository dependency usage report only (changes nothing)
.\agent\run_local.ps1 -DependencyMap
```

Inside IntelliJ, the shared run configurations in `.run/` do the same thing in
one click. Note that this repository's `.github/skills/` are Copilot **CLI**
skills; the JetBrains plugin does not load them.

## Execution model

- Runs entirely on this workstation; nothing runs on a GitHub Actions runner.
- **Nothing is cloned.** Child repos are the existing clones under
  `LOCAL_REPOS_ROOT` (default `C:\git`), listed in `agent/child_repos.py`
  (`local_dir` field).
- **Nothing is built inside those clones.** Every child compiles in a detached
  `git worktree` at `origin/<branch>` under `AGENT_WORKTREE_ROOT`, so the
  projects open in IntelliJ never receive agent-generated `target/` output.
- All clones are fetched, switched to their target branch (`master`, except the
  two exceptions documented in the registry) and fast-forwarded **once**, at the
  start of the run.
- Configuration comes from the untracked `.env` at the repository root.
  Git, `gh` and the Copilot CLI use credentials already present on the machine —
  no token needs to be supplied for the agent to work.

## Pipeline

**One branch and one PR per run for the parent.** Child auto-fixes get their own
separate PR, one per child repo per run.

0. `mvn versions:display-dependency-updates` → filter through `agent/exclusions.py`.
1. **Baseline** (`BASELINE_CHECK=true`): compile the affected children against
   unmodified master, once. Repos already broken there are marked pre-broken —
   they never gate an upgrade and are never sent to Copilot. Two repos
   (`SSHD-Custom`, `Remote-Access-Bridge`) currently fail this baseline; without
   the pass, every good upgrade would be dropped for unrelated reasons.
2. Create the shared branch `deps/master-dependency-upgrades-{YYYYMMDD-HHMM}`.
3. Per dependency, **stacked on the upgrades already accepted**:
   bump → `mvn validate` (with auto-fix, see the `maven-build-autofix` skill) →
   `mvn install -DskipTests` → compile the affected children in parallel.
   - Accepted → one commit on the shared branch.
   - Parent validation failed → `git checkout -- .`, skip.
   - Child broke → auto-fix the child if `CHILD_AUTOFIX=true`; otherwise
     `git reset --hard HEAD~1` (earlier accepted upgrades survive).
4. OWASP dependency-check gate (`CVSS_THRESHOLD`, default 7.0) — **once**, on the
   combined set.
5. Push the shared branch, open the single parent PR with the compile matrix.

Child fixes are committed and pushed **from the detached worktree**
(`git push --force-with-lease origin HEAD:refs/heads/deps/child-fix-…`), so no
local branch is ever created in the developer's clone.

## Version selection policy

**Never bump to an unstable or pre-release version.** Only stable, generally
available releases may be proposed. Two independent guards enforce this and
both must stay in place:

- `versions:display-dependency-updates` is passed `-Dmaven.version.ignore=...`
  (built from `UNSTABLE_VERSION_IGNORE_REGEXES`) so Maven reports the newest
  *stable* version rather than the newest overall.
- `is_safe_upgrade_target(old, new)` in `agent/exclusions.py` re-checks every
  candidate and rejects pre-release qualifiers (`-M1`, `-alpha`, `-beta`,
  `-RC`, `-CR`, `-SNAPSHOT`, `-preview`, `-milestone`, `-ea`, `-dev`) as well
  as qualifier changes that are variants rather than upgrades
  (`1.18.11 -> 1.18.11-jdk5`, `1.3.75 -> 1.3.75-Copy`,
  `33.6.0-jre -> 33.6.0-android`).

Major-version jumps are blocked separately via `-DallowMajorUpdates=false`.
If a dependency looks like it is being ignored, check the `[skip: ...]` lines
in `agent/logs/agent.log` — every rejection is logged with its reason:

- `[skip: non-production]` — test/provided-only artifact, never upgraded.
- `[skip: version]` — a real production dependency whose only newer version is
  unstable or a flavour variant.

Before adding anything to `NON_PRODUCTION_ARTIFACT_IDS`, confirm the artifact
is test/provided scope in the parent pom **and** in the child poms. Do not add
`net.bytebuddy:byte-buddy` — it is compile scope in `vse-core` and is a
production dependency; only `byte-buddy-agent` is test scope.

## Run time

Do not compile all 18 children for every dependency. At startup the agent runs
one `dependency:list` pass per child and records which artifacts each resolves;
each bump then only rebuilds the children that actually use it (typically 1–9
of 18). Children that fail to resolve are always compiled, so the filter is
safe. Child compile durations are tracked and the slowest are scheduled first.

Child builds also use `-T 1C` and
`-Dmaven.compiler.useIncrementalCompilation=false`; together these took the
slowest child from 376 s to 144 s. Do not remove them without re-measuring.

When diagnosing a slow run, check the `Progress: n/m` lines in
`agent/logs/agent.log` — a large gap before the final one means a single long
child build is the critical path, not the agent.

## Configuration (`.env` or environment)

| Variable | Default | Meaning |
|---|---|---|
| `AUTO_FIX` | `true` | Auto-fix Maven failures via the local Copilot CLI |
| `USE_WORKTREES` | `true` | Build in isolated worktrees, keeping IntelliJ clones clean |
| `KEEP_WORKTREES` | `true` | Reuse the sandboxes between runs |
| `LOCAL_REPOS_ROOT` | `C:\git` | Root holding all child clones |
| `SYNC_REPOS` | `true` | Fetch/fast-forward clones at startup |
| `CHILD_OFFLINE` | `false` | Add `-o` to child compiles |
| `CHILD_WORKERS` | `6` | Parallel child compiles |
| `RUN_OWASP` | `true` | Run the OWASP gate |
| `PUSH_CHANGES` / `CREATE_PR` | `true` | Push branches / open PRs |
| `UPGRADE_BRANCH_PREFIX` | `deps/master-dependency-upgrades` | Prefix of the single per-run parent branch |
| `BASELINE_CHECK` | `true` | Compile affected children on unmodified master first |
| `CHILD_AUTOFIX` | `true` | Let Copilot fix a child an upgrade breaks |
| `CHILD_CREATE_PR` | `true` | Open one PR per auto-fixed child repo |
| `CHILD_FIX_BRANCH_PREFIX` | `deps/child-fix` | Prefix of the pushed child fix branch |
| `COPILOT_MODEL` | CLI default | Model used for auto-fix |
| `MAX_COMPILE_RETRIES` | `3` | Validation attempts per dependency |
| `AGENT_LOG_TO_FILE` | `true` | Tee the full run log to `agent/logs/agent.log` |
| `AGENT_LOG_DIR` / `AGENT_LOG_FILE` | `agent/logs` | Override the log location |
| `AFFECTED_ONLY` | `true` | Compile only the children that resolve the bumped artifact |
| `MVN_THREADS` | `1C` | Value for `mvn -T` on child builds |
| `FAST_COMPILE` | `true` | Disable Maven's incremental check (much faster here) |
| `WRITE_REPORTS` | `true` | Render the HTML reports into `reports/` |
| `WRITE_DEPENDENCY_MAP` | `true` | Include the dependency usage map (`-DependencyMap` ignores this) |
| `REPORTS_DIR` | `reports` | Where the HTML reports are written |

## Reports

Every run writes self-contained HTML to `reports/` (git-ignored) via
`report.py`, and still does so when the run fails or is interrupted:

- `reports/index.html` — links to the reports from the last run.
- `reports/run-report.html` — each dependency processed, its outcome, branch/PR
  link, the child compile matrix with failing Maven output inline, everything
  the scan skipped and why, the repo sync table and the effective config.
- `reports/dependency-map.html` — which dependencies each repository uses, and
  the inverse view (which repositories use each dependency, ordered by blast
  radius). Built from the `AFFECTED_ONLY` index, so a full run pays nothing
  extra; `-DependencyMap` refreshes just this report in ~3 minutes. Set
  `WRITE_DEPENDENCY_MAP=false` in `.env` to skip it during normal runs.

All dynamic values are HTML-escaped. Repositories whose dependency tree cannot
be resolved are listed as unmapped rather than omitted — they are conservatively
recompiled for every dependency.

## When something fails

Read the agent log first — it names the failing dependency, the failing child
repo and the reason. The complete log of every run is written to
`agent/logs/agent.log` (the previous run is rotated to
`agent/logs/agent-<timestamp>.log`), so use that file rather than scrolling the
terminal. Only then investigate the specific pom involved. Never re-run the full
agent to reproduce a single child failure; run `mvn compile -DskipTests` in that
repo's **worktree sandbox** (path is in the log), never in `C:\git\<repo>`.

Common statuses in the final summary:

- `Skipped (validation fail)` — `mvn validate`/`install` failed even after
  auto-fix; the dependency was not proposed.
- `Skipped (push failed)` — the commit exists locally but the branch could not
  be pushed or the PR could not be opened. The run continues; check
  authentication (`gh auth status`) and push the branch manually.
- `skipped (no-pom)` — no `pom.xml` was found for that child even after
  auto-detection; fix `pom_path` in `agent/child_repos.py`. If the log shows a
  `WARNING: registry pom_path ... using auto-detected` line, the build still ran
  but `child_repos.py` must be corrected.
- `skipped (unaffected)` — the child does not resolve the bumped artifact, so
  compiling it would prove nothing. Set `AFFECTED_ONLY=false` to compile it
  anyway.
