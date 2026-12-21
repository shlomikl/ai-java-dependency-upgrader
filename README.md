# Dependency Upgrade Agent (local mode)

This folder contains the automated production **dependency upgrade agent** for
java projects that uses a parent pom xml to use same dependencies over different 
java projects.

It runs **entirely on your workstation** — nothing executes on a GitHub Actions
runner. It discovers outdated production dependencies in the parent `pom.xml`,
validates each bump against the parent POM and every affected child repository,
auto-fixes child compile breaks with the **local Copilot CLI**, opens **one
consolidated pull request** for the parent, opens **separate pull requests** for
any child repo it had to fix, and renders self-contained HTML reports.

> The whole workflow is implemented as a script. Run the script rather than
> re-implementing its steps in a chat session — every manual step costs Copilot
> tokens that the script does not.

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

The shared IntelliJ run configurations in `.run/` do the same in one click.
Note that `.github/skills/` are Copilot **CLI** skills; the JetBrains plugin does
not load them, so from the IDE use the run configurations or a terminal.

## Execution model

- **Nothing is cloned.** Child repos are the existing clones under
  `LOCAL_REPOS_ROOT` (default `C:\git`), listed in `agent/child_repos.py`.
- **Nothing is built inside those clones.** Every child compiles in a detached
  `git worktree` checked out at `origin/<branch>` under `AGENT_WORKTREE_ROOT`, so
  the projects you have open in IntelliJ never receive agent-generated `target/`
  output, and no local branch is ever created in your clone.
- All clones are fetched, switched to their target branch (`master`, except the
  exceptions recorded in the registry) and fast-forwarded **once**, at the start
  of the run. A clone with uncommitted changes is left untouched and reported.
- Configuration comes from the untracked `.env` at the repository root. Git,
  `gh` and the Copilot CLI use the credentials already present on the machine —
  **no token needs to be supplied** for the agent to work.

## What a run does

**One branch and one PR per run for the parent.** Child auto-fixes get their own
separate PR, one per child repo per run.

1. **Sync** every registered clone (fetch → checkout target branch → fast-forward).
2. **Scan** the parent `pom.xml` with `mvn versions:display-dependency-updates`
   and filter the results through `agent/exclusions.py` (test-only artifacts,
   internal coordinates, unstable versions — see *Version selection policy*).
3. **Index** which child repo resolves which artifact (`dependency:list`, once
   per child) so each bump only rebuilds the children that actually use it.
4. **Baseline** (`BASELINE_CHECK=true`): compile the affected children against
   unmodified `master`, once. Repos already broken there are marked *pre-broken*;
   they never gate an upgrade and are never sent to Copilot. Without this pass a
   child that is broken for unrelated reasons would cause every good upgrade to
   be dropped.
5. Create the single shared branch
   `deps/master-dependency-upgrades-{YYYYMMDD-HHMM}`.
6. For each dependency, **stacked on the upgrades already accepted**:
   bump → `mvn validate` (auto-fixed on failure) → `mvn install -DskipTests` →
   compile the affected children in parallel.
   - Accepted → one commit on the shared branch.
   - Parent validation failed → the parent `pom.xml` is restored and the
     dependency is skipped.
   - A child broke → auto-fix that child when `CHILD_AUTOFIX=true`; if it still
     fails, **only this dependency's commit is dropped** (`git reset --soft` plus
     a targeted `pom.xml` restore) and the previously accepted upgrades survive.
7. **OWASP dependency-check** gate (`CVSS_THRESHOLD`, default 7.0) — run **once**
   on the combined result rather than once per dependency.
8. **Push** the shared branch and open the **single parent PR**, whose body
   contains the upgrade table and the child compile matrix.
9. **Push and open one PR per auto-fixed child repo** (`CHILD_CREATE_PR=true`),
   from the detached worktree via
   `git push --force-with-lease origin HEAD:refs/heads/deps/child-fix-…`.
10. **Render the HTML reports** into `reports/` — this also happens when the run
    fails or is interrupted.

## Environment gotchas

Three environment problems produced misleading failures and are now handled in
code. Keep them in mind before blaming a dependency:

- **Corporate TLS interception (Zscaler).** The JDK does not trust the
  interception root, so Maven fails with `PKIX path building failed` for any
  repository not already cached in `~/.m2` — `SSHD-Custom` and
  `Remote-Access-Bridge` both fail this way on `com.sshtools:sshd`, which comes
  from the external `sshtools.public` repository. Every Maven call therefore
  runs with `-Djavax.net.ssl.trustStoreType=Windows-ROOT`
  (`MAVEN_WINDOWS_TRUSTSTORE`). A repo that only fails on external artifacts is
  almost certainly hitting this, not a real break.
- **OWASP without an NVD API key.** dependency-check cannot build its CVE
  database and aborts with `NoDataException: No documents exist` *before
  analysing anything*. That is an infrastructure failure, not a CVE finding, and
  it no longer blocks the PR unless `OWASP_STRICT=true`. Set `NVD_API_KEY` to
  make the gate meaningful.
- **The first OWASP run with a key is slow — this is normal.** dependency-check
  downloads the full NVD feed (~500 MB) into
  `~/.m2/repository/org/owasp/dependency-check-data/<schema>/odc.mv.db`, which
  takes 20–40 minutes and one CPU core. Later runs fetch only deltas. The agent
  says so before it starts and gives up after `OWASP_TIMEOUT` (1 hour) rather
  than hanging forever. Never delete that database to "clean up" — it costs
  another full download.
- **The Copilot CLI is `copilot.CMD` on Windows**, so it can only be launched
  through `cmd.exe /c`. The prompt is therefore written to a temporary file and
  the CLI is asked to read it; Maven output must never be passed as a command
  argument, where `&`, `|` and `>` would execute as commands, `%VAR%` would
  expand into the prompt, and newlines would truncate it.
- **`gh` prefers `GITHUB_TOKEN` from the environment over your `gh auth login`
  account.** `.env` exports `GITHUB_TOKEN` for the GitHub Actions modules, so
  every `gh` call used to authenticate as that classic PAT — which HON-HCE
  forbids. The result was a 403 on `gh pr create` *after* the branch had been
  pushed, and a run that ended with "open the PR manually". `gh_env()` now
  removes `GH_TOKEN`/`GITHUB_TOKEN` from the environment of `gh` calls only
  (`GH_USE_KEYRING_AUTH=true`), and `preflight_gh()` probes `gh api repos/<repo>`
  up front so a broken identity is reported before an hour of validation.

## Reports

`reports/` is rewritten at the end of every run (and on failure), containing:

- **Run report** — upgrades, their status, the child compile matrix, child
  auto-fix PR links, skipped dependencies and the effective configuration. It
  also maps **which child repositories each bumped library affects**, and the
  inverse (which libraries each child repository is exposed to). Repositories
  the dependency index could not resolve are listed separately, because they are
  compiled defensively rather than genuinely affected.
- **Dependency usage map** (`WRITE_DEPENDENCY_MAP=true`) — every dependency each
  repository resolves.
- **Index page** linking both.

The affected-repository mapping comes from the same index that drives
`AFFECTED_ONLY`, so the report shows exactly what the agent acted on.

## Rollback safety

The parent rollback is deliberately **scoped to `pom.xml`**. `git reset --hard`
is never used on the working tree: it would discard unrelated uncommitted work
anywhere in the repository. Keep it that way when modifying `create_batch_pr()`.

## Architecture

`parent_pom_upgrade_agent.py` is the entrypoint and orchestrator, and it is
self-contained: the local pipeline lives there, and only the modules below are
imported.

| Module | Responsibility |
|---|---|
| `parent_pom_upgrade_agent.py` | **Entrypoint & orchestrator.** Logging (file + stdout, local timezone), config from `.env`, scan, dependency index, baseline pass, per-dependency bump/validate/child-compile loop, OWASP gate, branch push, parent PR, report writing, and the `--scan-only` / `--sync-only` / `--dep-map` CLI modes. |
| `env_loader.py` | Loads the untracked root `.env` into the process environment before any config is read. |
| `local_workspace.py` | Clone discovery, sync (fetch/checkout/fast-forward), and the detached `git worktree` sandboxes (`prepare_worktrees` / `remove_worktrees`). Never writes into the IntelliJ clones. |
| `child_repos.py` | Static registry of the production child repositories, each with its branch, `local_dir` and `pom_path` (which is frequently *not* `.`). |
| `copilot_autofix.py` | Local Copilot CLI invocation for Maven failures, scoped to the failing worktree with `git push`/`checkout`/`reset` denied and a parent-`pom.xml` guard. |
| `child_pr.py` | Commits, pushes and opens the per-child auto-fix pull requests via `gh`. |
| `exclusions.py` | Production-safe skip rules and the version policy: `NON_PRODUCTION_*`, `SKIP_GROUP_IDS`, `UNSTABLE_VERSION_IGNORE_REGEXES`, `is_prerelease_version`, `is_safe_upgrade_target`. |
| `report.py` | The self-contained HTML reports (run report, dependency usage map, index). All dynamic values are HTML-escaped. |

`config.py`, `utils.py`, `git_pr.py`, `copilot.py`, `scanner.py` and
`dependency_mapper.py` belong to the **older GitHub Actions path** and are not
imported by the local agent. `config.py` requires `GITHUB_TOKEN` at import time,
which is why `report.py` imports it inside a `try/except` with plain-environment
fallbacks — do not "clean that up".

## Version selection policy

**Never bump to an unstable or pre-release version.** Only stable, generally
available releases may be proposed. Two independent guards enforce this and both
must stay in place:

- `versions:display-dependency-updates` is passed `-Dmaven.version.ignore=…`
  (built from `UNSTABLE_VERSION_IGNORE_REGEXES`) so Maven reports the newest
  *stable* version rather than the newest overall.
- `is_safe_upgrade_target(old, new)` re-checks every candidate and rejects
  pre-release qualifiers (`-M1`, `-alpha`, `-beta`, `-RC`, `-CR`, `-SNAPSHOT`,
  `-preview`, `-milestone`, `-ea`, `-dev`) as well as qualifier changes that are
  variants rather than upgrades (`1.18.11 → 1.18.11-jdk5`,
  `33.6.0-jre → 33.6.0-android`).

Major-version jumps are blocked separately via `-DallowMajorUpdates=false`.

Before adding anything to `NON_PRODUCTION_ARTIFACT_IDS`, confirm the artifact is
test/provided scope in the parent pom **and** in the child poms. Do not add
`net.bytebuddy:byte-buddy` — it is compile scope in `vse-core` and therefore a
production dependency; only `byte-buddy-agent` is test scope.

## Run time

A full run is roughly 25 minutes; the baseline pass is about 3 minutes.
Three optimisations account for most of that and should not be removed without
re-measuring:

- `AFFECTED_ONLY` — the `dependency:list` index removes ~80 % of child builds.
  Children whose tree cannot be resolved are always compiled, so it stays safe.
- `-T 1C` and `-Dmaven.compiler.useIncrementalCompilation=false` on child builds
  took the slowest child (`vse-core`) from 376 s → 192 s → 144 s.
- The OWASP gate runs once on the combined set instead of once per dependency.

`vse-core` is the critical path. When a run looks slow, check the
`Progress: n/m` lines in `agent/logs/agent.log`; a long gap before the last one
means a single child build is the bottleneck, not the agent.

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
| `CVSS_THRESHOLD` | `7.0` | Blocking CVSS score |
| `NVD_API_KEY` | — | Free NVD key; without it dependency-check cannot build its CVE database |
| `OWASP_STRICT` | `false` | Treat a scan that *could not run* as blocking |
| `OWASP_TIMEOUT` | `3600` | Seconds allowed for the scan (first run builds a ~500 MB CVE database) |
| `MAVEN_WINDOWS_TRUSTSTORE` | `true` on Windows | Use the Windows cert store for Maven (corporate TLS interception) |
| `MAVEN_OPTS_EXTRA` | — | Extra flags appended to `MAVEN_OPTS` |
| `PUSH_CHANGES` / `CREATE_PR` | `true` | Push branches / open PRs |
| `UPGRADE_BRANCH_PREFIX` | `deps/master-dependency-upgrades` | Prefix of the single per-run parent branch |
| `BASELINE_CHECK` | `true` | Compile affected children on unmodified master first |
| `CHILD_AUTOFIX` | `true` | Let Copilot fix a child an upgrade breaks |
| `CHILD_CREATE_PR` | `true` | Open one PR per auto-fixed child repo |
| `CHILD_FIX_BRANCH_PREFIX` | `deps/child-fix` | Prefix of the pushed child fix branch |
| `PR_LABELS` | `dependencies,automated,security-review-required` | Parent PR labels; creation is retried without them if one is missing |
| `GH_USE_KEYRING_AUTH` | `true` | Hide `GH_TOKEN`/`GITHUB_TOKEN` from `gh` so it uses your `gh auth login` account |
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
| `MVN_CMD` | `mvn` | Full path to Maven when it is not on `PATH` |
| `JAVA_HOME_OVERRIDE` | — | Pins `JAVA_HOME`/`PATH` for every Maven call |

## Reports

Every run writes self-contained HTML into `reports/` (git-ignored):

- `reports/index.html` — links to the reports from the last run.
- `reports/run-report.html` — each dependency processed and its outcome, the
  branch and PR links, the child compile matrix with failing Maven output
  inline, links to the child auto-fix PRs, everything the scan skipped and why,
  the repo sync table and the effective configuration.
- `reports/dependency-map.html` — which dependencies each repository uses plus
  the inverse view (which repositories use each dependency, ordered by blast
  radius). Built from the `AFFECTED_ONLY` index, so a full run pays nothing
  extra; `-DependencyMap` refreshes just this report in ~3 minutes. Set
  `WRITE_DEPENDENCY_MAP=false` to skip it during normal runs.

All dynamic values are HTML-escaped. Repositories whose dependency tree cannot
be resolved are listed as unmapped rather than omitted — they are conservatively
recompiled for every dependency.

## Security model

- Credentials are read from the environment/`.env` only; they are never placed
  on a command line and are redacted from all logs and AI payloads.
- Subprocess execution uses **argument lists only** (no `shell=True`).
- Maven calls are pinned to `JAVA_HOME_OVERRIDE` via a copied environment.
- The Copilot auto-fix runs **scoped to the failing worktree** (`-C` +
  `--add-dir`), with `git push`/`checkout`/`reset` denied at the CLI layer and a
  parent-`pom.xml` guard that restores the parent POM if a fix mutates it. The
  agent alone controls branch pushes and PR creation.
- `.env` is untracked and must never be committed.

## When something fails

Read `agent/logs/agent.log` first — it names the failing dependency, the failing
child repo and the reason, in local time. The previous run is rotated to
`agent/logs/agent-<timestamp>.log`. Never re-run the whole agent to reproduce a
single child failure: run `mvn compile -DskipTests` in that child's **worktree
sandbox** (the path is in the log), never in `C:\git\<repo>`.

Common statuses in the final summary:

- `Skipped (validation fail)` — `mvn validate`/`install` failed even after
  auto-fix; the dependency was not proposed.
- `Skipped (child broken)` — a child repo still failed to compile after
  auto-fix; that dependency's commit was rolled back.
- `Skipped (push failed)` — the commit exists locally but the branch could not
  be pushed or the PR could not be opened. The run continues; check
  `gh auth status` and push manually.
- `skipped (pre-broken)` — the child already failed the baseline compile on
  unmodified master, so it cannot judge this upgrade.
- `skipped (unaffected)` — the child does not resolve the bumped artifact. Set
  `AFFECTED_ONLY=false` to compile it anyway.
- `skipped (no-pom)` — no `pom.xml` was found for that child; fix `pom_path` in
  `agent/child_repos.py`.

If PR creation fails with an authentication error, run
`gh auth login -h github.com` and re-run; the branch is already pushed, so the
PR can also be opened by hand from the URL in the log.
