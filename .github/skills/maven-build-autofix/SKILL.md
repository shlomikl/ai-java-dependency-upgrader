---
name: maven-build-autofix
description: Fix Maven validate/compile failures caused by a dependency version bump in cyber-java-parent, using the cheapest deterministic path first. Use when mvn validate or a child repo compile fails after a dependency upgrade, or when asked to repair a broken pom.
---

# Maven Build Auto-Fix

Auto-fix is **enabled by default** (`AUTO_FIX=true`) and runs through
`agent/copilot_autofix.py` during an agent run. It escalates cheapest-first.

## Stage 1 — deterministic (no AI, no tokens)

`deterministic_fix()` parses the Maven log for
`Could not find/resolve artifact <g>:<a>:<v>`. If the unresolvable coordinate is
exactly the version that was just bumped to, the upgrade is abandoned
immediately — an AI call cannot invent a version that does not exist.

Always apply this reasoning first when handling a failure by hand.

## Stage 2 — local Copilot CLI

`copilot_fix()` invokes the CLI installed on this machine:

```
copilot -p "<short prompt>" --allow-all-tools --no-ask-user --silent -C <project>
```

- Uses the developer's existing Copilot session — **no token or API key**.
- The Maven log is truncated to the last 4000 characters (the useful part) to
  keep context cost down.
- Model comes from `COPILOT_MODEL` in `.env`; otherwise the CLI default.
- After the call the agent checks `git status --porcelain -- pom.xml`; if the CLI
  changed nothing the loop stops instead of burning another attempt.

## Rules for any fix (automated or manual)

- Edit **only** `pom.xml` of the parent project.
- Make the **smallest** change that makes `mvn validate` pass.
- Never revert the bump under test, and never touch unrelated versions.
- Never edit a child repository — the child clones are read-only inputs.
- Never relax the OWASP gate or add suppressions to force a green run.
- Respect `agent/exclusions.py`: test-only, internal Honeywell and private
  coordinates are out of scope.

The loop retries at most `MAX_COMPILE_RETRIES` (default 3) times; after that the
dependency is skipped and reported as `skipped (validation fail)`.
