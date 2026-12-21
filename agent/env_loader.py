"""Minimal .env loader for local agent runs.

Security notes:
- Values are only injected into the current process environment; nothing is
  written back to disk and no value is ever logged.
- Existing environment variables always win over .env entries, so a shell
  export can override a stale file value.
- `.env` must stay untracked (see .gitignore); it holds real tokens.
"""

from __future__ import annotations

import os
from pathlib import Path

# Keys that must never be echoed in logs, even partially.
SECRET_KEYS = {
    "GITHUB_TOKEN",
    "SD_ELEMENTS_TOKEN",
    "JIRA_API_TOKEN",
    "ARTIFACTORY_PASSWORD",
}

# Placeholder values found in template .env files; treated as "not configured".
_PLACEHOLDERS = {"", "******", "<REPLACE_ME>", "changeme", "xxx"}


def _strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE .env file (supports # comments)."""
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not key:
            continue
        value = _strip_quotes(value.strip())
        # Two settings joined onto one line ("RUN_OWASP=trueCVSS_THRESHOLD=7.0")
        # parse as a single bogus value and silently disable a gate. Warn rather
        # than guess: the key name is safe to print, the value never is.
        if "=" in value and key not in SECRET_KEYS:
            print(
                f"  WARNING: {path.name} line {line_no}: value of '{key}' contains '=' - "
                "two settings merged onto one line? Use one KEY=VALUE per line.",
                flush=True,
            )
        values[key] = value
    return values


def load_env(path: Path) -> dict[str, str]:
    """Load `path` into os.environ without overwriting existing variables."""
    values = parse_env_file(path)
    for key, value in values.items():
        if value in _PLACEHOLDERS:
            continue
        os.environ.setdefault(key, value)
    return values


def get_env(name: str, default: str = "") -> str:
    value = os.getenv(name, default).strip()
    return "" if value in _PLACEHOLDERS else value


def get_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in {"1", "true", "yes", "on", "y"}


def get_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    try:
        return int(raw) if raw else default
    except ValueError:
        return default
