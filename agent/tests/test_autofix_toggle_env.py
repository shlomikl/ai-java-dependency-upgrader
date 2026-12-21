from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
AGENT_DIR = REPO_ROOT / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

os.environ.setdefault("GITHUB_TOKEN", "test-token")

import config  # noqa: E402


def _parse_autofix_enabled(value: str | None) -> bool:
    with patch.dict(os.environ, {}, clear=False):
        if value is None:
            os.environ.pop("DEPENDENCY_AGENT_AUTO_FIX", None)
        else:
            os.environ["DEPENDENCY_AGENT_AUTO_FIX"] = value
        return config.get_env_true_only("DEPENDENCY_AGENT_AUTO_FIX")


def test_autofix_enabled_only_for_true_case_insensitive() -> None:
    assert _parse_autofix_enabled("true")
    assert _parse_autofix_enabled("TRUE")
    assert _parse_autofix_enabled(" TrUe ")


def test_autofix_disabled_for_false_and_invalid_values() -> None:
    assert not _parse_autofix_enabled("false")
    assert not _parse_autofix_enabled("1")
    assert not _parse_autofix_enabled("yes")
    assert not _parse_autofix_enabled("invalid")
    assert not _parse_autofix_enabled("")


def test_autofix_disabled_when_variable_unset() -> None:
    assert not _parse_autofix_enabled(None)
