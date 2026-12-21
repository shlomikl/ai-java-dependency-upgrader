import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AGENT_DIR = REPO_ROOT / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

os.environ.setdefault("GITHUB_TOKEN", "test-token")

import parent_pom_upgrade_agent as agent  # noqa: E402


def test_entrypoint_reexports_key_public_symbols() -> None:
    assert hasattr(agent, "run_command")
    assert hasattr(agent, "run_copilot_fix")
    assert hasattr(agent, "_open_or_update_pr_via_api")
    assert hasattr(agent, "build_batch_pr_body")
    assert hasattr(agent, "validate_child_repo")
    assert hasattr(agent, "os")
    assert agent.COPILOT_MODEL == "claude-opus-4-8"
    assert agent.LLM_MODEL == "claude-opus-4-8"
    assert agent.DEFAULT_PR_LABELS == ("dependencies", "automated", "security-review-required")
