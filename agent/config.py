from __future__ import annotations

import os
import re
import threading
from pathlib import Path

class AgentError(RuntimeError):
    """Raised when agent execution cannot continue safely."""

def _resolve_copilot_token_from_env() -> tuple[str, str]:
    for name in ("COPILOT_GITHUB_TOKEN", "GH_TOKEN", "COPILOT_CLI_TOKEN"):
        value = os.getenv(name, "").strip()
        if value:
            return value, name
    return "", "none"


def require_env(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise AgentError(f"Missing required environment variable: {name}")
    return value


def get_env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
        if value > 0:
            return value
    except ValueError:
        pass
    return default


def get_env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    return default


def get_env_true_only(name: str) -> bool:
    raw = os.getenv(name, "")
    return raw.strip().lower() == "true"

PROPERTY_MANAGED_DEPS = {
    "log4j-api": "log4j.version",
    "log4j-core": "log4j.version",
    "log4j-jcl": "log4j.version",
    "log4j-slf4j-impl": "log4j.version",
    "log4j-web": "log4j.version",
    "spring-jdbc": "spring.version",
    "spring-web": "spring.version",
    "spring-core": "spring.version",
    "spring-boot-starter-web": "spring.boot.version",
    "spring-boot-starter-security": "spring.boot.version",
    "spring-boot-starter-tomcat": "spring.boot.version",
    "bcpkix-jdk18on": "bouncycastle.version",
    "bcprov-jdk18on": "bouncycastle.version",
    "hibernate-core": "hibernate.version",
    "hibernate-envers": "hibernate.version",
    "hibernate-jcache": "hibernate.version",
    "hibernate-c3p0": "hibernate.version",
    "aspectjrt": "aspectj.version",
    "aspectjweaver": "aspectj.version",
    "jna": "jna.version",
    "jna-platform": "jna.version",
    "maverick": "maverik.version",
    "sshd": "maverik.version",
}

DEPENDENCY_UPDATE_PATTERN = re.compile(
    r"^\[INFO\]\s+([\w.-]+):([\w.-]+)\s+\.{2,}\s+([^\s]+)\s+->\s+([^\s]+)"
)


GITHUB_TOKEN = require_env("GITHUB_TOKEN")
# COPILOT_MODEL configures Copilot CLI `--model`; LLM_MODEL configures the
# GitHub Models inference API payload model. They are independent settings.
LLM_MODEL = os.getenv("LLM_MODEL", "claude-opus-4-8").strip() or "claude-opus-4-8"
LLM_API_BASE = os.getenv("LLM_API_BASE", "https://models.github.ai/inference").strip() or "https://models.github.ai/inference"
# SECURITY_NOTE: The Copilot model default below is a best-effort value. The
# CLI does not provide model enumeration, so workflow env should override this
# if the default is not accepted in the current tenant/plan.
COPILOT_CLI_BIN = os.getenv("COPILOT_CLI_BIN", "copilot").strip() or "copilot"
COPILOT_MODEL = os.getenv("COPILOT_MODEL", "claude-opus-4-8").strip()
COPILOT_CLI_TIMEOUT = int(os.getenv("COPILOT_CLI_TIMEOUT", "900"))
COPILOT_FIX_ATTEMPT_TIMEOUT = get_env_int("COPILOT_FIX_ATTEMPT_TIMEOUT", 240)
COPILOT_STREAM_HEARTBEAT_SECONDS = 30.0
# SECURITY_NOTE: Copilot inference identity, read from env only. The agentic
# Copilot CLI reads COPILOT_GITHUB_TOKEN / GH_TOKEN / GITHUB_TOKEN (NOT our old
# COPILOT_CLI_TOKEN). This identity is intentionally decoupled from the git/PR
# identity (REPO_TOKEN), because org Copilot policy may not authorize the
# service account. Never place this token on the command line or in logs.
COPILOT_GITHUB_TOKEN, COPILOT_GITHUB_TOKEN_SOURCE = _resolve_copilot_token_from_env()
COPILOT_CLI_USER = os.getenv("COPILOT_CLI_USER", "").strip()
REPO = os.getenv("GITHUB_REPOSITORY", "HON-HCE/cyber-java-parent")
BASE_BRANCH = os.getenv("BASE_BRANCH", "master")
CVSS_THRESHOLD = os.getenv("CVSS_THRESHOLD", "7.0")
MAX_RETRIES = int(os.getenv("MAX_COMPILE_RETRIES", "3"))
ENABLE_CHILD_AUTOFIX = get_env_true_only("DEPENDENCY_AGENT_AUTO_FIX")
SCRIPT_ROOT = Path(__file__).resolve().parents[1]
PROJECT_DIR = (SCRIPT_ROOT / os.getenv("PROJECT_DIR", ".")).resolve()
JAVA_HOME_OVERRIDE = os.getenv("JAVA_HOME_OVERRIDE", "").strip()
ADVISORY_TIMEOUT_SECONDS = get_env_int("ADVISORY_TIMEOUT_SECONDS", 20)
GITHUB_ADVISORY_API = "https://api.github.com/advisories"
MAX_ADVISORY_PAGES = 20
MAX_BATCH_PR_FAILED_CHILD_DETAILS = 25
MAX_BATCH_PR_TRIGGER_SNIPPETS = 3
MAX_BATCH_PR_ERROR_SNIPPET_CHARS = 300
MAX_BATCH_PR_BODY_CHARS = 60_000
DEFAULT_PR_LABELS = ("dependencies", "automated", "security-review-required")
_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_AUTOFIX_DISABLED = {"value": False, "reason": "", "logged": False}
_AUTOFIX_DISABLED_LOCK = threading.Lock()
_AUTOFIX_REQUEST_LOCK = threading.Lock()
CHILD_AUTOFIX_AVAILABLE = True
try:
    CVSS_THRESHOLD_FLOAT = float(CVSS_THRESHOLD)
except ValueError:
    CVSS_THRESHOLD_FLOAT = 7.0
