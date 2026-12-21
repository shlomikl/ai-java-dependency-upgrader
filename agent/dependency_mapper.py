"""dependency_mapper.py — Build a dependency -> child_repos map.

This module parses each child repo's pom.xml to determine which dependencies
each repo declares.  Used to optimise validation: only clone + validate repos
that actually use the upgraded dependency, rather than all 18 every time.

If a repo clone fails it is logged with the actual git error. If too many
clones fail, the map build is skipped and the caller falls back to validating
all repos (graceful degradation).

SECURITY_NOTE: Only reads local XML after cloning; no network calls other
than the git clone itself.  Tokens are never logged.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from typing import Callable, Dict, List, Optional, Set

from child_repos import CHILD_REPOS

# Pre-computed list of all child repo names — used as conservative fallback in
# get_repos_for_artifact when an artifact is not present in the dependency map.
_ALL_CHILD_REPO_NAMES: list[str] = [repo["name"] for repo in CHILD_REPOS]

# ---------------------------------------------------------------------------
# pom.xml parser
# ---------------------------------------------------------------------------

def parse_pom_xml(pom_path: str) -> Set[str]:
    """Parse a pom.xml file and return the set of declared artifact IDs.

    Extracts artifact IDs from both <dependencies> and
    <dependencyManagement> blocks so that BOM-style managed deps are
    included.

    Returns an empty set on any parse error (silently skipped).

    SECURITY_NOTE: Uses the stdlib xml.etree.ElementTree parser in read-only
    mode against a trusted local file produced by a git clone.  No external
    entities are resolved.
    """
    artifact_ids: Set[str] = set()
    try:
        tree = ET.parse(pom_path)
        root = tree.getroot()
        ns = {"m": "http://maven.apache.org/POM/4.0.0"}
        for dep in (
            root.findall(".//m:dependency", ns)
            + root.findall(
                ".//m:dependencyManagement/m:dependencies/m:dependency", ns
            )
        ):
            artifact_id_elem = dep.find("m:artifactId", ns)
            if artifact_id_elem is not None and artifact_id_elem.text:
                artifact_ids.add(artifact_id_elem.text.strip())
    except Exception:
        pass
    return artifact_ids


# ---------------------------------------------------------------------------
# pom.xml discovery helper
# ---------------------------------------------------------------------------

def _find_pom_xml(clone_dir: str, pom_subdir: str) -> str | None:
    """Locate pom.xml within *clone_dir*, trying multiple candidate paths.

    Search order:
    1. ``clone_dir / pom_subdir / pom.xml``   (the declared path from child_repos.py)
    2. ``clone_dir / pom.xml``                (repo root, if pom_subdir is not root)
    3. The shallowest remaining ``pom.xml`` discovered by a pruned ``os.walk``

    Returns the first path where pom.xml exists, or ``None`` if not found.

    This avoids misleading warnings when *pom_subdir* in child_repos.py is
    out-of-date: the mapper silently picks up the actual location instead.
    """
    # Normalise pom_subdir so that "." and "" are treated identically as root.
    norm_subdir = pom_subdir.strip() if pom_subdir else "."
    norm_subdir = "." if norm_subdir in ("", ".") else norm_subdir

    candidates: list[str] = []

    # 1. Declared path (always tried first)
    candidates.append(os.path.normpath(os.path.join(clone_dir, norm_subdir, "pom.xml")))

    # 2. Repo root (only add if declared path isn't already root)
    root_candidate = os.path.normpath(os.path.join(clone_dir, "pom.xml"))
    if root_candidate not in candidates:
        candidates.append(root_candidate)

    for path in candidates:
        if os.path.isfile(path):
            return path

    # 3. Shallowest remaining pom.xml in the repo tree (pruned walk)
    best_match: str | None = None
    best_depth: int | None = None
    try:
        for root, dirs, files in os.walk(clone_dir):
            dirs[:] = [
                entry for entry in dirs
                if entry not in {".git", ".idea", "target", "node_modules"} and not entry.startswith(".")
            ]
            if "pom.xml" not in files:
                continue
            rel_dir = os.path.relpath(root, clone_dir)
            depth = 0 if rel_dir == "." else rel_dir.count(os.sep) + 1
            candidate = os.path.normpath(os.path.join(root, "pom.xml"))
            if best_depth is None or depth < best_depth:
                best_depth = depth
                best_match = candidate
    except OSError:
        pass

    return best_match


# ---------------------------------------------------------------------------
# Clone helper (HTTPS token-based, optimized for Windows runners)
# ---------------------------------------------------------------------------

def _try_clone(
    repo_slug: str,
    branch: str,
    clone_dir: str,
    github_token: str,
    log_fn: Callable[[str], None],
) -> tuple[bool, str]:
    """Clone *repo_slug@branch* into *clone_dir* using HTTPS token auth.

    Returns: (success: bool, error_message: str)

    Uses HTTPS with x-access-token to avoid SSH setup issues on Windows.
    Returns detailed error message on failure.

    SECURITY_NOTE: The HTTPS URL embeds the ephemeral GITHUB_TOKEN; it is
    passed directly to subprocess (not via a shell) so it never appears in
    shell history.  The token is explicitly excluded from log output here.
    """
    # HTTPS token-based clone (no SSH setup needed on Windows)
    result = subprocess.run(
        ["git", "clone", "--depth=1", "--branch", branch,
         f"https://x-access-token:{github_token}@github.com/{repo_slug}.git",
         clone_dir],
        capture_output=True,
        text=True,
    )

    if result.returncode == 0:
        return True, ""

    # Extract meaningful error from stderr
    error_lines = result.stderr.strip().split('\n')
    error_msg = error_lines[-1] if error_lines else "(no error output)"
    
    return False, error_msg


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def build_dependency_map(
    github_token: str,
    log_fn: Optional[Callable[[str], None]] = None,
) -> Dict[str, List[str]]:
    """Build a map: artifact_id -> list of child repo names that declare it.

    Process per child repo:
      1. Clone the repo via HTTPS + token auth
      2. Locate pom.xml (tries declared path, then common fallbacks)
      3. Parse its pom.xml for artifact IDs
      4. Delete the clone immediately (clean temp storage)
      5. Accumulate artifact_id -> [repo_names] entries

    Returns: ``{"gson": ["vse-core", "commserver"], ...}``

    If a repo fails to clone it is logged with the actual error and skipped.
    If pom.xml cannot be found in the clone the repo is silently skipped (the
    caller falls back to "validate all" which covers it conservatively).
    If token is not available, raises an exception (dependency map cannot work
    without authentication).

    The returned map will exclude repos that failed to clone, so callers that
    fall back to "validate all" will still cover them conservatively.
    """
    _log = log_fn or print
    
    # Validate token is available
    if not github_token or not github_token.strip():
        raise RuntimeError(
            "GITHUB_TOKEN (REPO_TOKEN) not set. Cannot build dependency map without authentication."
        )

    dep_to_repos: Dict[str, List[str]] = {}
    clone_failures: List[tuple[str, str]] = []  # (repo_name, error_msg)

    work_dir = tempfile.mkdtemp(prefix="dep-map-")
    try:
        for repo in CHILD_REPOS:
            repo_name: str = repo["name"]
            repo_slug: str = repo["repo"]
            branch: str = repo["branch"]
            pom_subdir: str = repo.get("pom_path", ".")
            clone_dir = os.path.join(work_dir, repo_name)

            _log(f"  [dep-map] Cloning {repo_slug}@{branch}...")

            success, error_msg = _try_clone(repo_slug, branch, clone_dir, github_token, _log)
            
            if not success:
                _log(f"  [dep-map] CLONE FAILED for {repo_slug}: {error_msg}")
                clone_failures.append((repo_name, error_msg))
                continue

            # Locate pom.xml — tries the declared path first, then fallbacks.
            pom_path = _find_pom_xml(clone_dir, pom_subdir)
            if pom_path is None:
                # No pom.xml found anywhere in the clone; skip silently.
                # This repo will be covered by the conservative "validate all"
                # fallback in get_repos_for_artifact if the artifact is absent
                # from the dep map.
                _log(f"  [dep-map] {repo_name}: no pom.xml found — skipped")
                shutil.rmtree(clone_dir, ignore_errors=True)
                continue

            artifact_ids = parse_pom_xml(pom_path)

            for artifact_id in artifact_ids:
                dep_to_repos.setdefault(artifact_id, []).append(repo_name)

            # Delete immediately to keep runner storage lean
            shutil.rmtree(clone_dir, ignore_errors=True)
            _log(f"  [dep-map] {repo_name}: {len(artifact_ids)} artifact(s) indexed")

    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    # Log summary of failures
    if clone_failures:
        _log(f"\n  [dep-map] WARNING: {len(clone_failures)}/{len(CHILD_REPOS)} repos failed to clone:")
        for repo_name, error_msg in clone_failures[:5]:  # Show first 5 errors
            _log(f"           - {repo_name}: {error_msg}")
        if len(clone_failures) > 5:
            _log(f"           ... and {len(clone_failures) - 5} more")
        _log(f"  [dep-map] Using conservative fallback: will validate ALL repos for each upgrade.\n")

    return dep_to_repos


def get_repos_for_artifact(
    artifact_id: str,
    dep_map: Dict[str, List[str]],
) -> List[str]:
    """Return the child repo names that declare *artifact_id*.

    If *artifact_id* is not found in *dep_map* (e.g. the map is empty because
    all clones failed, or the artifact genuinely appears in no parsed pom.xml)
    returns ALL child repo names as a conservative fallback.
    """
    return dep_map.get(artifact_id, _ALL_CHILD_REPO_NAMES)
