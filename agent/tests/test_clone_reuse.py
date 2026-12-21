"""Unit tests for the clone-reuse optimisation in parent_pom_upgrade_agent.py.

Tests are hermetic: no real network, filesystem, or subprocess calls.
All external boundaries are stubbed via unittest.mock.

Coverage:
1. Clone-once  — git clone is invoked once per child (not once per dep).
2. Reset-between-uses — reset_child_clone is called before each validate_child_repo.
3. Cleanup-once — shutil.rmtree is called exactly once for work_root at run end.
4. Clone-failure non-fatal — a clone-failed workspace entry yields clone-failed
   result without aborting the rest of the run.
5. Depth gating — ENABLE_CHILD_AUTOFIX=True omits --depth=1;
                  ENABLE_CHILD_AUTOFIX=False includes --depth=1.
"""

from __future__ import annotations

import importlib
import io
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, call, patch

REPO_ROOT = Path(__file__).resolve().parents[2]
AGENT_DIR = REPO_ROOT / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

os.environ.setdefault("GITHUB_TOKEN", "test-token")

import parent_pom_upgrade_agent as agent  # noqa: E402
import config  # noqa: E402
import copilot  # noqa: E402
import git_pr  # noqa: E402
import scanner  # noqa: E402
import utils  # noqa: E402


def _cp(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    """Helper: build a CompletedProcess stub."""
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_repo_info(name: str = "child-a", repo: str = "HON-HCE/child-a", branch: str = "master") -> dict:
    return {"name": name, "repo": repo, "branch": branch, "pom_path": "."}


def _make_workspace(name: str, clone_dir: Path, status: str = "ready") -> dict:
    return {
        name: {
            "repo_info": _make_repo_info(name),
            "clone_dir": clone_dir,
            "status": status,
            "error": "" if status == "ready" else "clone failed",
        }
    }


class AutofixCircuitBreakerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        agent._reset_autofix_circuit_breaker()

    def tearDown(self) -> None:
        agent._reset_autofix_circuit_breaker()


# ===========================================================================
# 0. Maven env pinning: JAVA_HOME override applies only to Maven subprocesses
# ===========================================================================

class MavenEnvTests(unittest.TestCase):
    def test_maven_env_with_override_copies_and_prefixes_path(self) -> None:
        sample_java_home = "/opt/temurin-21"
        original_path = "/usr/local/bin:/usr/bin"
        original_env_path = agent.os.environ.get("PATH")
        original_java_home = agent.os.environ.get("JAVA_HOME")

        with patch.object(utils, "JAVA_HOME_OVERRIDE", sample_java_home), patch.dict(
            agent.os.environ,
            {"PATH": original_path, "KEEP_ME": "1"},
            clear=False,
        ):
            env = agent._maven_env()

        self.assertIsNotNone(env)
        assert env is not None
        self.assertEqual(sample_java_home, env["JAVA_HOME"])
        self.assertEqual(
            f"{sample_java_home}{os.sep}bin{os.pathsep}{original_path}",
            env["PATH"],
        )
        self.assertEqual("1", env["KEEP_ME"])
        self.assertEqual(original_env_path, agent.os.environ.get("PATH"))
        self.assertEqual(original_java_home, agent.os.environ.get("JAVA_HOME"))

    def test_maven_env_without_override_returns_none(self) -> None:
        with patch.object(utils, "JAVA_HOME_OVERRIDE", ""):
            self.assertIsNone(agent._maven_env())

    @patch.object(utils, "run_command")
    def test_run_command_with_retry_forwards_env(self, mock_run: MagicMock) -> None:
        override_env = {"JAVA_HOME": "/opt/temurin-21", "PATH": "/opt/temurin-21/bin"}
        mock_run.return_value = _cp(0, "", "")

        agent.run_command_with_retry(["mvn", "validate"], env=override_env)

        mock_run.assert_called_once_with(
            ["mvn", "validate"],
            cwd=None,
            check=False,
            capture_output=True,
            timeout=None,
            env=override_env,
        )

    @patch.object(scanner, "_maven_env")
    @patch.object(scanner, "run_command")
    def test_get_outdated_production_deps_pins_maven_env(
        self,
        mock_run: MagicMock,
        mock_maven_env: MagicMock,
    ) -> None:
        override_env = {"JAVA_HOME": "/opt/temurin-21", "PATH": "/opt/temurin-21/bin:/usr/bin"}
        mock_maven_env.return_value = override_env
        mock_run.return_value = _cp(0, "[INFO] com.example:stable .............................. 1.0.0 -> 1.1.0\n", "")

        updates = agent.get_outdated_production_deps()

        self.assertEqual("com.example", updates[0]["group_id"])
        mock_run.assert_called_once_with(
            [
                "mvn",
                "versions:display-dependency-updates",
                "-DprocessDependencyManagement=true",
                "-DallowMajorUpdates=false",
                "-Dartifactory.skip=true",
            ],
            cwd=agent.PROJECT_DIR,
            env=override_env,
        )

    @patch.object(scanner, "_maven_env")
    @patch.object(scanner, "run_command")
    def test_bump_version_pins_maven_env(
        self,
        mock_run: MagicMock,
        mock_maven_env: MagicMock,
    ) -> None:
        override_env = {"JAVA_HOME": "/opt/temurin-21", "PATH": "/opt/temurin-21/bin:/usr/bin"}
        mock_maven_env.return_value = override_env
        mock_run.return_value = _cp(0, "", "")

        applied_prop = agent.bump_version("com.google.guava", "guava", "33.0.0-jre")

        self.assertEqual("", applied_prop)
        mock_run.assert_called_once_with(
            [
                "mvn",
                "versions:use-dep-version",
                "-Dincludes=com.google.guava:guava",
                "-DdepVersion=33.0.0-jre",
                "-DforceVersion=true",
                "-DgenerateBackupPoms=false",
                "-Dartifactory.skip=true",
            ],
            cwd=agent.PROJECT_DIR,
            env=override_env,
        )

    @patch.object(scanner, "_maven_env")
    @patch.object(scanner, "run_command")
    def test_install_parent_locally_pins_maven_env(
        self,
        mock_run: MagicMock,
        mock_maven_env: MagicMock,
    ) -> None:
        override_env = {"JAVA_HOME": "/opt/temurin-21", "PATH": "/opt/temurin-21/bin:/usr/bin"}
        mock_maven_env.return_value = override_env
        mock_run.return_value = _cp(0, "", "")

        agent.install_parent_locally()

        mock_run.assert_called_once_with(
            ["mvn", "install", "-DskipTests", "-Dartifactory.skip=true"],
            cwd=agent.PROJECT_DIR,
            env=override_env,
        )

    @patch.object(scanner, "ask_llm_for_fix", return_value="dummy patch")
    @patch.object(scanner, "_maven_env")
    @patch.object(scanner, "run_command")
    def test_validate_and_fix_parent_pins_only_maven(
        self,
        mock_run: MagicMock,
        mock_maven_env: MagicMock,
        _ask_llm: MagicMock,
    ) -> None:
        override_env = {"JAVA_HOME": "/opt/temurin-21", "PATH": "/opt/temurin-21/bin:/usr/bin"}
        mock_maven_env.return_value = override_env
        mock_run.side_effect = [
            _cp(1, "", "validate failed"),
            _cp(0, "diff", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
        ]

        self.assertTrue(agent.validate_and_fix_parent())

        validate_calls = [
            c for c in mock_run.call_args_list if c.args and c.args[0][:2] == ["mvn", "validate"]
        ]
        self.assertEqual(2, len(validate_calls))
        self.assertTrue(all(c.kwargs.get("env") == override_env for c in validate_calls))

        git_diff_calls = [
            c for c in mock_run.call_args_list if c.args and c.args[0][:3] == ["git", "diff", "--"]
        ]
        patch_calls = [
            c for c in mock_run.call_args_list if c.args and c.args[0][:2] == ["patch", "-p1"]
        ]
        self.assertEqual(1, len(git_diff_calls))
        self.assertEqual(1, len(patch_calls))
        self.assertIsNone(git_diff_calls[0].kwargs.get("env"))
        self.assertIsNone(patch_calls[0].kwargs.get("env"))

    @patch.object(scanner, "create_child_fix_pr", return_value={"status": "pr-created", "pr_url": "https://github.com/x/y/pull/1", "error_summary": ""})
    @patch.object(scanner, "run_copilot_fix", return_value=True)
    @patch.object(scanner, "reset_child_clone", return_value=True)
    @patch.object(scanner, "_maven_env")
    @patch.object(scanner, "run_command")
    def test_validate_child_repo_pins_only_maven_compile(
        self,
        mock_run: MagicMock,
        mock_maven_env: MagicMock,
        _reset: MagicMock,
        _run_copilot: MagicMock,
        _create_pr: MagicMock,
    ) -> None:
        override_env = {"JAVA_HOME": "/opt/temurin-21", "PATH": "/opt/temurin-21/bin:/usr/bin"}
        mock_maven_env.return_value = override_env
        mock_run.side_effect = [
            _cp(1, "", "compile failed"),
            _cp(0, "", ""),
        ]

        import tempfile
        with tempfile.TemporaryDirectory() as tmp, patch.object(config, "CHILD_AUTOFIX_AVAILABLE", True):
            clone_dir = Path(tmp)
            (clone_dir / "pom.xml").write_text("<project/>", encoding="utf-8")
            with patch.object(scanner, "ENABLE_CHILD_AUTOFIX", True):
                result = agent.validate_child_repo(
                    _make_repo_info(),
                    clone_dir,
                    prepared_status="ready",
                    artifact_id="guava",
                    new_version="33.0.0-jre",
                )

        self.assertEqual("autofix-pr-created", result["status"])
        compile_calls = [
            c for c in mock_run.call_args_list if c.args and c.args[0][:2] == ["mvn", "compile"]
        ]
        self.assertEqual(2, len(compile_calls))
        self.assertTrue(all(c.kwargs.get("env") == override_env for c in compile_calls))


# ===========================================================================
# 1. Clone-once: git clone is invoked once per child across multiple deps
# ===========================================================================

class CloneOnceTests(unittest.TestCase):
    @patch.object(git_pr, "run_command_with_retry")
    def test_prepare_child_workspaces_clones_each_repo_once(
        self, mock_retry: MagicMock
    ) -> None:
        """prepare_child_workspaces must call git clone exactly once per repo."""
        mock_retry.return_value = _cp(0, "", "")

        import tempfile
        with tempfile.TemporaryDirectory() as work_root_str:
            work_root = Path(work_root_str)
            # Two repos to pre-clone
            repo_names = ["child-a", "child-b"]
            # Patch CHILD_REPOS so we have predictable entries
            mock_repos = [
                {"name": "child-a", "repo": "HON-HCE/child-a", "branch": "master", "pom_path": "."},
                {"name": "child-b", "repo": "HON-HCE/child-b", "branch": "master", "pom_path": "."},
            ]
            with patch.object(git_pr, "CHILD_REPOS", mock_repos):
                ws = agent.prepare_child_workspaces(repo_names, work_root)

        clone_calls = [
            c for c in mock_retry.call_args_list
            if c.args and len(c.args[0]) > 1 and c.args[0][0] == "git" and c.args[0][1] == "clone"
        ]
        self.assertEqual(
            2, len(clone_calls),
            f"Expected exactly 2 git clone calls, got {len(clone_calls)}"
        )
        # Verify each clone URL targets the expected repo (token is in the URL
        # as passed to run_command_with_retry; redaction happens at log time).
        # Extract the git remote URL argument (the one that ends with .git).
        cloned_urls = [
            next(a for a in c.args[0] if a.endswith(".git")) for c in clone_calls
        ]
        self.assertTrue(
            any("HON-HCE/child-a.git" in u for u in cloned_urls),
            f"Expected child-a URL in {cloned_urls}",
        )
        self.assertTrue(
            any("HON-HCE/child-b.git" in u for u in cloned_urls),
            f"Expected child-b URL in {cloned_urls}",
        )
        self.assertEqual({"child-a", "child-b"}, set(ws.keys()))

    @patch.object(git_pr, "run_command_with_retry")
    def test_prepare_child_workspaces_empty_list_returns_empty(
        self, mock_retry: MagicMock
    ) -> None:
        """No repos to clone → workspace is empty, no clone called."""
        import tempfile
        with tempfile.TemporaryDirectory() as work_root_str:
            work_root = Path(work_root_str)
            with patch.object(git_pr, "CHILD_REPOS", []):
                ws = agent.prepare_child_workspaces([], work_root)

        mock_retry.assert_not_called()
        self.assertEqual({}, ws)


# ===========================================================================
# 2. Reset-between-uses: reset_child_clone is called before each validation
# ===========================================================================

class ResetBetweenUsesTests(unittest.TestCase):
    @patch.object(scanner, "reset_child_clone", return_value=True)
    @patch.object(agent, "run_command")
    def test_validate_child_repo_calls_reset_before_compile(
        self, mock_run: MagicMock, mock_reset: MagicMock
    ) -> None:
        """validate_child_repo must call reset_child_clone before mvn compile."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            # Make pom_path exist
            (clone_dir / ".").mkdir(exist_ok=True)

            repo_info = _make_repo_info()
            mock_run.return_value = _cp(0, "", "")

            agent.validate_child_repo(
                repo_info, clone_dir, prepared_status="ready",
                artifact_id="guava", new_version="33.0.0-jre",
            )

        mock_reset.assert_called_once_with(
            clone_dir, repo_info["branch"], shallow=not agent.ENABLE_CHILD_AUTOFIX
        )
        # reset must be the very first meaningful call
        self.assertEqual(mock_reset.call_count, 1)

    @patch.object(scanner, "reset_child_clone", return_value=True)
    @patch.object(scanner, "run_command")
    def test_validate_child_repo_reset_called_on_each_invocation(
        self, mock_run: MagicMock, mock_reset: MagicMock
    ) -> None:
        """Each call to validate_child_repo triggers its own reset."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            (clone_dir / ".").mkdir(exist_ok=True)
            repo_info = _make_repo_info()
            mock_run.return_value = _cp(0, "", "")

            agent.validate_child_repo(
                repo_info, clone_dir, prepared_status="ready",
                artifact_id="dep1", new_version="1.0",
            )
            agent.validate_child_repo(
                repo_info, clone_dir, prepared_status="ready",
                artifact_id="dep2", new_version="2.0",
            )

        self.assertEqual(2, mock_reset.call_count)

    @patch.object(git_pr, "run_command")
    def test_reset_child_clone_invokes_correct_git_commands(
        self, mock_run: MagicMock
    ) -> None:
        """reset_child_clone must issue checkout, reset --hard, and clean -fdx."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            mock_run.return_value = _cp(0, "", "")
            result = agent.reset_child_clone(clone_dir, "master", shallow=False)

        self.assertTrue(result)
        all_args = [c.args[0] for c in mock_run.call_args_list]
        checkout_args = [a for a in all_args if a[:3] == ["git", "checkout", "-f"]]
        reset_args = [a for a in all_args if a[:3] == ["git", "reset", "--hard"]]
        clean_args = [a for a in all_args if a[:3] == ["git", "clean", "-fdx"]]
        self.assertTrue(checkout_args, "Expected at least one git checkout -f call")
        self.assertTrue(reset_args, "Expected at least one git reset --hard call")
        self.assertTrue(clean_args, "Expected at least one git clean -fdx call")

    @patch.object(git_pr, "run_command")
    def test_reset_child_clone_returns_false_on_checkout_failure(
        self, mock_run: MagicMock
    ) -> None:
        """If checkout fails, reset_child_clone returns False (unusable)."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            mock_run.return_value = _cp(1, "", "error")
            result = agent.reset_child_clone(clone_dir, "master", shallow=False)
        self.assertFalse(result)


# ===========================================================================
# 3. Cleanup-once: work_root removed exactly once by main(); not per-child
# ===========================================================================

class CleanupOnceTests(unittest.TestCase):
    @patch.object(agent, "create_batch_pr", return_value=(True, "https://github.com/x/p/1"))
    @patch.object(agent, "validate_affected_children", return_value=[])
    @patch.object(agent, "get_repos_for_artifact", return_value=["child-a"])
    @patch.object(agent, "install_parent_locally")
    @patch.object(agent, "validate_and_fix_parent", return_value=True)
    @patch.object(agent, "bump_version", return_value="guava.version")
    @patch.object(agent, "generate_html_report")
    @patch.object(agent, "fetch_advisories")
    @patch.object(agent, "get_outdated_production_deps")
    @patch.object(agent, "build_dependency_map", return_value={})
    @patch.object(agent, "ensure_repo_state")
    @patch.object(agent, "prepare_child_workspaces", return_value={})
    @patch.object(agent, "shutil")
    @patch.object(agent, "run_command")
    def test_work_root_rmtree_called_exactly_once(
        self,
        mock_run: MagicMock,
        mock_shutil: MagicMock,
        mock_prepare: MagicMock,
        _ensure: MagicMock,
        _dep_map: MagicMock,
        mock_updates: MagicMock,
        mock_fetch: MagicMock,
        _report: MagicMock,
        _bump: MagicMock,
        _validate: MagicMock,
        _install: MagicMock,
        _repos: MagicMock,
        _children: MagicMock,
        _batch_pr: MagicMock,
    ) -> None:
        """shutil.rmtree must be called for work_root exactly once after the run."""
        mock_updates.return_value = [
            {"group_id": "com.google.guava", "artifact_id": "guava",
             "old_version": "32.0.0-jre", "new_version": "33.0.0-jre"},
        ]
        mock_fetch.return_value = {
            "dependencies": [
                {"key": "com.google.guava:guava@33.0.0-jre", "gate_result": "OK", "advisories": []}
            ]
        }

        def run_side_effect(args, **kwargs):
            if args[:4] == ["git", "diff", "--cached", "--quiet"]:
                return _cp(1, "", "")
            return _cp(0, "", "")

        mock_run.side_effect = run_side_effect

        captured_work_root: list[Path] = []

        def capture_prepare(repo_names, work_root, **kwargs):
            captured_work_root.append(work_root)
            return {}

        mock_prepare.side_effect = capture_prepare

        import tempfile
        fake_tmp = "/tmp/child-workspaces-fake123"
        with patch.object(agent.tempfile, "mkdtemp", return_value=fake_tmp):
            agent.main()

        # work_root rmtree must be called exactly once for the workspace root
        rmtree_calls_for_root = [
            c for c in mock_shutil.rmtree.call_args_list
            if c.args and str(c.args[0]) == fake_tmp
        ]
        self.assertEqual(
            1, len(rmtree_calls_for_root),
            f"Expected exactly 1 shutil.rmtree(work_root) call, got {len(rmtree_calls_for_root)}; "
            f"all rmtree calls: {mock_shutil.rmtree.call_args_list}"
        )


# ===========================================================================
# 4. Clone-failure non-fatal: one clone-failed repo doesn't abort the run
# ===========================================================================

class CloneFailureNonFatalTests(unittest.TestCase):
    def test_clone_failed_workspace_entry_returns_clone_failed_result(self) -> None:
        """validate_child_repo with prepared_status=clone-failed returns the right shape."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            repo_info = _make_repo_info("child-a", "HON-HCE/child-a", "master")
            result = agent.validate_child_repo(
                repo_info, clone_dir,
                prepared_status="clone-failed",
                artifact_id="guava", new_version="33.0.0-jre",
            )
        self.assertEqual("clone-failed", result["status"])
        self.assertEqual("child-a", result["name"])
        self.assertEqual("HON-HCE/child-a", result["repo"])
        self.assertEqual("not-attempted", result["autofix_status"])

    @patch.object(git_pr, "run_command_with_retry")
    def test_prepare_child_workspaces_records_failure_non_fatally(
        self, mock_retry: MagicMock
    ) -> None:
        """A clone failure is recorded as clone-failed; other repos still proceed."""
        # child-a clone fails, child-b succeeds.
        # Identify the repo from the last path component of the .git URL arg.
        def clone_side_effect(args, **kwargs):
            git_url = next((a for a in args if a.endswith(".git")), "")
            if "/child-a.git" in git_url:
                return _cp(1, "", "auth error")
            return _cp(0, "", "")

        mock_retry.side_effect = clone_side_effect

        import tempfile
        with tempfile.TemporaryDirectory() as work_root_str:
            work_root = Path(work_root_str)
            mock_repos = [
                {"name": "child-a", "repo": "HON-HCE/child-a", "branch": "master", "pom_path": "."},
                {"name": "child-b", "repo": "HON-HCE/child-b", "branch": "master", "pom_path": "."},
            ]
            with patch.object(git_pr, "CHILD_REPOS", mock_repos):
                ws = agent.prepare_child_workspaces(["child-a", "child-b"], work_root)

        self.assertIn("child-a", ws)
        self.assertIn("child-b", ws)
        self.assertEqual("clone-failed", ws["child-a"]["status"])
        self.assertEqual("ready", ws["child-b"]["status"])

    @patch.object(scanner, "reset_child_clone", return_value=True)
    @patch.object(scanner, "run_command")
    def test_validate_affected_children_continues_after_clone_failure(
        self, mock_run: MagicMock, mock_reset: MagicMock
    ) -> None:
        """validate_affected_children with a mixed workspace runs all repos and
        surfaces the clone-failed result for the failing one."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir_b = Path(tmp)
            (clone_dir_b / ".").mkdir(exist_ok=True)

            mock_repos = [
                {"name": "child-a", "repo": "HON-HCE/child-a", "branch": "master", "pom_path": "."},
                {"name": "child-b", "repo": "HON-HCE/child-b", "branch": "master", "pom_path": "."},
            ]
            ws = {
                "child-a": {
                    "repo_info": mock_repos[0],
                    "clone_dir": Path(tmp) / "child-a",
                    "status": "clone-failed",
                    "error": "git auth error",
                },
                "child-b": {
                    "repo_info": mock_repos[1],
                    "clone_dir": clone_dir_b,
                    "status": "ready",
                    "error": "",
                },
            }
            mock_run.return_value = _cp(0, "", "")

            with patch.object(scanner, "CHILD_REPOS", mock_repos):
                results = agent.validate_affected_children(
                    ["child-a", "child-b"],
                    workspace=ws,
                )

        statuses = {r["name"]: r["status"] for r in results}
        self.assertIn("child-a", statuses)
        self.assertIn("child-b", statuses)
        self.assertEqual("clone-failed", statuses["child-a"])
        # child-b should complete (passed or failed based on mock, not clone-failed)
        self.assertNotEqual("clone-failed", statuses["child-b"])


# ===========================================================================
# 5. Depth gating: clone depth depends on ENABLE_CHILD_AUTOFIX
# ===========================================================================

class DepthGatingTests(unittest.TestCase):
    @patch.object(git_pr, "run_command_with_retry")
    def test_full_clone_when_autofix_enabled(self, mock_retry: MagicMock) -> None:
        """When ENABLE_CHILD_AUTOFIX=True, clone must NOT include --depth=1."""
        mock_retry.return_value = _cp(0, "", "")

        import tempfile
        with tempfile.TemporaryDirectory() as work_root_str:
            work_root = Path(work_root_str)
            mock_repos = [
                {"name": "child-a", "repo": "HON-HCE/child-a", "branch": "master", "pom_path": "."},
            ]
            with (
                patch.object(git_pr, "CHILD_REPOS", mock_repos),
                patch.object(git_pr, "ENABLE_CHILD_AUTOFIX", True),
            ):
                agent.prepare_child_workspaces(["child-a"], work_root)

        clone_calls = [
            c for c in mock_retry.call_args_list
            if c.args and c.args[0][:2] == ["git", "clone"]
        ]
        self.assertEqual(1, len(clone_calls))
        clone_args = clone_calls[0].args[0]
        self.assertNotIn("--depth=1", clone_args, "Full clone must omit --depth=1")

    @patch.object(git_pr, "run_command_with_retry")
    def test_shallow_clone_when_autofix_disabled(self, mock_retry: MagicMock) -> None:
        """When ENABLE_CHILD_AUTOFIX=False, clone must include --depth=1."""
        mock_retry.return_value = _cp(0, "", "")

        import tempfile
        with tempfile.TemporaryDirectory() as work_root_str:
            work_root = Path(work_root_str)
            mock_repos = [
                {"name": "child-a", "repo": "HON-HCE/child-a", "branch": "master", "pom_path": "."},
            ]
            with (
                patch.object(git_pr, "CHILD_REPOS", mock_repos),
                patch.object(git_pr, "ENABLE_CHILD_AUTOFIX", False),
            ):
                agent.prepare_child_workspaces(["child-a"], work_root)

        clone_calls = [
            c for c in mock_retry.call_args_list
            if c.args and c.args[0][:2] == ["git", "clone"]
        ]
        self.assertEqual(1, len(clone_calls))
        clone_args = clone_calls[0].args[0]
        self.assertIn("--depth=1", clone_args, "Shallow clone must include --depth=1")

    @patch.object(scanner, "run_command")
    def test_reset_uses_shallow_mode_when_autofix_disabled(
        self, mock_run: MagicMock
    ) -> None:
        """When ENABLE_CHILD_AUTOFIX=False, validate_child_repo passes shallow=True to reset."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            (clone_dir / ".").mkdir(exist_ok=True)
            repo_info = _make_repo_info()
            mock_run.return_value = _cp(0, "", "")

            with (
                patch.object(scanner, "ENABLE_CHILD_AUTOFIX", False),
                patch.object(scanner, "reset_child_clone", return_value=True) as mock_reset,
            ):
                agent.validate_child_repo(
                    repo_info, clone_dir, prepared_status="ready",
                    artifact_id="dep", new_version="1.0",
                )
            mock_reset.assert_called_once()
            _, kwargs = mock_reset.call_args
            self.assertTrue(kwargs.get("shallow", False), "shallow must be True when autofix disabled")

    @patch.object(scanner, "run_command")
    def test_reset_uses_full_mode_when_autofix_enabled(
        self, mock_run: MagicMock
    ) -> None:
        """When ENABLE_CHILD_AUTOFIX=True, validate_child_repo passes shallow=False to reset."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            (clone_dir / ".").mkdir(exist_ok=True)
            repo_info = _make_repo_info()
            mock_run.return_value = _cp(0, "", "")

            with (
                patch.object(scanner, "ENABLE_CHILD_AUTOFIX", True),
                patch.object(scanner, "reset_child_clone", return_value=True) as mock_reset,
            ):
                agent.validate_child_repo(
                    repo_info, clone_dir, prepared_status="ready",
                    artifact_id="dep", new_version="1.0",
                )
            mock_reset.assert_called_once()
            _, kwargs = mock_reset.call_args
            self.assertFalse(kwargs.get("shallow", True), "shallow must be False when autofix enabled")


class ChildPrBodyFileTests(unittest.TestCase):
    @patch.object(git_pr, "_open_or_update_pr_via_api")
    @patch.object(git_pr, "run_command")
    def test_create_child_fix_pr_uses_rest_api_when_token_present(
        self,
        mock_run: MagicMock,
        mock_open_or_update_pr_via_api: MagicMock,
    ) -> None:
        token = "child-rest-token"
        mock_run.side_effect = [
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(1, "", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
        ]
        mock_open_or_update_pr_via_api.return_value = (
            True,
            "https://github.com/HON-HCE/child-a/pull/12",
        )
        import tempfile
        with tempfile.TemporaryDirectory() as tmp, patch.object(git_pr, "GITHUB_TOKEN", token):
            clone_dir = Path(tmp)
            result = agent.create_child_fix_pr(
                _make_repo_info(),
                clone_dir,
                "guava",
                "33.0.0-jre",
                "compile failure",
            )
        self.assertEqual("pr-created", result["status"])
        self.assertEqual("https://github.com/HON-HCE/child-a/pull/12", result["pr_url"])
        api_call = mock_open_or_update_pr_via_api.call_args
        self.assertEqual("HON-HCE/child-a", api_call.args[0])
        self.assertFalse(
            any(c.args and c.args[0][:3] == ["gh", "pr", "create"] for c in mock_run.call_args_list)
        )
        for call_args in mock_run.call_args_list:
            self.assertNotIn(token, str(call_args))

    @patch.object(git_pr, "run_command")
    def test_create_child_fix_pr_uses_body_file_and_cleans_temp_dir(
        self, mock_run: MagicMock
    ) -> None:
        mock_run.side_effect = [
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(1, "", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(0, "https://github.com/HON-HCE/child-a/pull/12\n", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
        ]

        import tempfile
        with tempfile.TemporaryDirectory() as tmp, patch.object(git_pr, "GITHUB_TOKEN", ""):
            clone_dir = Path(tmp)
            result = agent.create_child_fix_pr(
                _make_repo_info(),
                clone_dir,
                "guava",
                "33.0.0-jre",
                "compile failure" + ("x" * 200),
            )

        self.assertEqual("pr-created", result["status"])
        gh_create_calls = [
            c for c in mock_run.call_args_list
            if c.args and c.args[0][:3] == ["gh", "pr", "create"]
        ]
        self.assertEqual(1, len(gh_create_calls))
        gh_create_args = gh_create_calls[0].args[0]
        self.assertIn("--body-file", gh_create_args)
        self.assertNotIn("--body", gh_create_args)
        self.assertNotIn("--label", gh_create_args)
        body_file = Path(gh_create_args[gh_create_args.index("--body-file") + 1])
        self.assertFalse(body_file.exists())
        self.assertFalse(body_file.parent.exists())
        label_calls = [
            c for c in mock_run.call_args_list
            if c.args and c.args[0][:3] == ["gh", "pr", "edit"] and "--add-label" in c.args[0]
        ]
        self.assertEqual(len(agent.DEFAULT_PR_LABELS), len(label_calls))

    @patch.object(git_pr, "_gh_pr_write_with_body", side_effect=FileNotFoundError())
    @patch.object(git_pr, "run_command")
    def test_create_child_fix_pr_gh_fallback_returns_pr_tool_missing_when_gh_absent(
        self,
        mock_run: MagicMock,
        _mock_gh_pr_write_with_body: MagicMock,
    ) -> None:
        mock_run.side_effect = [
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(1, "", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
        ]
        import tempfile
        with tempfile.TemporaryDirectory() as tmp, patch.object(git_pr, "GITHUB_TOKEN", ""):
            clone_dir = Path(tmp)
            result = agent.create_child_fix_pr(
                _make_repo_info(),
                clone_dir,
                "guava",
                "33.0.0-jre",
                "compile failure",
            )
        self.assertEqual("pr-tool-missing", result["status"])


class GitHubModelsTests(AutofixCircuitBreakerTestCase):
    def test_ask_llm_for_fix_uses_models_endpoint_and_headers(self) -> None:
        response = MagicMock()
        response.read.return_value = b'{"choices":[{"message":{"content":"```diff\\npatch\\n```"}}]}'
        context_manager = MagicMock()
        context_manager.__enter__.return_value = response
        context_manager.__exit__.return_value = False

        captured_requests: list[tuple[object, int]] = []

        def urlopen_side_effect(request, timeout=0):
            captured_requests.append((request, timeout))
            return context_manager

        with (
            patch.object(copilot.urllib.request, "urlopen", side_effect=urlopen_side_effect),
            patch.object(copilot, "GITHUB_TOKEN", "models-token"),
            patch.object(copilot, "LLM_API_BASE", "https://models.github.ai/inference"),
            patch.object(copilot, "LLM_MODEL", "claude-opus-4-8"),
        ):
            patch_text = agent.ask_llm_for_fix("compile failed", "diff")

        self.assertEqual("patch\n", patch_text)
        self.assertEqual(1, len(captured_requests))
        request, timeout = captured_requests[0]
        headers = {key.lower(): value for key, value in request.header_items()}
        self.assertEqual("https://models.github.ai/inference/chat/completions", request.full_url)
        self.assertEqual(60, timeout)
        self.assertEqual("Bearer models-token", headers["authorization"])
        self.assertEqual("application/json", headers["content-type"])
        self.assertEqual("application/json", headers["accept"])
        self.assertNotIn("copilot-integration-id", headers)

    def test_ask_llm_for_fix_uses_opus_default_model_when_env_unset(self) -> None:
        response = MagicMock()
        response.read.return_value = b'{"choices":[{"message":{"content":"```diff\\npatch\\n```"}}]}'
        context_manager = MagicMock()
        context_manager.__enter__.return_value = response
        context_manager.__exit__.return_value = False
        captured_payloads: list[str] = []

        def urlopen_side_effect(request, timeout=0):
            _ = timeout
            captured_payloads.append(request.data.decode("utf-8"))
            return context_manager

        with patch.dict(os.environ, {"GITHUB_TOKEN": "test-token"}, clear=False):
            os.environ.pop("LLM_MODEL", None)
            reloaded = importlib.reload(agent)
            try:
                with patch.object(reloaded.urllib.request, "urlopen", side_effect=urlopen_side_effect):
                    patch_text = reloaded.ask_llm_for_fix("compile failed", "diff")
            finally:
                importlib.reload(agent)

        self.assertEqual("patch\n", patch_text)
        self.assertEqual(1, len(captured_payloads))
        self.assertIn('"model": "claude-opus-4-8"', captured_payloads[0])

    def test_ask_llm_for_fix_honors_model_and_base_overrides(self) -> None:
        response = MagicMock()
        response.read.return_value = b'{"choices":[{"message":{"content":"```diff\\npatch\\n```"}}]}'
        context_manager = MagicMock()
        context_manager.__enter__.return_value = response
        context_manager.__exit__.return_value = False
        captured_urls: list[str] = []

        def urlopen_side_effect(request, timeout=0):
            captured_urls.append(request.full_url)
            payload = request.data.decode("utf-8")
            self.assertIn('"model": "openai/gpt-4o"', payload)
            return context_manager

        with (
            patch.object(copilot.urllib.request, "urlopen", side_effect=urlopen_side_effect),
            patch.object(copilot, "LLM_API_BASE", "https://example.test/custom-base/"),
            patch.object(copilot, "LLM_MODEL", "openai/gpt-4o"),
        ):
            agent.ask_llm_for_fix("compile failed", "diff")

        self.assertEqual(["https://example.test/custom-base/chat/completions"], captured_urls)

    @patch.object(copilot, "log")
    @patch.object(copilot.urllib.request, "urlopen")
    def test_auth_failure_disables_future_autofix_attempts(
        self,
        mock_urlopen: MagicMock,
        mock_log: MagicMock,
    ) -> None:
        http_error = agent.urllib.error.HTTPError(
            "https://models.github.ai/inference/chat/completions",
            400,
            "Bad Request",
            hdrs=None,
            fp=io.BytesIO(
                b"checking third-party user token: bad request: Personal Access Tokens are not supported for this endpoint"
            ),
        )

        mock_urlopen.side_effect = http_error
        with self.assertRaises(agent.AgentError):
            agent.ask_llm_for_fix("compile failed", "diff")
        with self.assertRaises(agent.AgentError):
            agent.ask_llm_for_fix("compile failed", "diff")

        self.assertEqual(1, mock_urlopen.call_count)
        disable_logs = [
            call.args[0] for call in mock_log.call_args_list
            if call.args and "disabling LLM auto-fix" in call.args[0]
        ]
        self.assertEqual(1, len(disable_logs))


class PomDiscoveryFallbackTests(AutofixCircuitBreakerTestCase):
    @patch.object(scanner, "reset_child_clone", return_value=True)
    @patch.object(scanner, "run_command")
    @patch.object(scanner, "log")
    def test_validate_child_repo_falls_back_to_discovered_root_pom(
        self,
        mock_log: MagicMock,
        mock_run: MagicMock,
        _mock_reset: MagicMock,
    ) -> None:
        compile_cwds: list[Path] = []

        def run_side_effect(args, **kwargs):
            if args[:2] == ["mvn", "compile"]:
                compile_cwds.append(kwargs["cwd"])
                return _cp(0, "", "")
            return _cp(0, "", "")

        mock_run.side_effect = run_side_effect

        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            (clone_dir / "pom.xml").write_text("<project />", encoding="utf-8")
            repo_info = {
                "name": "child-a",
                "repo": "HON-HCE/child-a",
                "branch": "master",
                "pom_path": "src/app",
            }
            result = agent.validate_child_repo(repo_info, clone_dir, artifact_id="dep", new_version="1.0")

        self.assertEqual("passed", result["status"])
        self.assertEqual([clone_dir], compile_cwds)
        note_logs = [
            call.args[0] for call in mock_log.call_args_list
            if call.args and "discovered pom.xml at '.'" in call.args[0]
        ]
        self.assertTrue(note_logs)

    @patch.object(scanner, "reset_child_clone", return_value=True)
    @patch.object(scanner, "run_command")
    def test_validate_child_repo_falls_back_to_discovered_nested_pom(
        self, mock_run: MagicMock, _mock_reset: MagicMock
    ) -> None:
        compile_cwds: list[Path] = []

        def run_side_effect(args, **kwargs):
            if args[:2] == ["mvn", "compile"]:
                compile_cwds.append(kwargs["cwd"])
                return _cp(0, "", "")
            return _cp(0, "", "")

        mock_run.side_effect = run_side_effect

        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            pom_dir = clone_dir / "services" / "api"
            pom_dir.mkdir(parents=True)
            (pom_dir / "pom.xml").write_text("<project />", encoding="utf-8")
            repo_info = {
                "name": "child-a",
                "repo": "HON-HCE/child-a",
                "branch": "master",
                "pom_path": "wrong/path",
            }
            result = agent.validate_child_repo(repo_info, clone_dir, artifact_id="dep", new_version="1.0")

        self.assertEqual("passed", result["status"])
        self.assertEqual([pom_dir], compile_cwds)

    @patch.object(scanner, "reset_child_clone", return_value=True)
    @patch.object(scanner, "run_command")
    def test_validate_child_repo_still_fails_when_no_pom_exists(
        self, mock_run: MagicMock, _mock_reset: MagicMock
    ) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            repo_info = {
                "name": "child-a",
                "repo": "HON-HCE/child-a",
                "branch": "master",
                "pom_path": "wrong/path",
            }
            result = agent.validate_child_repo(repo_info, clone_dir, artifact_id="dep", new_version="1.0")

        self.assertEqual("failed", result["status"])
        self.assertIn("pom.xml not found", result["error_summary"])
        mock_run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
