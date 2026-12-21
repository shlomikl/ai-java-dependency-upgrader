import contextlib
import importlib
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch


REPO_ROOT = Path(__file__).resolve().parents[2]
AGENT_DIR = REPO_ROOT / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

os.environ.setdefault("GITHUB_TOKEN", "test-token")

import parent_pom_upgrade_agent as agent  # noqa: E402
import config  # noqa: E402
import copilot  # noqa: E402
import scanner  # noqa: E402
import utils  # noqa: E402


def _cp(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


class _FakeStreamingStdout:
    def __init__(
        self,
        proc: "_FakeStreamingProcess",
        lines: list[str],
        *,
        on_line: object | None = None,
    ) -> None:
        self._proc = proc
        self._lines = iter(lines)
        self._on_line = on_line

    def __iter__(self) -> "_FakeStreamingStdout":
        return self

    def __next__(self) -> str:
        try:
            line = next(self._lines)
        except StopIteration:
            self._proc.returncode = self._proc.final_returncode
            raise
        if self._on_line is not None:
            self._on_line(line)
        return line

    def close(self) -> None:
        return None


class _FakeStreamingProcess:
    def __init__(self, lines: list[str], *, returncode: int = 0, on_line: object | None = None) -> None:
        self.final_returncode = returncode
        self.returncode: int | None = None
        self.wait_called = False
        self.pid = 4321
        self.stdout = _FakeStreamingStdout(self, lines, on_line=on_line)

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        _ = timeout
        self.wait_called = True
        if self.returncode is None:
            self.returncode = self.final_returncode
        return self.returncode

    def kill(self) -> None:
        self.returncode = 1


class _BlockingStdout:
    def __init__(self, proc: "_TimeoutProcess") -> None:
        self._proc = proc

    def __iter__(self) -> "_BlockingStdout":
        return self

    def __next__(self) -> str:
        while not self._proc.killed:
            time.sleep(0.01)
        self._proc.returncode = 1
        raise StopIteration

    def close(self) -> None:
        return None


class _TimeoutProcess:
    def __init__(self) -> None:
        self.returncode: int | None = None
        self.killed = False
        self.pid = 8765
        self.stdout = _BlockingStdout(self)

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if not self.killed:
            raise subprocess.TimeoutExpired(cmd=["copilot"], timeout=timeout or 0)
        self.returncode = 1
        return self.returncode

    def kill(self) -> None:
        self.killed = True
        self.returncode = 1


class CommandRunnerTests(unittest.TestCase):
    @patch.object(agent.subprocess, "Popen")
    def test_run_command_uses_utf8_decode_settings(self, mock_popen: MagicMock) -> None:
        proc = MagicMock()
        proc.communicate.return_value = ("bad\ufffd \u2192", "")
        proc.returncode = 0
        mock_popen.return_value = proc

        result = agent.run_command(["echo", "ok"], cwd=Path("/tmp"))

        kwargs = mock_popen.call_args.kwargs
        self.assertEqual("utf-8", kwargs["encoding"])
        self.assertEqual("replace", kwargs["errors"])
        self.assertEqual("bad\ufffd \u2192", result.stdout)

    @patch.object(agent.subprocess, "Popen")
    def test_run_command_streamed_preserves_utf8_and_replaces_invalid_bytes(self, mock_popen: MagicMock) -> None:
        proc = _FakeStreamingProcess(["bad\ufffd \u2192\n"])
        mock_popen.return_value = proc

        result = agent.run_command_streamed(["copilot", "fix"], cwd=Path("/tmp"))

        kwargs = mock_popen.call_args.kwargs
        self.assertEqual(subprocess.STDOUT, kwargs["stderr"])
        self.assertEqual("utf-8", kwargs["encoding"])
        self.assertEqual("replace", kwargs["errors"])
        self.assertEqual("bad\ufffd \u2192\n", result.stdout)

    @patch.object(utils, "log")
    @patch.object(agent.subprocess, "Popen")
    def test_run_command_streamed_logs_each_line_before_process_exit(
        self,
        mock_popen: MagicMock,
        mock_log: MagicMock,
    ) -> None:
        proc = _FakeStreamingProcess(["first line\n", "second line\n"])
        mock_popen.return_value = proc
        wait_states: list[bool] = []

        def capture_log(_message: str) -> None:
            wait_states.append(proc.wait_called)

        mock_log.side_effect = capture_log

        result = agent.run_command_streamed(["copilot", "fix"])

        self.assertEqual("first line\nsecond line\n", result.stdout)
        self.assertEqual(
            ["  [copilot] first line", "  [copilot] second line"],
            [call.args[0] for call in mock_log.call_args_list],
        )
        self.assertEqual([False, False], wait_states)

    @patch.object(agent.subprocess, "Popen")
    def test_run_command_streamed_redacts_secret_in_live_logs(self, mock_popen: MagicMock) -> None:
        proc = _FakeStreamingProcess(["token maintainer-token\n"])
        mock_popen.return_value = proc

        with patch.object(utils, "COPILOT_GITHUB_TOKEN", "maintainer-token"):
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                result = agent.run_command_streamed(["copilot", "fix"])

        output = buffer.getvalue()
        self.assertIn("***REDACTED***", output)
        self.assertNotIn("maintainer-token", output)
        self.assertEqual("token ***REDACTED***\n", result.stdout)

    @patch.object(agent.subprocess, "Popen")
    def test_run_command_streamed_kills_process_tree_on_timeout(self, mock_popen: MagicMock) -> None:
        mock_popen.return_value = _TimeoutProcess()

        if agent.sys.platform == "win32":
            with patch.object(agent.subprocess, "run") as mock_taskkill:
                with self.assertRaises(subprocess.CalledProcessError) as ctx:
                    agent.run_command_streamed(["copilot", "fix"], timeout=0.01)
                self.assertIn("timed out", ctx.exception.stderr.lower())
                self.assertTrue(mock_taskkill.called)
        else:
            with (
                patch.object(agent.os, "getpgid", return_value=999),
                patch.object(agent.os, "killpg") as mock_killpg,
            ):
                with self.assertRaises(subprocess.CalledProcessError) as ctx:
                    agent.run_command_streamed(["copilot", "fix"], timeout=0.01)
                self.assertIn("timed out", ctx.exception.stderr.lower())
                mock_killpg.assert_called_once_with(999, agent.signal.SIGKILL)


class CopilotCliInvocationTests(unittest.TestCase):
    def test_classify_token_reports_redacted_metadata(self) -> None:
        with patch.object(copilot, "COPILOT_GITHUB_TOKEN_SOURCE", "GH_TOKEN"):
            self.assertEqual(
                {
                    "source": "GH_TOKEN",
                    "format": "fine-grained(github_pat_)",
                    "length": 17,
                    "last4": "cdef",
                },
                agent.classify_token("github_pat_abcdef"),
            )

        with patch.object(copilot, "COPILOT_GITHUB_TOKEN_SOURCE", "none"):
            self.assertEqual(
                {
                    "source": "none",
                    "format": "absent",
                    "length": 0,
                    "last4": "",
                },
                agent.classify_token(""),
            )

    def _run_fix_with_token(
        self,
        mock_run: MagicMock,
        *,
        copilot_token: str = "copilot-token",
        repo_token: str = "repo-token",
        copilot_user: str = "maintainer-user",
        model: str = "claude-opus-4-8",
    ) -> tuple[list[str], dict[str, str]]:
        mock_run.return_value = _cp(0, "ok", "")
        with (
            patch.dict(os.environ, {"GITHUB_TOKEN": repo_token}, clear=False),
            patch.object(copilot, "COPILOT_CLI_BIN", "copilot"),
            patch.object(copilot, "COPILOT_MODEL", model),
            patch.object(copilot, "COPILOT_GITHUB_TOKEN", copilot_token),
            patch.object(copilot, "COPILOT_CLI_USER", copilot_user),
        ):
            ok = agent.run_copilot_fix(
                "/tmp/child-a",
                "com.example",
                "alpha",
                "2.0.0",
                "alpha.version",
                "compile failed",
            )
        self.assertTrue(ok)
        return (
            mock_run.call_args.args[0],
            mock_run.call_args.kwargs["env"],
            mock_run.call_args.kwargs,
        )

    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    @patch.object(copilot, "run_command_streamed")
    def test_copilot_args_include_model_when_set_and_token_only_in_env(
        self,
        mock_run: MagicMock,
        _maven_env: MagicMock,
    ) -> None:
        args, env, kwargs = self._run_fix_with_token(
            mock_run,
            copilot_token="super-secret-token",
            repo_token="repo-token",
        )
        self.assertIn("--allow-all-tools", args)
        self.assertIn("--allow-tool=write", args)
        self.assertIn("--allow-tool=shell(mvn:*)", args)
        self.assertIn("--allow-tool=shell(git:*)", args)
        self.assertIn("--deny-tool=shell(git push)", args)
        self.assertIn("--deny-tool=shell(git checkout)", args)
        self.assertIn("--deny-tool=shell(git reset)", args)
        self.assertIn("--no-ask-user", args)
        self.assertIn("-C", args)
        self.assertIn("/tmp/child-a", args)
        self.assertIn("--add-dir", args)
        self.assertIn("--disable-builtin-mcps", args)
        self.assertIn("--disable-mcp-server", args)
        self.assertIn("github-mcp-server", args)
        self.assertIn("--no-remote", args)
        self.assertIn("--no-remote-export", args)
        self.assertNotIn("--allow-all-urls", args)
        self.assertNotIn("--disallow-temp-dir", args)
        self.assertIn("--log-level", args)
        self.assertIn("info", args)
        self.assertIn("--model", args)
        self.assertIn("claude-opus-4-8", args)
        self.assertNotIn("super-secret-token", " ".join(args))
        self.assertEqual("super-secret-token", env["COPILOT_GITHUB_TOKEN"])
        self.assertEqual("super-secret-token", env["GH_TOKEN"])
        self.assertEqual("repo-token", env["GITHUB_TOKEN"])
        self.assertEqual(Path("/tmp/child-a"), kwargs["cwd"])

    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    @patch.object(copilot, "run_command_streamed")
    def test_copilot_secret_env_vars_use_cli_supported_names(
        self,
        mock_run: MagicMock,
        _maven_env: MagicMock,
    ) -> None:
        args, _env, _kwargs = self._run_fix_with_token(mock_run)
        self.assertIn("--secret-env-vars", args)
        self.assertIn("COPILOT_GITHUB_TOKEN,GH_TOKEN,ARTIFACTORY_PASSWORD", args)

    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    @patch.object(copilot, "run_command_streamed")
    def test_copilot_cli_user_is_log_only_not_auth(
        self,
        mock_run: MagicMock,
        _maven_env: MagicMock,
    ) -> None:
        args, env, _kwargs = self._run_fix_with_token(
            mock_run,
            copilot_token="copilot-secret",
            copilot_user="visible-user",
        )
        self.assertNotIn("visible-user", " ".join(args))
        self.assertNotEqual("visible-user", env["COPILOT_GITHUB_TOKEN"])
        self.assertNotEqual("visible-user", env["GH_TOKEN"])

    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    @patch.object(copilot, "run_command_streamed")
    def test_copilot_omits_model_when_empty(
        self,
        mock_run: MagicMock,
        _maven_env: MagicMock,
    ) -> None:
        mock_run.return_value = _cp(0, "ok", "")
        with patch.object(copilot, "COPILOT_MODEL", ""):
            ok = agent.run_copilot_fix(
                "/tmp/child-a",
                "com.example",
                "alpha",
                "2.0.0",
                None,
                "compile failed",
            )
        self.assertTrue(ok)
        args = mock_run.call_args.args[0]
        self.assertNotIn("--model", args)

    def test_copilot_model_args_use_opus_default_when_env_unset(self) -> None:
        with patch.dict(os.environ, {"GITHUB_TOKEN": "test-token"}, clear=False):
            os.environ.pop("COPILOT_MODEL", None)
            importlib.reload(config)
            importlib.reload(utils)
            importlib.reload(copilot)
            reloaded = importlib.reload(agent)
            try:
                self.assertEqual(["--model", "claude-opus-4-8"], reloaded._copilot_model_args())
            finally:
                importlib.reload(agent)

    def test_legacy_copilot_cli_token_falls_back_to_copilot_github_token(self) -> None:
        with patch.dict(
            os.environ,
            {
                "GITHUB_TOKEN": "repo-token",
                "COPILOT_CLI_TOKEN": "legacy-token",
            },
            clear=False,
        ):
            importlib.reload(config)
            importlib.reload(utils)
            importlib.reload(copilot)
            reloaded = importlib.reload(agent)
            try:
                self.assertEqual("legacy-token", reloaded.COPILOT_GITHUB_TOKEN)
                self.assertEqual("COPILOT_CLI_TOKEN", reloaded.COPILOT_GITHUB_TOKEN_SOURCE)
                with patch.object(reloaded, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"}):
                    cli_env = reloaded._copilot_env()
                self.assertEqual("1", cli_env["PYTHONUTF8"])
                self.assertEqual("utf-8", cli_env["PYTHONIOENCODING"])
                self.assertEqual("legacy-token", cli_env["COPILOT_GITHUB_TOKEN"])
                self.assertEqual("legacy-token", cli_env["GH_TOKEN"])
                self.assertEqual("repo-token", cli_env["GITHUB_TOKEN"])
            finally:
                pass
        importlib.reload(agent)

    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    def test_copilot_env_sets_utf8_vars_and_preserves_maven_and_token_env(self, _maven_env: MagicMock) -> None:
        with (
            patch.dict(os.environ, {"GITHUB_TOKEN": "repo-token"}, clear=False),
            patch.object(copilot, "COPILOT_GITHUB_TOKEN", "cli-token"),
        ):
            cli_env = agent._copilot_env()
        self.assertEqual("/jdk", cli_env["JAVA_HOME"])
        self.assertEqual("/jdk/bin", cli_env["PATH"])
        self.assertEqual("1", cli_env["PYTHONUTF8"])
        self.assertEqual("utf-8", cli_env["PYTHONIOENCODING"])
        self.assertEqual("cli-token", cli_env["COPILOT_GITHUB_TOKEN"])
        self.assertEqual("cli-token", cli_env["GH_TOKEN"])
        self.assertEqual("repo-token", cli_env["GITHUB_TOKEN"])

    def test_redact_sensitive_masks_copilot_token_in_logs(self) -> None:
        with patch.object(utils, "COPILOT_GITHUB_TOKEN", "maintainer-token"):
            redacted = agent.summarize_error("failure for maintainer-token", limit=200)
        self.assertEqual("failure for ***REDACTED***", redacted)

    @patch("builtins.print")
    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    @patch.object(copilot, "run_command_streamed")
    def test_run_copilot_fix_uses_streaming_and_groups_attempt_output(
        self,
        mock_run: MagicMock,
        _maven_env: MagicMock,
        mock_print: MagicMock,
    ) -> None:
        mock_run.return_value = _cp(0, "ok", "")
        with (
            patch.dict(os.environ, {"GITHUB_TOKEN": "repo-token"}, clear=False),
            patch.object(copilot, "COPILOT_CLI_BIN", "copilot"),
            patch.object(copilot, "COPILOT_MODEL", "claude-opus-4-8"),
            patch.object(copilot, "COPILOT_GITHUB_TOKEN", "copilot-token"),
        ):
            ok = agent.run_copilot_fix(
                "/tmp/child-a",
                "com.example",
                "alpha",
                "2.0.0",
                "alpha.version",
                "compile failed",
                repo_slug="HON-HCE/child-a",
                attempt=2,
                max_retries=3,
            )

        self.assertTrue(ok)
        args = mock_run.call_args.args[0]
        self.assertIn("--log-level", args)
        self.assertIn("info", args)
        printed = [call.args[0] for call in mock_print.call_args_list if call.args]
        self.assertIn("::group::Copilot auto-fix HON-HCE/child-a attempt 2/3", printed)
        self.assertIn("::endgroup::", printed)

    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    @patch.object(copilot, "run_command_streamed")
    def test_run_copilot_fix_prompt_is_locally_scoped(
        self,
        mock_run: MagicMock,
        _maven_env: MagicMock,
    ) -> None:
        mock_run.return_value = _cp(0, "ok", "")
        with patch.object(copilot, "COPILOT_GITHUB_TOKEN", "copilot-token"):
            ok = agent.run_copilot_fix(
                "/tmp/child-a",
                "com.example",
                "alpha",
                "2.0.0",
                "alpha.version",
                "compile failed",
            )
        self.assertTrue(ok)
        args = mock_run.call_args.args[0]
        prompt = args[args.index("-p") + 1]
        self.assertIn("Child clone directory: /tmp/child-a", prompt)
        self.assertIn("Work ONLY within this directory; edit only files under it.", prompt)
        self.assertIn("Do NOT change dependency versions or edit any parent pom.xml.", prompt)
        self.assertIn("Do NOT commit, push, or run git checkout/reset.", prompt)
        self.assertIn("Do NOT call the GitHub API", prompt)
        self.assertIn("do NOT run the project's test suite", prompt)

    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    @patch.object(copilot, "run_command_streamed")
    def test_run_copilot_fix_uses_reduced_attempt_timeout(
        self,
        mock_run: MagicMock,
        _maven_env: MagicMock,
    ) -> None:
        mock_run.return_value = _cp(0, "ok", "")
        with (
            patch.object(copilot, "COPILOT_CLI_TIMEOUT", 900),
            patch.object(copilot, "COPILOT_FIX_ATTEMPT_TIMEOUT", 240),
        ):
            ok = agent.run_copilot_fix(
                "/tmp/child-a",
                "com.example",
                "alpha",
                "2.0.0",
                None,
                "compile failed",
            )
        self.assertTrue(ok)
        self.assertEqual(240, mock_run.call_args.kwargs["timeout"])

    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    @patch.object(copilot, "log")
    @patch.object(copilot, "run_command_streamed")
    def test_run_copilot_fix_restores_parent_pom_when_contaminated(
        self,
        mock_run: MagicMock,
        mock_log: MagicMock,
        _maven_env: MagicMock,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent_dir = Path(tmp) / "parent"
            parent_dir.mkdir(parents=True, exist_ok=True)
            parent_pom = parent_dir / "pom.xml"
            original = b"<project><version>1</version></project>"
            parent_pom.write_bytes(original)

            def _mutate_parent(*_args, **_kwargs):  # type: ignore[no-untyped-def]
                parent_pom.write_bytes(b"<project><version>2</version></project>")
                return _cp(0, "ok", "")

            mock_run.side_effect = _mutate_parent
            with (
                patch.object(copilot, "PROJECT_DIR", parent_dir),
                patch.object(copilot, "COPILOT_GITHUB_TOKEN", "copilot-token"),
            ):
                ok = agent.run_copilot_fix(
                    "/tmp/child-a",
                    "com.example",
                    "alpha",
                    "2.0.0",
                    None,
                    "compile failed",
                )
                self.assertTrue(ok)
                self.assertEqual(original, parent_pom.read_bytes())
                logged = "\n".join(call.args[0] for call in mock_log.call_args_list if call.args)
                self.assertIn("Parent pom.xml protection: restored unexpected parent pom change.", logged)

    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    @patch.object(copilot, "log")
    @patch.object(copilot, "run_command_streamed")
    def test_run_copilot_fix_parent_pom_guard_noop_when_unchanged(
        self,
        mock_run: MagicMock,
        mock_log: MagicMock,
        _maven_env: MagicMock,
    ) -> None:
        mock_run.return_value = _cp(0, "ok", "")
        with tempfile.TemporaryDirectory() as tmp:
            parent_dir = Path(tmp) / "parent"
            parent_dir.mkdir(parents=True, exist_ok=True)
            parent_pom = parent_dir / "pom.xml"
            original = b"<project><version>1</version></project>"
            parent_pom.write_bytes(original)
            with (
                patch.object(copilot, "PROJECT_DIR", parent_dir),
                patch.object(copilot, "COPILOT_GITHUB_TOKEN", "copilot-token"),
            ):
                ok = agent.run_copilot_fix(
                    "/tmp/child-a",
                    "com.example",
                    "alpha",
                    "2.0.0",
                    None,
                    "compile failed",
                )
                self.assertTrue(ok)
                self.assertEqual(original, parent_pom.read_bytes())
                logged = "\n".join(call.args[0] for call in mock_log.call_args_list if call.args)
                self.assertNotIn("Parent pom.xml protection: restored unexpected parent pom change.", logged)

    @patch.object(copilot, "log")
    @patch.object(copilot.urllib.request, "urlopen")
    def test_resolve_token_identity_logs_user_and_auth_headers(
        self,
        mock_urlopen: MagicMock,
        mock_log: MagicMock,
    ) -> None:
        class _Response:
            headers = {"x-oauth-scopes": "repo", "x-github-sso": "required; org=HON-HCE"}

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb) -> bool:
                return False

            def read(self) -> bytes:
                return b'{"login":"maintainer","id":123,"type":"User"}'

        mock_urlopen.return_value = _Response()

        agent.resolve_token_identity("github_pat_example")

        mock_urlopen.assert_called_once()
        logged = "\n".join(call.args[0] for call in mock_log.call_args_list if call.args)
        self.assertIn("Copilot identity: login=maintainer id=123 type=User", logged)
        self.assertIn("scopes=repo", logged)
        self.assertIn("sso=required; org=HON-HCE", logged)

    @patch.object(copilot, "log")
    @patch.object(copilot.urllib.request, "urlopen")
    def test_resolve_token_identity_logs_redacted_failure_status(
        self,
        mock_urlopen: MagicMock,
        mock_log: MagicMock,
    ) -> None:
        mock_urlopen.side_effect = urllib.error.HTTPError(
            "https://api.github.com/user",
            401,
            "Unauthorized",
            {"x-github-request-id": "REQ123"},
            None,
        )

        agent.resolve_token_identity("github_pat_example")

        logged = "\n".join(call.args[0] for call in mock_log.call_args_list if call.args)
        self.assertIn("Copilot identity: lookup failed status=401 request-id=REQ123", logged)
        self.assertNotIn("github_pat_example", logged)


class CopilotAutofixFlowTests(unittest.TestCase):
    def setUp(self) -> None:
        agent._reset_autofix_circuit_breaker()

    @patch.object(scanner, "create_child_fix_pr", return_value={"status": "pr-created", "pr_url": "https://github.com/HON-HCE/child-a/pull/1", "error_summary": ""})
    @patch.object(scanner, "run_copilot_fix", return_value=True)
    @patch.object(scanner, "reset_child_clone", return_value=True)
    @patch.object(scanner, "run_command")
    def test_validate_child_repo_fix_success_opens_child_pr(
        self,
        mock_run: MagicMock,
        _reset: MagicMock,
        _copilot_fix: MagicMock,
        mock_child_pr: MagicMock,
    ) -> None:
        repo_info = {"name": "child-a", "repo": "HON-HCE/child-a", "branch": "master", "pom_path": "."}
        mock_run.side_effect = [_cp(1, "", "compile failed"), _cp(0, "", "")]
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            (clone_dir / "pom.xml").write_text("<project/>", encoding="utf-8")
            with patch.object(config, "CHILD_AUTOFIX_AVAILABLE", True):
                with patch.object(scanner, "ENABLE_CHILD_AUTOFIX", True):
                    with patch.object(scanner, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"}):
                        result = agent.validate_child_repo(
                            repo_info,
                            clone_dir,
                            prepared_status="ready",
                            group_id="com.example",
                            artifact_id="alpha",
                            property_name="alpha.version",
                            new_version="2.0.0",
                        )
        self.assertEqual("autofix-pr-created", result["status"])
        mock_child_pr.assert_called_once()

    @patch.object(scanner, "run_copilot_fix")
    @patch.object(scanner, "reset_child_clone", return_value=True)
    @patch.object(scanner, "run_command")
    def test_validate_child_repo_skips_fix_when_preflight_unavailable(
        self,
        mock_run: MagicMock,
        _reset: MagicMock,
        mock_copilot_fix: MagicMock,
    ) -> None:
        repo_info = {"name": "child-a", "repo": "HON-HCE/child-a", "branch": "master", "pom_path": "."}
        mock_run.return_value = _cp(1, "", "compile failed")
        with tempfile.TemporaryDirectory() as tmp:
            clone_dir = Path(tmp)
            (clone_dir / "pom.xml").write_text("<project/>", encoding="utf-8")
            with patch.object(config, "CHILD_AUTOFIX_AVAILABLE", False):
                with patch.object(scanner, "ENABLE_CHILD_AUTOFIX", True):
                    result = agent.validate_child_repo(
                        repo_info,
                        clone_dir,
                        prepared_status="ready",
                        artifact_id="alpha",
                        new_version="2.0.0",
                    )
        self.assertEqual("failed", result["status"])
        self.assertEqual("disabled-preflight", result["autofix_status"])
        mock_copilot_fix.assert_not_called()

    @patch.object(copilot, "resolve_token_identity")
    @patch.object(copilot, "run_command")
    def test_copilot_preflight_handles_missing_binary(
        self,
        mock_run: MagicMock,
        _mock_identity: MagicMock,
    ) -> None:
        mock_run.side_effect = FileNotFoundError("copilot not found")
        self.assertFalse(agent.copilot_preflight())

    @patch.object(copilot, "resolve_token_identity")
    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    @patch.object(copilot, "run_command")
    def test_copilot_preflight_sets_cli_token_names_without_overwriting_github_token(
        self,
        mock_run: MagicMock,
        _maven_env: MagicMock,
        mock_identity: MagicMock,
    ) -> None:
        mock_run.side_effect = [_cp(0, "copilot 1.0.0", ""), _cp(0, "OK", "")]
        with (
            patch.dict(os.environ, {"GITHUB_TOKEN": "repo-token"}, clear=False),
            patch.object(copilot, "COPILOT_GITHUB_TOKEN", "github_pat_copilot-token"),
            patch.object(copilot, "COPILOT_GITHUB_TOKEN_SOURCE", "COPILOT_GITHUB_TOKEN"),
        ):
            ok = agent.copilot_preflight()
        self.assertTrue(ok)
        self.assertEqual(2, mock_run.call_count)
        version_args = mock_run.call_args_list[0].args[0]
        probe_args = mock_run.call_args_list[1].args[0]
        probe_env = mock_run.call_args_list[1].kwargs["env"]
        self.assertEqual(["copilot", "--version"], version_args)
        self.assertIn("--secret-env-vars", probe_args)
        self.assertIn("COPILOT_GITHUB_TOKEN,GH_TOKEN,ARTIFACTORY_PASSWORD", probe_args)
        self.assertEqual("github_pat_copilot-token", probe_env["COPILOT_GITHUB_TOKEN"])
        self.assertEqual("github_pat_copilot-token", probe_env["GH_TOKEN"])
        self.assertEqual("repo-token", probe_env["GITHUB_TOKEN"])
        mock_identity.assert_called_once_with("github_pat_copilot-token")

    @patch.object(copilot, "resolve_token_identity")
    @patch.object(copilot, "_maven_env", return_value={"JAVA_HOME": "/jdk", "PATH": "/jdk/bin"})
    @patch.object(copilot, "log")
    @patch.object(copilot, "run_command")
    def test_copilot_preflight_gracefully_disables_on_unauthorized_probe(
        self,
        mock_run: MagicMock,
        mock_log: MagicMock,
        _maven_env: MagicMock,
        mock_identity: MagicMock,
    ) -> None:
        mock_run.side_effect = [
            _cp(0, "copilot 1.0.0", ""),
            _cp(1, "", "You are not authorized to use this Copilot feature for github_pat_unauthorized-token"),
        ]
        with (
            patch.object(copilot, "COPILOT_GITHUB_TOKEN", "github_pat_unauthorized-token"),
            patch.object(copilot, "COPILOT_GITHUB_TOKEN_SOURCE", "COPILOT_GITHUB_TOKEN"),
            patch.object(utils, "COPILOT_GITHUB_TOKEN", "github_pat_unauthorized-token"),
        ):
            ok = agent.copilot_preflight()
        self.assertFalse(ok)
        self.assertEqual(2, mock_run.call_count)
        logged = "\n".join(call.args[0] for call in mock_log.call_args_list if call.args)
        self.assertIn(
            "Copilot token   : source=COPILOT_GITHUB_TOKEN format=fine-grained(github_pat_)",
            logged,
        )
        self.assertIn("***REDACTED***", logged)
        self.assertNotIn("github_pat_unauthorized-token", logged)
        mock_identity.assert_called_once_with("github_pat_unauthorized-token")


class BatchIsolationInclusionTests(unittest.TestCase):
    @patch.object(agent, "create_batch_pr", return_value=(True, "https://github.com/HON-HCE/cyber-java-parent/pull/500"))
    @patch.object(agent, "validate_affected_children")
    @patch.object(agent, "get_repos_for_artifact", return_value=["child-a"])
    @patch.object(agent, "install_parent_locally")
    @patch.object(agent, "validate_and_fix_parent", return_value=True)
    @patch.object(agent, "bump_version")
    @patch.object(agent, "generate_html_report")
    @patch.object(agent, "fetch_advisories")
    @patch.object(agent, "get_outdated_production_deps")
    @patch.object(agent, "build_dependency_map", return_value={})
    @patch.object(agent, "copilot_preflight", return_value=False)
    @patch.object(agent, "ensure_repo_state")
    @patch.object(agent, "log")
    @patch.object(agent, "prepare_child_workspaces", return_value={})
    @patch.object(agent, "run_command")
    def test_main_uses_isolated_inclusion_and_still_creates_batch_pr_when_preflight_false(
        self,
        mock_run: MagicMock,
        _prepare: MagicMock,
        mock_log: MagicMock,
        _ensure: MagicMock,
        _preflight: MagicMock,
        _dep_map: MagicMock,
        mock_updates: MagicMock,
        mock_fetch: MagicMock,
        _report: MagicMock,
        mock_bump: MagicMock,
        _validate_parent: MagicMock,
        _install: MagicMock,
        _repos: MagicMock,
        mock_children: MagicMock,
        mock_create_batch_pr: MagicMock,
    ) -> None:
        mock_updates.return_value = [
            {"group_id": "g", "artifact_id": "a", "old_version": "1.0", "new_version": "2.0"},
            {"group_id": "g", "artifact_id": "b", "old_version": "3.0", "new_version": "4.0"},
        ]
        mock_fetch.return_value = {
            "dependencies": [
                {"key": "g:a@2.0", "gate_result": "OK", "advisories": []},
                {"key": "g:b@4.0", "gate_result": "OK", "advisories": []},
            ]
        }
        mock_children.side_effect = [
            [{"name": "child-a", "repo": "HON-HCE/child-a", "branch": "master", "status": "failed", "error_summary": "err", "autofix_status": "disabled-preflight", "autofix_pr_url": ""}],
            [{"name": "child-a", "repo": "HON-HCE/child-a", "branch": "master", "status": "passed", "error_summary": "", "autofix_status": "not-needed", "autofix_pr_url": ""}],
        ]
        mock_bump.side_effect = ["", "", ""]

        def run_side_effect(args, **kwargs):  # type: ignore[no-untyped-def]
            if args[:2] == ["git", "diff"] and "--quiet" in args:
                return _cp(1, "", "")
            return _cp(0, "", "")

        mock_run.side_effect = run_side_effect

        agent.main()

        self.assertTrue(mock_create_batch_pr.called)
        run_records = mock_create_batch_pr.call_args.args[1]
        self.assertTrue(any(r["artifact"] == "g:a" and r["disposition"] == "skipped-validation" for r in run_records))
        self.assertTrue(any(r["artifact"] == "g:b" and r["disposition"] == "applied" for r in run_records))
        self.assertTrue(
            any(
                "Copilot CLI" in call.args[0] and "user=env-token" in call.args[0]
                for call in mock_log.call_args_list
                if call.args
            )
        )

        # Isolation: each dependency iteration resets pom.xml to base before bump.
        reset_calls = [
            c for c in mock_run.call_args_list
            if c.args and c.args[0][:3] == ["git", "checkout", agent.BASE_BRANCH] and c.args[0][-2:] == ["--", "pom.xml"]
        ]
        self.assertGreaterEqual(len(reset_calls), 2)
        # Two isolation bumps + one final replay bump for the included dependency.
        self.assertEqual(3, mock_bump.call_count)


if __name__ == "__main__":
    unittest.main()
