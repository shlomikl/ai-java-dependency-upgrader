import os
import subprocess
import sys
import urllib.error
import unittest
from pathlib import Path
from unittest.mock import patch


REPO_ROOT = Path(__file__).resolve().parents[2]
AGENT_DIR = REPO_ROOT / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

os.environ.setdefault("GITHUB_TOKEN", "test-token")

import parent_pom_upgrade_agent as agent  # noqa: E402
import git_pr  # noqa: E402


def _cp(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


class BatchParentPrTests(unittest.TestCase):
    def test_batch_body_builder_contains_summary_tables_and_child_links(self) -> None:
        run_records = [
            {
                "artifact": "com.example:alpha",
                "property": "",
                "old_version": "1.0.0",
                "new_version": "1.1.0",
                "gate_result": "OK",
                "disposition": "applied",
                "reason": "",
                "child_results": [
                    {"repo": "HON-HCE/child-a", "branch": "master", "status": "passed", "error_summary": ""},
                    {
                        "repo": "HON-HCE/child-b",
                        "branch": "master",
                        "status": "failed",
                        "error_summary": "compile error b",
                    },
                    {
                        "repo": "HON-HCE/child-c",
                        "branch": "master",
                        "status": "autofix-pr-created",
                        "error_summary": "",
                        "autofix_pr_url": "https://github.com/HON-HCE/child-c/pull/10",
                    },
                ],
            },
            {
                "artifact": "com.example:beta",
                "property": "beta.version",
                "old_version": "2.0.0",
                "new_version": "2.1.0",
                "gate_result": "OK",
                "disposition": "applied",
                "reason": "",
                "child_results": [
                    {"repo": "HON-HCE/child-b", "branch": "master", "status": "passed", "error_summary": ""},
                ],
            },
            {
                "artifact": "com.example:blocked",
                "property": "",
                "old_version": "3.0.0",
                "new_version": "3.1.0",
                "gate_result": "BLOCKED",
                "disposition": "blocked-cve",
                "reason": "blocked by CVE gate: GHSA-xxxx CVSS 8.1",
                "child_results": [],
            },
            {
                "artifact": "com.example:skipped",
                "property": "",
                "old_version": "4.0.0",
                "new_version": "4.1.0",
                "gate_result": "OK",
                "disposition": "skipped-validation",
                "reason": "parent validation failed",
                "child_results": [],
            },
        ]
        stats = {
            "applied": 2,
            "skipped_validation": 1,
            "skipped_no_change": 0,
            "blocked_cve": 1,
            "lookup_error": 0,
        }

        body = agent.build_batch_pr_body(run_records, stats, total_scanned=4)

        self.assertIn("Total scanned: **4**", body)
        self.assertIn("Applied: **2**", body)
        self.assertIn("`com.example:alpha`", body)
        self.assertIn("`com.example:beta`", body)
        self.assertIn("blocked by CVE gate: GHSA-xxxx CVSS 8.1", body)
        self.assertIn("| `HON-HCE/child-b` | `master` | failed |", body)
        self.assertIn("### Child Auto-Fix PRs", body)
        self.assertIn("https://github.com/HON-HCE/child-c/pull/10", body)
        self.assertNotIn("chore(deps): upgrade com.example:alpha", body)

    @patch.object(git_pr, "_github_api_json")
    @patch.object(git_pr, "run_command")
    def test_single_batch_pr_creation_uses_rest_api_when_token_present(
        self,
        mock_run_command,
        mock_github_api_json,
    ) -> None:
        mock_github_api_json.side_effect = [
            (200, [], {}),
            (201, {"number": 300, "html_url": "https://github.com/HON-HCE/cyber-java-parent/pull/300"}, {}),
            (200, {}, {}),
            (200, {}, {}),
            (200, {}, {}),
        ]
        run_records = [
            {"artifact": "g:a1", "property": "", "old_version": "1", "new_version": "2", "gate_result": "OK", "disposition": "applied", "child_results": []},
            {"artifact": "g:a2", "property": "", "old_version": "3", "new_version": "4", "gate_result": "OK", "disposition": "applied", "child_results": []},
        ]
        stats = {"applied": 2, "skipped_validation": 0, "skipped_no_change": 0, "blocked_cve": 0, "lookup_error": 0}

        ok, _ = agent.create_batch_pr(
            "deps/master-batch-20260702-101010",
            run_records,
            stats,
            total_scanned=2,
            batch_date="2026-07-02",
        )

        self.assertTrue(ok)
        self.assertEqual(5, mock_github_api_json.call_count)
        create_call = mock_github_api_json.call_args_list[1]
        self.assertEqual("POST", create_call.args[0])
        self.assertTrue(create_call.args[1].endswith("/repos/HON-HCE/cyber-java-parent/pulls"))
        self.assertEqual("deps/master-batch-20260702-101010", create_call.kwargs["payload"]["head"])
        self.assertFalse(
            any(call.args and call.args[0][:3] == ["gh", "pr", "create"] for call in mock_run_command.call_args_list)
        )

    @patch.object(agent, "create_batch_pr")
    @patch.object(agent, "validate_affected_children", return_value=[])
    @patch.object(agent, "get_repos_for_artifact", return_value=[])
    @patch.object(agent, "install_parent_locally")
    @patch.object(agent, "validate_and_fix_parent", return_value=False)
    @patch.object(agent, "bump_version", return_value="")
    @patch.object(agent, "generate_html_report")
    @patch.object(agent, "fetch_advisories")
    @patch.object(agent, "get_outdated_production_deps")
    @patch.object(agent, "build_dependency_map", return_value={})
    @patch.object(agent, "ensure_repo_state")
    @patch.object(agent, "run_command")
    def test_noop_run_does_not_push_or_create_pr(
        self,
        mock_run_command,
        _ensure,
        _dep_map,
        mock_updates,
        mock_fetch,
        _report,
        _bump,
        _validate,
        _install,
        _repos,
        _children,
        mock_create_batch_pr,
    ) -> None:
        mock_updates.return_value = [
            {"group_id": "g", "artifact_id": "a", "old_version": "1.0", "new_version": "2.0"},
        ]
        mock_fetch.return_value = {
            "dependencies": [
                {"key": "g:a@2.0", "gate_result": "BLOCKED", "advisories": [{"id": "GHSA-1", "cvss": 8.0, "severity": "high", "blocking": True}]}
            ]
        }
        mock_run_command.return_value = _cp(0, "", "")

        agent.main()

        self.assertFalse(any(call.args[0][:2] == ["git", "push"] for call in mock_run_command.call_args_list))
        self.assertFalse(any(call.args[0][:3] == ["gh", "pr", "create"] for call in mock_run_command.call_args_list))
        mock_create_batch_pr.assert_not_called()

    @patch.object(git_pr, "_github_api_json")
    @patch.object(git_pr, "run_command")
    def test_idempotent_batch_pr_uses_rest_patch_when_open_pr_exists(
        self,
        mock_run_command,
        mock_github_api_json,
    ) -> None:
        mock_github_api_json.side_effect = [
            (200, [{"number": 77, "html_url": "https://github.com/HON-HCE/cyber-java-parent/pull/77"}], {}),
            (200, {}, {}),
            (200, {}, {}),
            (200, {}, {}),
            (200, {}, {}),
        ]
        run_records = [
            {"artifact": "g:a1", "property": "", "old_version": "1", "new_version": "2", "gate_result": "OK", "disposition": "applied", "child_results": []},
        ]
        stats = {"applied": 1, "skipped_validation": 0, "skipped_no_change": 0, "blocked_cve": 0, "lookup_error": 0}

        ok, _ = agent.create_batch_pr(
            "deps/master-batch-20260702-101010",
            run_records,
            stats,
            total_scanned=1,
            batch_date="2026-07-02",
        )

        self.assertTrue(ok)
        patch_calls = [
            call for call in mock_github_api_json.call_args_list
            if call.args and call.args[0] == "PATCH"
        ]
        self.assertEqual(1, len(patch_calls))
        self.assertTrue(patch_calls[0].args[1].endswith("/repos/HON-HCE/cyber-java-parent/pulls/77"))
        self.assertFalse(any(call.args and call.args[0][:3] == ["gh", "pr", "create"] for call in mock_run_command.call_args_list))

    @patch.object(git_pr, "_github_api_json")
    @patch.object(git_pr, "run_command")
    @patch.object(git_pr, "log")
    def test_parent_pr_rest_failure_returns_false_without_gh_fallback(
        self,
        mock_log,
        mock_run_command,
        mock_github_api_json,
    ) -> None:
        token = "token-rest-failure"
        mock_github_api_json.side_effect = [
            (200, [], {}),
            urllib.error.URLError("network down"),
        ]
        with patch.object(git_pr, "GITHUB_TOKEN", token):
            ok, url = agent._upsert_parent_pr("deps/x", "title", "body")
        self.assertFalse(ok)
        self.assertEqual("", url)
        self.assertFalse(mock_run_command.called)
        rest_warns = [str(c.args[0]) for c in mock_log.call_args_list if "GitHub REST PR create/update error" in str(c.args[0])]
        self.assertEqual(1, len(rest_warns))
        for message in rest_warns:
            self.assertNotIn(token, message)

    @patch.object(git_pr, "run_command")
    @patch.object(git_pr, "_gh_pr_write_with_body")
    def test_parent_pr_gh_fallback_when_token_missing(
        self,
        mock_gh_pr_write_with_body,
        mock_run_command,
    ) -> None:
        mock_run_command.side_effect = [
            _cp(0, "[]", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
            _cp(0, "", ""),
        ]
        mock_gh_pr_write_with_body.return_value = _cp(
            0,
            "https://github.com/HON-HCE/cyber-java-parent/pull/301\n",
            "",
        )
        with patch.object(git_pr, "GITHUB_TOKEN", ""):
            ok, url = agent._upsert_parent_pr("deps/gh-fallback", "title", "body")
        self.assertTrue(ok)
        self.assertIn("/pull/301", url)
        self.assertTrue(mock_gh_pr_write_with_body.called)
        self.assertTrue(any(call.args and call.args[0][:3] == ["gh", "pr", "list"] for call in mock_run_command.call_args_list))

    @patch.object(git_pr, "_github_api_json")
    @patch.object(git_pr, "log")
    def test_parent_pr_label_failures_are_non_fatal(self, mock_log, mock_github_api_json) -> None:
        mock_github_api_json.side_effect = [
            (200, [], {}),
            (201, {"number": 302, "html_url": "https://github.com/HON-HCE/cyber-java-parent/pull/302"}, {}),
            (404, {"message": "Not Found"}, {}),
            (404, {"message": "Not Found"}, {}),
            (404, {"message": "Not Found"}, {}),
        ]
        ok, url = agent._upsert_parent_pr("deps/label-test", "title", "body")
        self.assertTrue(ok)
        self.assertIn("/pull/302", url)
        self.assertTrue(
            any("Could not add label" in str(call.args[0]) for call in mock_log.call_args_list)
        )

    @patch.object(git_pr, "_github_api_json")
    def test_parent_pr_rest_422_already_exists_is_treated_as_success(self, mock_github_api_json) -> None:
        mock_github_api_json.side_effect = [
            (200, [], {}),
            (422, {"errors": [{"message": "A pull request already exists for HON-HCE:deps/x."}]}, {}),
            (200, [{"number": 88, "html_url": "https://github.com/HON-HCE/cyber-java-parent/pull/88"}], {}),
            (200, {}, {}),
            (200, {}, {}),
            (200, {}, {}),
        ]
        ok, url = agent._upsert_parent_pr("deps/x", "title", "body")
        self.assertTrue(ok)
        self.assertEqual("https://github.com/HON-HCE/cyber-java-parent/pull/88", url)

    @patch.object(git_pr, "_github_api_json")
    @patch.object(git_pr, "run_command")
    @patch.object(git_pr, "log")
    def test_parent_rest_path_never_puts_token_in_logs_or_subprocess_args(
        self,
        mock_log,
        mock_run_command,
        mock_github_api_json,
    ) -> None:
        token = "super-secret-token"
        mock_github_api_json.side_effect = [
            (200, [], {}),
            (201, {"number": 90, "html_url": "https://github.com/HON-HCE/cyber-java-parent/pull/90"}, {}),
            (200, {}, {}),
            (200, {}, {}),
            (200, {}, {}),
        ]
        with patch.object(git_pr, "GITHUB_TOKEN", token):
            ok, _ = agent._upsert_parent_pr("deps/no-token-leak", "title", "body")
        self.assertTrue(ok)
        for call in mock_run_command.call_args_list:
            self.assertNotIn(token, str(call))
        for call in mock_log.call_args_list:
            self.assertNotIn(token, str(call))

    @patch.object(agent, "create_batch_pr", return_value=(True, "https://github.com/HON-HCE/cyber-java-parent/pull/400"))
    @patch.object(agent, "validate_affected_children", return_value=[])
    @patch.object(agent, "get_repos_for_artifact", return_value=[])
    @patch.object(agent, "install_parent_locally")
    @patch.object(agent, "validate_and_fix_parent")
    @patch.object(agent, "bump_version", return_value="")
    @patch.object(agent, "generate_html_report")
    @patch.object(agent, "fetch_advisories")
    @patch.object(agent, "get_outdated_production_deps")
    @patch.object(agent, "build_dependency_map", return_value={})
    @patch.object(agent, "ensure_repo_state")
    @patch.object(agent, "run_command")
    def test_validation_failure_isolated_and_discarded(
        self,
        mock_run_command,
        _ensure,
        _dep_map,
        mock_updates,
        mock_fetch,
        _report,
        _bump,
        mock_validate,
        _install,
        _repos,
        _children,
        mock_create_batch_pr,
    ) -> None:
        mock_updates.return_value = [
            {"group_id": "g", "artifact_id": "first", "old_version": "1.0", "new_version": "2.0"},
            {"group_id": "g", "artifact_id": "second", "old_version": "3.0", "new_version": "4.0"},
        ]
        mock_fetch.return_value = {
            "dependencies": [
                {"key": "g:first@2.0", "gate_result": "OK", "advisories": []},
                {"key": "g:second@4.0", "gate_result": "OK", "advisories": []},
            ]
        }
        mock_validate.side_effect = [False, True]

        def run_command_side_effect(args, **kwargs):  # type: ignore[no-untyped-def]
            if args[:2] == ["git", "diff"] and "--quiet" in args:
                return _cp(1, "", "")
            return _cp(0, "", "")

        mock_run_command.side_effect = run_command_side_effect

        agent.main()

        self.assertTrue(
            any(
                call.args[0][:3] == ["git", "checkout", agent.BASE_BRANCH]
                and call.args[0][-2:] == ["--", "pom.xml"]
                for call in mock_run_command.call_args_list
            )
        )
        self.assertTrue(mock_create_batch_pr.called)
        run_records = mock_create_batch_pr.call_args.args[1]
        stats = mock_create_batch_pr.call_args.args[2]
        self.assertEqual(1, stats["applied"])
        self.assertTrue(any(r["artifact"] == "g:first" and r["disposition"] == "skipped-validation" for r in run_records))
        self.assertTrue(any(r["artifact"] == "g:second" and r["disposition"] == "applied" for r in run_records))
        body = agent.build_batch_pr_body(run_records, stats, total_scanned=2)
        upgraded_section = body.split("### Upgraded Dependencies", 1)[1].split("###", 1)[0]
        self.assertNotIn("`g:first`", upgraded_section)
        self.assertIn("`g:second`", upgraded_section)

    def test_batch_body_builder_caps_failed_child_details_and_total_length(self) -> None:
        run_records = []
        for dep_index in range(30):
            child_results = []
            for child_index in range(30):
                child_results.append(
                    {
                        "repo": f"HON-HCE/child-{child_index:02d}",
                        "branch": "master",
                        "status": "failed",
                        "error_summary": f"error-{dep_index}-{child_index}-" + ("x" * 900),
                    }
                )
            run_records.append(
                {
                    "artifact": f"com.example:dep-{dep_index}",
                    "property": "",
                    "old_version": "1.0.0",
                    "new_version": "2.0.0",
                    "gate_result": "OK",
                    "disposition": "applied",
                    "reason": "",
                    "child_results": child_results,
                }
            )
        stats = {
            "applied": len(run_records),
            "skipped_validation": 0,
            "skipped_no_change": 0,
            "blocked_cve": 0,
            "lookup_error": 0,
        }

        body = agent.build_batch_pr_body(run_records, stats, total_scanned=len(run_records))

        self.assertLessEqual(len(body), agent.MAX_BATCH_PR_BODY_CHARS)
        self.assertEqual(body.count("<details><summary>"), agent.MAX_BATCH_PR_FAILED_CHILD_DETAILS)
        self.assertIn("failed child repo detail block(s) not shown", body)
        self.assertIn("failure snippet(s) not shown", body)
        self.assertLessEqual(body.count("Triggered by `"), agent.MAX_BATCH_PR_FAILED_CHILD_DETAILS * agent.MAX_BATCH_PR_TRIGGER_SNIPPETS)
        self.assertIn("...<truncated>...", body)


if __name__ == "__main__":
    unittest.main()
