import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


REPO_ROOT = Path(__file__).resolve().parents[2]
AGENT_DIR = REPO_ROOT / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

os.environ.setdefault("GITHUB_TOKEN", "test-token")

import exclusions  # noqa: E402
import parent_pom_upgrade_agent as agent  # noqa: E402
import scanner  # noqa: E402


def _cp(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


class PreReleaseVersionTests(unittest.TestCase):
    def test_prerelease_versions_return_true(self) -> None:
        versions = [
            "2.1.0-M1",
            "2.2.0-M2",
            "4.1.0-M1",
            "5.0.0-alpha",
            "5.0.0-alpha1",
            "6.0.0.Beta3",
            "1.2-RC1",
            "1.0.0.CR2",
            "3.0.0-SNAPSHOT",
            "2.0.0-preview",
            "1.0.0-ea",
        ]
        for version in versions:
            with self.subTest(version=version):
                self.assertTrue(exclusions.is_prerelease_version(version))

    def test_stable_versions_return_false(self) -> None:
        versions = [
            "33.6.0-jre",
            "2.14.0",
            "1.9.25.1",
            "4.5.0",
            "0.14.1",
            "2.2.9",
            "5.19.1",
            "1.18.10-jdk5",
            "2.15.1",
            "",
            "1.0.0",
        ]
        for version in versions:
            with self.subTest(version=version):
                self.assertFalse(exclusions.is_prerelease_version(version))


class OutdatedDepsScanTests(unittest.TestCase):
    @patch.object(scanner, "run_command")
    def test_get_outdated_production_deps_skips_prerelease_target(self, mock_run_command) -> None:
        mock_run_command.return_value = _cp(
            stdout=(
                "[INFO] com.example:stable-lib .............................. 1.0.0 -> 1.1.0\n"
                "[INFO] com.example:milestone-lib ........................... 2.0.0 -> 2.1.0-M1\n"
            )
        )

        updates = agent.get_outdated_production_deps()

        self.assertEqual(1, len(updates))
        self.assertEqual("com.example", updates[0]["group_id"])
        self.assertEqual("stable-lib", updates[0]["artifact_id"])
        self.assertEqual("1.1.0", updates[0]["new_version"])
