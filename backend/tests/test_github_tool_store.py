"""Unit tests for GitHub Tool Store URL normalization, security confirmation gate, and Termux compatibility adapter."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.adapters.termux import evaluate_termux_compatibility
from scripts.sqlite_db import LocalPlatformDB
from scripts.tool_store import GitHubToolStore, normalize_github_repo_input


class TestGitHubToolStore(unittest.TestCase):
    def test_url_normalization_and_validation(self):
        res1 = normalize_github_repo_input("https://github.com/sherlock-project/sherlock.git")
        self.assertEqual(res1["full_name"], "sherlock-project/sherlock")
        self.assertEqual(res1["normalized_url"], "https://github.com/sherlock-project/sherlock")

        res2 = normalize_github_repo_input("https://github.com/projectdiscovery/nuclei/tree/main/cmd")
        self.assertEqual(res2["full_name"], "projectdiscovery/nuclei")
        self.assertEqual(res2["requested_ref"], "main")

        with self.assertRaises(ValueError):
            normalize_github_repo_input("https://evil.example.com/owner/repo")

        with self.assertRaises(ValueError):
            normalize_github_repo_input("https://github.com/onlyowner")

    def test_confirmation_gate_blocks_unconfirmed_install(self):
        with TemporaryDirectory() as tmp:
            db = LocalPlatformDB(db_path=Path(tmp) / "store.db")
            store = GitHubToolStore(db=db, tools_dir=Path(tmp) / "tools")
            with self.assertRaises(ValueError):
                store.install_tool("https://github.com/sherlock-project/sherlock", confirmed=False)

    def test_termux_compatibility_adapter(self):
        android_app = evaluate_termux_compatibility(
            repo_name="mobile-scanner",
            language="Kotlin",
            files=["AndroidManifest.xml", "build.gradle.kts", "settings.gradle.kts"],
            topics=["android"],
        )
        self.assertEqual(android_app.android_classification, "android_native")

        native_pkg = evaluate_termux_compatibility(
            repo_name="sherlock",
            language="Python",
            files=["requirements.txt", "README.md"],
            manifests={"requirements.txt": "requests\ncolorama\n"},
        )
        self.assertEqual(native_pkg.compatibility, "compatible")
        self.assertEqual(native_pkg.android_classification, "native_termux_package")

        py_cli = evaluate_termux_compatibility(
            repo_name="custom-cti-helper",
            language="Python",
            files=["requirements.txt", "README.md"],
            manifests={"requirements.txt": "requests\n"},
        )
        self.assertEqual(py_cli.android_classification, "termux_python")

        node_cli = evaluate_termux_compatibility(
            repo_name="dns-audit-cli",
            language="TypeScript",
            files=["package.json"],
            manifests={"package.json": '{"dependencies":{"chalk":"^5.0.0"}}'},
        )
        self.assertEqual(node_cli.android_classification, "termux_node")

        electron_app = evaluate_termux_compatibility(
            repo_name="desktop-gui-tool",
            language="TypeScript",
            files=["package.json"],
            manifests={"package.json": '{"dependencies":{"electron":"^30.0.0"}}'},
        )
        self.assertEqual(electron_app.compatibility, "unsupported")
        self.assertEqual(electron_app.android_classification, "desktop_only")

        proot_app = evaluate_termux_compatibility(
            repo_name="metasploit-framework",
            language="Ruby",
            files=["Dockerfile", "docker-compose.yml"],
        )
        self.assertEqual(proot_app.compatibility, "proot_required")
        self.assertEqual(proot_app.android_classification, "proot_linux")

        ios_app = evaluate_termux_compatibility(
            repo_name="apple-audit",
            language="Swift",
            files=["Package.swift"],
        )
        self.assertEqual(ios_app.android_classification, "unsupported")


if __name__ == "__main__":
    unittest.main()
