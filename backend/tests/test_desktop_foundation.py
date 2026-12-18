"""Tests for desktop foundation: WAL/FTS5 SQLite, OS-aware Tool Adapters, and AI Agent authorization."""
from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.adapters.registry import build_tool_registry
from scripts.agent_orchestrator import AgentOrchestrator
from scripts.sqlite_db import LocalPlatformDB


class TestDesktopFoundation(unittest.TestCase):
    def test_wal_fts5_and_backup(self):
        with TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "test.db"
            db = LocalPlatformDB(db_path=db_path)
            db.store_vulnerability(cve_id="CVE-2026-1122", cvss_score=9.8, severity="critical", description="Kernel RPC exploit")
            db.index_fts("cve", "CVE-2026-1122", "Windows Kernel Zero-Day", "Kernel RPC exploit")
            hits = db.search_fts("Kernel")
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["ref_id"], "CVE-2026-1122")

            backup_file = Path(tmp) / "backups" / "backup.db"
            saved = db.backup_database(backup_file)
            self.assertTrue(Path(saved).exists())

            # Verify backup and WAL files are not held open after operations complete
            Path(saved).unlink()
            self.assertFalse(Path(saved).exists())
            saved_again = db.backup_database(backup_file)
            self.assertTrue(Path(saved_again).exists())

    def test_adapters_require_authorization(self):
        adapters = build_tool_registry()
        self.assertIn("nmap", adapters)
        self.assertIn("yara", adapters)
        self.assertIn("owasp-zap", adapters)
        nmap = adapters["nmap"]
        status = nmap.detect()
        self.assertIn(status.host_os, ("linux", "windows", "darwin"))
        with self.assertRaises(PermissionError):
            nmap.execute("example.com", authorized=False)

    def test_agent_orchestrator_gates_active_tools(self):
        with TemporaryDirectory() as tmp:
            db = LocalPlatformDB(db_path=Path(tmp) / "agent.db")
            adapters = build_tool_registry()
            orchestrator = AgentOrchestrator(db=db, adapters=adapters)
            plan = orchestrator.plan_task("Scan open ports on staging server", target="staging.local")
            self.assertTrue(plan["requires_authorization"])
            self.assertGreaterEqual(len(db.list_agent_history()), 1)

    def test_platform_db_stats_health_and_all_iocs(self):
        with TemporaryDirectory() as tmp:
            db = LocalPlatformDB(db_path=Path(tmp) / "contract.db")
            self.assertTrue(db.check_health())

            db.mark_as_processed("https://example.com/1", "Report 1", "Mock", "CVE-2026-1001")
            db.store_vulnerability(cve_id="CVE-2026-1001", cvss_score=9.1, severity="critical", description="Test vuln")
            db.store_ioc("ipv4", "203.0.113.10", confidence=0.95)
            db.store_ioc("domain", "malicious.example", confidence=0.88)
            db.store_correlation_cluster(
                campaign_id="camp-01",
                related_cves=["CVE-2026-1001"],
                risk_score=85,
                explanation="Correlated sample cluster",
                finding_titles=["Report 1"],
            )

            stats = db.get_stats()
            self.assertEqual(stats["storage_mode"], "sqlite-wal")
            self.assertEqual(stats["total_processed"], 1)
            self.assertEqual(stats["total_vulnerabilities"], 1)
            self.assertEqual(stats["total_iocs"], 2)
            self.assertEqual(stats["total_campaigns"], 1)
            self.assertTrue(stats["latest_processed_at"])

            all_iocs = db.get_all_iocs()
            self.assertEqual(len(all_iocs), 2)
            self.assertEqual({row["value"] for row in all_iocs}, {"203.0.113.10", "malicious.example"})

    def test_empty_database_defaults(self):
        with TemporaryDirectory() as tmp:
            db = LocalPlatformDB(db_path=Path(tmp) / "empty.db")
            self.assertTrue(db.check_health())
            stats = db.get_stats()
            self.assertEqual(stats["storage_mode"], "sqlite-wal")
            self.assertEqual(stats["total_processed"], 0)
            self.assertEqual(stats["total_vulnerabilities"], 0)
            self.assertEqual(stats["total_iocs"], 0)
            self.assertEqual(stats["total_campaigns"], 0)
            self.assertEqual(db.get_all_iocs(), [])
            self.assertEqual(db.get_vulnerabilities(), [])
            self.assertEqual(db.get_correlation_clusters(), [])
            self.assertEqual(db.get_audit_logs(), [])

    def test_fastapi_dashboard_contract_and_loopback_validation(self):
        import os

        try:
            from fastapi.testclient import TestClient  # type: ignore
            from api.main import create_app, parse_cli_args, validate_loopback_host
        except ImportError:
            self.skipTest("fastapi not installed in this Python runtime")

        self.assertEqual(validate_loopback_host("127.0.0.1"), "127.0.0.1")
        with self.assertRaises(ValueError):
            validate_loopback_host("0.0.0.0")

        parsed = parse_cli_args(["--host", "127.0.0.1", "--port", "19420", "--data-dir", "/tmp/cti-data"])
        self.assertEqual(parsed.port, 19420)
        self.assertEqual(parsed.host, "127.0.0.1")

        prev_token = os.environ.get("LOCAL_API_TOKEN")
        os.environ["LOCAL_API_TOKEN"] = "unit-test-secret-token"
        try:
            with TemporaryDirectory() as tmp:
                app = create_app(data_dir_override=Path(tmp))
                client = TestClient(app)

                health = client.get("/health")
                self.assertEqual(health.status_code, 200)
                h_json = health.json()
                self.assertEqual(h_json["status"], "ok")
                self.assertTrue(h_json["db_available"])
                self.assertIn("os", h_json)
                self.assertIn("db_path", h_json)
                self.assertIn("version", h_json)

                unauth = client.get("/api/dashboard")
                self.assertEqual(unauth.status_code, 401)

                dash = client.get("/api/dashboard", headers={"x-local-token": "unit-test-secret-token"})
                self.assertEqual(dash.status_code, 200)
                d_json = dash.json()
                for key in (
                    "runtime",
                    "stats",
                    "vulnerabilities",
                    "iocs",
                    "campaigns",
                    "tools",
                    "installed_store_tools",
                    "jobs",
                    "audit_logs",
                ):
                    self.assertIn(key, d_json)
                self.assertEqual(d_json["runtime"]["mode"], "tauri-python")
                self.assertTrue(d_json["runtime"]["backend_healthy"])
                self.assertTrue(d_json["runtime"]["db_available"])
                self.assertIn("db_path", d_json["runtime"])
                self.assertEqual(d_json["stats"]["storage_mode"], "sqlite-wal")
        finally:
            if prev_token is None:
                os.environ.pop("LOCAL_API_TOKEN", None)
            else:
                os.environ["LOCAL_API_TOKEN"] = prev_token

    def test_uvicorn_logging_config_noconsole_safety(self):
        import ast
        import logging.config

        main_path = Path(__file__).resolve().parent.parent / "api" / "main.py"
        source = main_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(main_path))

        # Verify uvicorn.run does NOT pass use_colors=False/True (which crashes standard logging.Formatter
        # and previously raised KeyError: 'access' in uvicorn/config.py).
        uvicorn_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "uvicorn"
            and node.func.attr == "run"
        ]
        self.assertEqual(len(uvicorn_calls), 1, "Expected exactly one uvicorn.run(...) call in api/main.py")
        use_colors_kw = next((kw for kw in uvicorn_calls[0].keywords if kw.arg == "use_colors"), None)
        if use_colors_kw is not None:
            self.assertIsInstance(use_colors_kw.value, ast.Constant)
            self.assertIsNone(use_colors_kw.value.value, "use_colors must be None with standard dictConfig formatters")

        try:
            from api.main import build_safe_uvicorn_log_config, configure_safe_logging
        except ImportError:
            self.skipTest("fastapi not installed in this Python runtime")

        orig_stdout, orig_stderr = sys.stdout, sys.stderr
        try:
            with TemporaryDirectory() as tmp:
                sys.stdout = None  # type: ignore[assignment]
                sys.stderr = None  # type: ignore[assignment]
                configure_safe_logging(Path(tmp))
                self.assertIsNotNone(sys.stdout)
                self.assertIsNotNone(sys.stderr)
                self.assertFalse(sys.stdout.isatty())
                self.assertFalse(sys.stderr.isatty())

                cfg1 = build_safe_uvicorn_log_config()
                cfg2 = build_safe_uvicorn_log_config()
                self.assertIsNot(cfg1, cfg2)
                self.assertIn("default", cfg1["formatters"])
                self.assertIn("access", cfg1["formatters"])
                self.assertIn("default", cfg1["handlers"])
                self.assertIn("access", cfg1["handlers"])
                self.assertIn("uvicorn.access", cfg1["loggers"])
                logging.config.dictConfig(cfg1)
        finally:
            sys.stdout, sys.stderr = orig_stdout, orig_stderr


if __name__ == "__main__":
    unittest.main()

