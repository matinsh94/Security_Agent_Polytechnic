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


if __name__ == "__main__":
    unittest.main()
