"""Extended SQLite storage with WAL mode, FTS5 search, backups, and desktop platform tables."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from scripts.state_manager import StateManager


class LocalPlatformDB(StateManager):
    """Extends the original CTI StateManager with WAL, FTS5, tool registry, findings, jobs, and audit logs."""

    def __init__(self, db_path: str | Path = Path("data") / "agent_state.db") -> None:
        resolved = Path(db_path)
        self._verify_dir_writable(resolved.parent)
        super().__init__(db_path=resolved)
        self._initialize_platform_extensions()

    @staticmethod
    def _verify_dir_writable(directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / ".sqlite_write_probe"
        try:
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
        except OSError as exc:
            raise PermissionError(f"Database directory is not writable ({directory}): {exc}") from exc

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _initialize_platform_extensions(self) -> None:
        schema = """
        CREATE TABLE IF NOT EXISTS installed_tools (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            source_url TEXT,
            version TEXT,
            install_method TEXT NOT NULL,
            install_path TEXT,
            os_compatibility TEXT,
            license TEXT,
            status TEXT NOT NULL DEFAULT 'installed',
            config_json TEXT DEFAULT '{}',
            installed_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS job_runs (
            id TEXT PRIMARY KEY,
            adapter_id TEXT NOT NULL,
            target TEXT,
            status TEXT NOT NULL,
            authorized INTEGER NOT NULL DEFAULT 0,
            started_at TEXT NOT NULL,
            finished_at TEXT,
            output_summary TEXT,
            error_message TEXT
        );

        CREATE TABLE IF NOT EXISTS unified_findings (
            id TEXT PRIMARY KEY,
            job_id TEXT,
            source_tool TEXT NOT NULL,
            domain TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT NOT NULL,
            cve_id TEXT,
            target TEXT,
            description TEXT,
            evidence_json TEXT DEFAULT '{}',
            remediation TEXT,
            discovered_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS agent_history (
            id TEXT PRIMARY KEY,
            prompt TEXT NOT NULL,
            recommended_tools TEXT NOT NULL,
            requires_authorization INTEGER NOT NULL DEFAULT 0,
            authorized INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            response_summary TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT NOT NULL DEFAULT 'local-user',
            action TEXT NOT NULL,
            resource TEXT NOT NULL,
            details TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vuln_intel_cache (
            cve_id TEXT PRIMARY KEY,
            cvss_score REAL DEFAULT 0.0,
            epss_score REAL DEFAULT 0.0,
            epss_percentile REAL DEFAULT 0.0,
            in_kev INTEGER DEFAULT 0,
            affected_products TEXT DEFAULT '[]',
            exploits_json TEXT DEFAULT '[]',
            mitre_json TEXT DEFAULT '[]',
            raw_json TEXT DEFAULT '{}',
            updated_at TEXT NOT NULL
        );

        CREATE VIRTUAL TABLE IF NOT EXISTS intel_fts USING fts5(
            record_type,
            ref_id,
            title,
            body
        );
        """
        with self._connect() as conn:
            conn.executescript(schema)
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(installed_tools)").fetchall()}
            if "updated_at" not in cols:
                conn.execute("ALTER TABLE installed_tools ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''")
            conn.commit()

    def log_audit(self, action: str, resource: str, details: str = "", actor: str = "local-user") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_logs (actor, action, resource, details, created_at) VALUES (?, ?, ?, ?, ?)",
                (actor, action, resource, details, now),
            )
            conn.commit()

    def get_audit_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def index_fts(self, record_type: str, ref_id: str, title: str, body: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM intel_fts WHERE record_type = ? AND ref_id = ?", (record_type, ref_id))
            conn.execute(
                "INSERT INTO intel_fts (record_type, ref_id, title, body) VALUES (?, ?, ?, ?)",
                (record_type, ref_id, title, body),
            )
            conn.commit()

    def check_health(self) -> bool:
        try:
            with self._connect() as conn:
                row = conn.execute("SELECT 1").fetchone()
                return bool(row and row[0] == 1)
        except sqlite3.Error:
            return False

    def get_stats(self) -> dict[str, int | str]:
        base = super().get_stats()
        with self._connect() as conn:
            vuln_row = conn.execute("SELECT COUNT(*) AS total FROM vulnerabilities").fetchone()
            ioc_row = conn.execute("SELECT COUNT(*) AS total FROM iocs").fetchone()
            camp_row = conn.execute("SELECT COUNT(*) AS total FROM campaign_correlations").fetchone()
        return {
            **base,
            "storage_mode": "sqlite-wal",
            "total_vulnerabilities": int(vuln_row["total"]) if vuln_row and vuln_row["total"] is not None else 0,
            "total_iocs": int(ioc_row["total"]) if ioc_row and ioc_row["total"] is not None else 0,
            "total_campaigns": int(camp_row["total"]) if camp_row and camp_row["total"] is not None else 0,
        }

    def get_all_iocs(self, limit: int = 200) -> list[dict[str, Any]]:
        safe_limit = min(max(int(limit), 1), 1000)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM iocs ORDER BY extracted_at DESC, id DESC LIMIT ?",
                (safe_limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def search_fts(self, query: str, limit: int = 50) -> list[dict[str, Any]]:
        cleaned = (query or "").strip()
        if not cleaned:
            return []
        safe_q = '"' + cleaned.replace('"', '""') + '"'
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT record_type, ref_id, title, snippet(intel_fts, 3, '[', ']', '...', 16) AS snippet "
                "FROM intel_fts WHERE intel_fts MATCH ? LIMIT ?",
                (safe_q, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def upsert_installed_tool(self, tool: dict[str, Any]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO installed_tools
                    (id, name, source_url, version, install_method, install_path, os_compatibility, license, status, config_json, installed_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    version=excluded.version,
                    install_path=excluded.install_path,
                    status=excluded.status,
                    config_json=excluded.config_json,
                    updated_at=excluded.updated_at
                """,
                (
                    tool["id"],
                    tool["name"],
                    tool.get("source_url", ""),
                    tool.get("version", ""),
                    tool.get("install_method", "tracked"),
                    tool.get("install_path", ""),
                    json.dumps(tool.get("os_compatibility", [])),
                    tool.get("license", ""),
                    tool.get("status", "installed"),
                    json.dumps(tool.get("config", {})),
                    tool.get("installed_at", now),
                    now,
                ),
            )
            conn.commit()

    def list_installed_tools(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM installed_tools ORDER BY updated_at DESC").fetchall()
            out = []
            for r in rows:
                item = dict(r)
                for k in ("os_compatibility", "config_json"):
                    try:
                        item[k] = json.loads(item[k] or "[]")
                    except Exception:
                        pass
                cfg = item.get("config_json")
                if isinstance(cfg, dict):
                    for key in (
                        "full_name",
                        "language",
                        "manifests",
                        "dependencies",
                        "warnings",
                        "termux_compatibility",
                        "entrypoint",
                        "install_log",
                        "isolated_env_path",
                    ):
                        if key in cfg and key not in item:
                            item[key] = cfg[key]
                out.append(item)
            return out

    def remove_installed_tool(self, tool_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM installed_tools WHERE id = ?", (tool_id,))
            conn.commit()
            return cur.rowcount > 0

    def record_job(self, job: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO job_runs
                    (id, adapter_id, target, status, authorized, started_at, finished_at, output_summary, error_message)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job["id"],
                    job["adapter_id"],
                    job.get("target", ""),
                    job["status"],
                    1 if job.get("authorized") else 0,
                    job["started_at"],
                    job.get("finished_at"),
                    job.get("output_summary", ""),
                    job.get("error_message", ""),
                ),
            )
            conn.commit()

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM job_runs ORDER BY started_at DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def store_unified_finding(self, finding: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO unified_findings
                    (id, job_id, source_tool, domain, title, severity, cve_id, target, description, evidence_json, remediation, discovered_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding["id"],
                    finding.get("job_id"),
                    finding["source_tool"],
                    finding["domain"],
                    finding["title"],
                    finding["severity"],
                    finding.get("cve_id"),
                    finding.get("target", ""),
                    finding.get("description", ""),
                    json.dumps(finding.get("evidence", {})),
                    finding.get("remediation", ""),
                    finding.get("discovered_at", datetime.now(timezone.utc).isoformat()),
                ),
            )
            conn.commit()
        self.index_fts("finding", finding["id"], finding["title"], finding.get("description", ""))

    def list_unified_findings(self, domain: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if domain:
                rows = conn.execute(
                    "SELECT * FROM unified_findings WHERE domain = ? ORDER BY discovered_at DESC LIMIT ?",
                    (domain, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM unified_findings ORDER BY discovered_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def store_agent_history(self, entry: dict[str, Any]) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO agent_history
                    (id, prompt, recommended_tools, requires_authorization, authorized, status, response_summary, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["id"],
                    entry["prompt"],
                    json.dumps(entry.get("recommended_tools", [])),
                    1 if entry.get("requires_authorization") else 0,
                    1 if entry.get("authorized") else 0,
                    entry["status"],
                    entry.get("response_summary", ""),
                    entry.get("created_at", datetime.now(timezone.utc).isoformat()),
                ),
            )
            conn.commit()

    def list_agent_history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM agent_history ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["recommended_tools"] = json.loads(d["recommended_tools"])
                except Exception:
                    d["recommended_tools"] = []
                out.append(d)
            return out

    def backup_database(self, dest_path: Path) -> str:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as src, closing(sqlite3.connect(dest_path)) as dst:
            src.backup(dst)
            dst.commit()
        return str(dest_path)
