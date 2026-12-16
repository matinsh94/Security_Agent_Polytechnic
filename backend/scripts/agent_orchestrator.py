"""AI Security Agent orchestrator with mandatory explicit user authorization for active tasks."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from scripts.adapters.base import ToolAdapter
from scripts.sqlite_db import LocalPlatformDB


class AgentOrchestrator:
    """Selects tools, correlates intel, and enforces authorization gates for active operations."""

    def __init__(self, db: LocalPlatformDB, adapters: dict[str, ToolAdapter]) -> None:
        self.db = db
        self.adapters = adapters

    def plan_task(self, prompt: str, target: str = "") -> dict[str, Any]:
        text = (prompt or "").lower()
        recommended: list[dict[str, Any]] = []
        requires_auth = False

        keyword_map = [
            (["port", "network", "scan", "host", "service"], "nmap"),
            (["web", "http", "owasp", "xss", "sqli", "zap"], "owasp-zap"),
            (["malware", "yara", "binary", "sample", "forensic"], "yara"),
            (["exploit", "pentest", "metasploit"], "metasploit"),
            (["cve", "vulnerability", "openvas"], "openvas"),
            (["packet", "ids", "pcap", "suricata"], "suricata"),
            (["zeek", "flow", "dns log"], "zeek"),
            (["siem", "endpoint", "wazuh"], "wazuh"),
            (["case", "incident", "thehive"], "thehive"),
            (["misp", "ioc", "threat intel"], "misp"),
        ]

        selected_ids: list[str] = []
        for kws, aid in keyword_map:
            if any(k in text for k in kws) and aid in self.adapters:
                selected_ids.append(aid)

        if not selected_ids:
            selected_ids = ["misp", "yara"]

        for aid in selected_ids:
            status = self.adapters[aid].detect()
            if status.requires_authorization:
                requires_auth = True
            recommended.append(status.to_dict())

        plan_id = f"plan-{uuid.uuid4().hex[:10]}"
        summary = (
            f"Identified {len(recommended)} relevant adapters ({', '.join(selected_ids)}). "
            + ("Explicit user authorization is REQUIRED before running active/intrusive tools." if requires_auth else "Passive intelligence checks ready.")
        )

        self.db.store_agent_history(
            {
                "id": plan_id,
                "prompt": prompt,
                "recommended_tools": selected_ids,
                "requires_authorization": requires_auth,
                "authorized": False,
                "status": "awaiting_authorization" if requires_auth else "planned",
                "response_summary": summary,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        return {
            "plan_id": plan_id,
            "prompt": prompt,
            "target": target,
            "requires_authorization": requires_auth,
            "recommended_tools": recommended,
            "summary": summary,
        }
