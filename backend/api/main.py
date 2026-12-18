"""Local FastAPI server for the Security_Agent_Polytechnic cross-platform desktop application."""
from __future__ import annotations

import argparse
import logging
import os
import platform
import secrets
import signal
import sys
import threading
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

BACKEND_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_ROOT))

from scripts.adapters.registry import build_tool_registry
from scripts.agent_orchestrator import AgentOrchestrator
from scripts.analyzer import Analyzer
from scripts.correlation_engine import CorrelationEngine
from scripts.enricher import Enricher
from scripts.fetcher import Fetcher
from scripts.ioc_extractor import IOCExtractor
from scripts.report_generator import ReportGenerator, ThreatFinding
from scripts.sqlite_db import LocalPlatformDB
from scripts.threat_scorer import ThreatScorer
from scripts.tool_store import GitHubRateLimitError, GitHubToolStore


class PipelineRunRequest(BaseModel):
    mode: str = "test"  # test | live
    use_mock_ai: bool = True
    enable_enrichment: bool = True
    reset: bool = False


class ToolRunRequest(BaseModel):
    target: str
    authorized: bool = False
    options: dict[str, Any] = {}


class StoreInspectRequest(BaseModel):
    url_or_slug: str


class StoreInstallRequest(BaseModel):
    full_name: str = ""
    url: str = ""
    confirmed: bool = False
    clone_readonly: bool = True
    install_deps: bool = True


class StoreLaunchRequest(BaseModel):
    args: list[str] = ["--help"]


class AgentPlanRequest(BaseModel):
    prompt: str
    target: str = ""


ALLOWED_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def validate_loopback_host(host: str) -> str:
    cleaned = (host or "127.0.0.1").strip()
    if cleaned not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback bind host {cleaned!r}; only localhost/127.0.0.1/::1 are permitted."
        )
    return cleaned


def normalized_host_os() -> str:
    sys_name = platform.system().lower()
    if "windows" in sys_name:
        return "windows"
    if "linux" in sys_name:
        return "linux"
    if "darwin" in sys_name:
        return "macos"
    return sys_name or "unknown"


def resolve_runtime_paths(
    data_dir_override: Path | str | None = None,
    db_path_override: Path | str | None = None,
) -> tuple[Path, Path, Path]:
    raw_data_dir = (
        str(data_dir_override)
        if data_dir_override
        else os.getenv("CTI_DATA_DIR", str(BACKEND_ROOT.parent / "data"))
    )
    data_dir = Path(raw_data_dir).expanduser().resolve()
    for sub in ("db", "logs", "tools", "reports", "backups"):
        (data_dir / sub).mkdir(parents=True, exist_ok=True)

    raw_db_path = (
        str(db_path_override)
        if db_path_override
        else os.getenv("DATABASE_PATH", str(data_dir / "db" / "agent_state.db"))
    )
    db_path = Path(raw_db_path).expanduser().resolve()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    log_dir = Path(os.getenv("CTI_LOG_DIR", str(data_dir / "logs"))).expanduser().resolve()
    log_dir.mkdir(parents=True, exist_ok=True)
    return data_dir, db_path, log_dir


def configure_safe_logging(log_dir: Path) -> None:
    """Prevent crashes when PyInstaller builds on Windows with console=False (None stdout/stderr)."""
    fallback_stream = None
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        fallback_stream_path = log_dir / "backend-stdio.log"
    except OSError:
        fallback_stream_path = None

    def _open_fallback_stream():
        nonlocal fallback_stream
        if fallback_stream is None:
            if fallback_stream_path is not None:
                try:
                    fallback_stream = open(
                        fallback_stream_path, "a", encoding="utf-8", buffering=1
                    )
                    return fallback_stream
                except OSError:
                    pass
            fallback_stream = open(os.devnull, "w", encoding="utf-8")
        return fallback_stream

    if sys.stdout is None or not hasattr(sys.stdout, "write"):
        sys.stdout = _open_fallback_stream()
    if sys.stderr is None or not hasattr(sys.stderr, "write"):
        sys.stderr = _open_fallback_stream()

    root_logger = logging.getLogger("security_agent_backend")
    if not root_logger.handlers:
        root_logger.setLevel(logging.INFO)
        formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        try:
            file_handler = RotatingFileHandler(
                log_dir / "backend-python.log",
                maxBytes=2 * 1024 * 1024,
                backupCount=3,
                encoding="utf-8",
            )
            file_handler.setFormatter(formatter)
            root_logger.addHandler(file_handler)
        except OSError:
            stream_handler = logging.StreamHandler(sys.stderr)
            stream_handler.setFormatter(formatter)
            root_logger.addHandler(stream_handler)


def parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Security Agent Polytechnic Local Backend")
    parser.add_argument(
        "--host",
        default=os.getenv("CTI_HOST", "127.0.0.1"),
        help="Loopback bind host (127.0.0.1, localhost, or ::1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("CTI_PORT") or os.getenv("API_PORT") or "18420"),
        help="Loopback bind port",
    )
    parser.add_argument(
        "--data-dir",
        default=os.getenv("CTI_DATA_DIR", ""),
        help="Application local data directory",
    )
    args, _ = parser.parse_known_args(argv)
    return args


def create_app(
    data_dir_override: Path | str | None = None,
    db_path_override: Path | str | None = None,
) -> FastAPI:
    app = FastAPI(
        title="Security Agent Polytechnic — Local CTI & Security Backend",
        version="1.1.0",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
            "http://localhost:1420",
            "http://127.0.0.1:1420",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
        ],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    local_token = (os.getenv("LOCAL_API_TOKEN") or os.getenv("API_TOKEN") or "").strip()
    data_dir, db_path, log_dir = resolve_runtime_paths(
        data_dir_override=data_dir_override,
        db_path_override=db_path_override,
    )
    configure_safe_logging(log_dir)

    db = LocalPlatformDB(db_path=db_path)
    adapters = build_tool_registry()
    store = GitHubToolStore(db=db, tools_dir=data_dir / "tools")
    orchestrator = AgentOrchestrator(db=db, adapters=adapters)
    latest_findings: list[ThreatFinding] = []
    latest_correlation: dict[str, Any] = {}

    def verify_token(
        x_local_token: str | None = Header(default=None),
        x_api_token: str | None = Header(default=None),
    ) -> bool:
        if not local_token:
            return True
        provided = x_local_token or x_api_token or ""
        if not secrets.compare_digest(provided, local_token):
            raise HTTPException(status_code=401, detail="unauthorized")
        return True

    def _run_cti_pipeline(mode: str = "test", use_mock_ai: bool = True, enable_enrichment: bool = True) -> dict[str, Any]:
        nonlocal latest_findings, latest_correlation
        fetcher = Fetcher()
        entries = fetcher.fetch_all(state_manager=db, force_mock=(mode != "live"))
        if not entries:
            entries = fetcher._mock_entries()

        enricher = Enricher()
        scorer = ThreatScorer()
        extractor = IOCExtractor()
        analyzer = Analyzer()
        correlator = CorrelationEngine()

        analysis = analyzer.analyze(entries=entries, use_mock_ai=use_mock_ai, enricher=enricher if enable_enrichment else None)
        findings: list[ThreatFinding] = []
        for item in analysis.items:
            iocs = extractor.extract(f"{item.title} {item.summary_en}")
            cve_id = enricher.extract_cve_id(f"{item.title} {item.summary_en}")
            kev_status = bool(cve_id and enricher.check_kev(cve_id)) if enable_enrichment else False
            score = scorer.score(
                title=item.title,
                description=item.summary_en,
                cvss_score=item.cvss_score,
                has_public_exploit=kev_status,
                is_in_kev=kev_status,
                is_ransomware="ransomware" in item.summary_en.lower(),
            )
            mappings = enricher.get_mitre_mappings(f"{item.vulnerability_type} {item.title} {item.summary_en}")
            findings.append(
                ThreatFinding(
                    title=item.title,
                    source=item.source,
                    severity=item.severity,
                    threat_score=score,
                    cvss_score=item.cvss_score,
                    cve_id=cve_id,
                    description=item.summary_en,
                    affected_systems=item.affected_assets,
                    iocs=[asdict(i) for i in iocs[:5]],
                    mitre_tactics=list(dict.fromkeys(m.tactic for m in mappings)),
                    remediation_en=item.remediation_en,
                    remediation_secondary=item.remediation_fa,
                )
            )

        for entry in entries:
            try:
                cve = fetcher._extract_cve(f"{entry.title} {entry.summary}")
                db.mark_as_processed(entry.url, entry.title, entry.source, cve)
            except ValueError:
                pass

        for f in findings:
            if f.cve_id:
                db.store_vulnerability(cve_id=f.cve_id, cvss_score=f.cvss_score, severity=f.severity, description=f.description)
                db.index_fts("cve", f.cve_id, f.title, f.description)
            for ioc in f.iocs or []:
                db.store_ioc(ioc.get("ioc_type", "unknown"), ioc.get("value", ""), None, float(ioc.get("confidence", 0.8)))
                db.index_fts("ioc", ioc.get("value", ""), ioc.get("ioc_type", "ioc"), f.title)

        corr = correlator.correlate(findings)
        for cl in corr.clusters:
            db.store_correlation_cluster(
                cl.campaign_id, cl.cves, cl.risk_score, cl.explanation, cl.finding_titles
            )

        latest_findings = findings
        latest_correlation = corr.to_dict()
        db.log_audit("cti_pipeline_run", mode, f"findings={len(findings)} clusters={corr.total_clusters}")
        return {"findings": [asdict(f) for f in findings], "correlations": latest_correlation}

    # --- Original API Endpoints (Preserved) ---
    @app.get("/health")
    def health():
        healthy = db.check_health()
        payload = {
            "status": "ok" if healthy else "degraded",
            "os": normalized_host_os(),
            "db_path": str(db.db_path),
            "db_available": healthy,
            "data_dir": str(data_dir),
            "version": app.version,
        }
        if not healthy:
            raise HTTPException(status_code=503, detail=payload)
        return payload

    @app.get("/threats", dependencies=[Depends(verify_token)])
    def threats(limit: int = 50):
        return {"results": db.get_vulnerabilities(limit=limit)}

    @app.get("/cves/{cve_id}", dependencies=[Depends(verify_token)])
    def cve(cve_id: str):
        info = db.get_threat_analysis_by_cve(cve_id.upper())
        if not info:
            raise HTTPException(status_code=404, detail="not found")
        return info

    @app.get("/iocs", dependencies=[Depends(verify_token)])
    def iocs(ioc_type: str = "all", limit: int = 100):
        safe_limit = min(max(int(limit), 1), 500)
        if (ioc_type or "all").lower() == "all":
            return {"results": db.get_all_iocs(limit=safe_limit)}
        return {"results": db.get_iocs_by_type(ioc_type)[:safe_limit]}

    @app.get("/campaigns", dependencies=[Depends(verify_token)])
    def campaigns():
        return {"results": db.get_correlation_clusters()}

    # --- Desktop Super Platform API Endpoints ---
    @app.get("/api/dashboard", dependencies=[Depends(verify_token)])
    def dashboard():
        db_ok = db.check_health()
        return {
            "runtime": {
                "mode": "tauri-python",
                "os": normalized_host_os(),
                "backend_healthy": db_ok,
                "backend_version": app.version,
                "db_path": str(db.db_path),
                "db_available": db_ok,
                "data_dir": str(data_dir),
            },
            "stats": db.get_stats(),
            "vulnerabilities": db.get_vulnerabilities(limit=50),
            "iocs": db.get_all_iocs(limit=200),
            "campaigns": db.get_correlation_clusters(),
            "tools": [a.detect().to_dict() for a in adapters.values()],
            "installed_store_tools": store.db.list_installed_tools(),
            "jobs": db.list_jobs(limit=20),
            "audit_logs": db.get_audit_logs(limit=30),
            "findings": db.list_unified_findings(limit=50),
        }

    @app.post("/api/pipeline/run", dependencies=[Depends(verify_token)])
    def run_pipeline(req: PipelineRunRequest):
        if req.reset:
            db.reset_database()
        res = _run_cti_pipeline(mode=req.mode, use_mock_ai=req.use_mock_ai, enable_enrichment=req.enable_enrichment)
        return {"status": "completed", "findings_count": len(res["findings"]), "stats": db.get_stats()}

    @app.get("/api/tools", dependencies=[Depends(verify_token)])
    def list_tools():
        return {"results": [a.detect().to_dict() for a in adapters.values()]}

    @app.post("/api/tools/{tool_id}/run", dependencies=[Depends(verify_token)])
    def run_tool(tool_id: str, req: ToolRunRequest):
        adapter = adapters.get(tool_id)
        if not adapter:
            raise HTTPException(status_code=404, detail="Adapter not found")
        job_id = f"job-{uuid.uuid4().hex[:10]}"
        started_at = datetime.now(timezone.utc).isoformat()
        try:
            result = adapter.execute(target=req.target, options=req.options, authorized=req.authorized)
            db.record_job({
                "id": job_id,
                "adapter_id": tool_id,
                "target": req.target,
                "status": "completed",
                "authorized": req.authorized,
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "output_summary": f"Executed {tool_id} successfully",
            })
            db.log_audit("tool_execute", tool_id, f"target={req.target} authorized={req.authorized}")
            return {"job_id": job_id, "status": "completed", "result": result}
        except PermissionError as err:
            raise HTTPException(status_code=403, detail=str(err))
        except Exception as err:
            db.record_job({
                "id": job_id,
                "adapter_id": tool_id,
                "target": req.target,
                "status": "failed",
                "authorized": req.authorized,
                "started_at": started_at,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "error_message": str(err),
            })
            raise HTTPException(status_code=400, detail=str(err))

    @app.get("/api/store/search", dependencies=[Depends(verify_token)])
    def search_store(q: str = "cybersecurity", category: str = "all", limit: int = 12):
        try:
            return store.search(q, category=category, limit=limit)
        except GitHubRateLimitError as err:
            raise HTTPException(status_code=429, detail=str(err))
        except Exception as err:
            raise HTTPException(status_code=502, detail=f"GitHub search failed: {err}")

    @app.post("/api/store/inspect", dependencies=[Depends(verify_token)])
    def inspect_store_repo(req: StoreInspectRequest):
        try:
            return store.inspect_repo(req.url_or_slug)
        except GitHubRateLimitError as err:
            raise HTTPException(status_code=429, detail=str(err))
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err))
        except Exception as err:
            raise HTTPException(status_code=502, detail=f"GitHub inspect failed: {err}")

    @app.get("/api/store/installed", dependencies=[Depends(verify_token)])
    def installed_tools():
        return {"results": db.list_installed_tools()}

    @app.post("/api/store/install", dependencies=[Depends(verify_token)])
    def install_store_tool(req: StoreInstallRequest):
        try:
            target = (req.url or req.full_name).strip()
            return store.install_tool(
                target,
                confirmed=req.confirmed,
                clone_readonly=req.clone_readonly,
                install_deps=req.install_deps,
            )
        except GitHubRateLimitError as err:
            raise HTTPException(status_code=429, detail=str(err))
        except ValueError as err:
            raise HTTPException(status_code=400, detail=str(err))
        except Exception as err:
            raise HTTPException(status_code=400, detail=str(err))

    @app.post("/api/store/{tool_id}/launch", dependencies=[Depends(verify_token)])
    def launch_store_tool(tool_id: str, req: StoreLaunchRequest):
        try:
            return store.launch_tool(tool_id, args=req.args)
        except KeyError:
            raise HTTPException(status_code=404, detail="Tool not found")
        except Exception as err:
            raise HTTPException(status_code=400, detail=str(err))

    @app.post("/api/store/{tool_id}/update", dependencies=[Depends(verify_token)])
    def update_store_tool(tool_id: str):
        try:
            return store.update_tool(tool_id)
        except KeyError:
            raise HTTPException(status_code=404, detail="Tool not found")
        except Exception as err:
            raise HTTPException(status_code=400, detail=str(err))

    @app.delete("/api/store/{tool_id}", dependencies=[Depends(verify_token)])
    def remove_store_tool(tool_id: str):
        ok = store.remove_tool(tool_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Tool not found")
        return {"removed": True, "id": tool_id}

    @app.post("/api/agent/plan", dependencies=[Depends(verify_token)])
    def agent_plan(req: AgentPlanRequest):
        return orchestrator.plan_task(req.prompt, target=req.target)

    @app.get("/api/agent/history", dependencies=[Depends(verify_token)])
    def agent_history():
        return {"results": db.list_agent_history()}

    @app.get("/api/search", dependencies=[Depends(verify_token)])
    def search(q: str = ""):
        return {"results": db.search_fts(q)}

    @app.get("/api/reports", dependencies=[Depends(verify_token)])
    def reports(format: str = "json"):
        gen = ReportGenerator()
        if format == "markdown":
            return {"format": "markdown", "content": gen.generate_markdown(latest_findings, correlation_data=latest_correlation)}
        if format == "csv":
            return {"format": "csv", "content": gen.generate_csv(latest_findings)}
        if format == "stix":
            return {"format": "stix", "content": gen.generate_stix_like(latest_findings)}
        return {"format": "json", "content": gen.generate_json(latest_findings, correlation_data=latest_correlation)}

    @app.get("/api/system/status", dependencies=[Depends(verify_token)])
    def system_status():
        return {
            "os": platform.system(),
            "release": platform.release(),
            "python": platform.python_version(),
            "db": db.get_stats(),
            "audit_logs": db.get_audit_logs(limit=30),
        }

    @app.post("/api/system/backup", dependencies=[Depends(verify_token)])
    def backup_db():
        backup_dir = data_dir / "backups"
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        dest = backup_dir / f"agent_state_{ts}.db"
        saved = db.backup_database(dest)
        db.log_audit("db_backup", saved)
        return {"backup_path": saved}

    @app.post("/internal/shutdown", dependencies=[Depends(verify_token)])
    def shutdown():
        def _delayed_exit() -> None:
            try:
                os.kill(os.getpid(), signal.SIGTERM)
            except Exception:
                os._exit(0)

        timer = threading.Timer(0.1, _delayed_exit)
        timer.daemon = True
        timer.start()
        return {"status": "shutting_down"}

    return app


def build_safe_uvicorn_log_config() -> dict[str, Any]:
    """Return a fresh, TTY-safe Uvicorn logging dict including both 'default' and 'access' keys."""
    return {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "default": {
                "format": "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            },
            "access": {
                "format": "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            },
        },
        "handlers": {
            "default": {
                "formatter": "default",
                "class": "logging.StreamHandler",
                "stream": "ext://sys.stderr",
            },
            "access": {
                "formatter": "access",
                "class": "logging.StreamHandler",
                "stream": "ext://sys.stderr",
            },
        },
        "loggers": {
            "uvicorn": {"handlers": ["default"], "level": "INFO", "propagate": False},
            "uvicorn.error": {"handlers": ["default"], "level": "INFO", "propagate": False},
            "uvicorn.access": {"handlers": ["access"], "level": "INFO", "propagate": False},
        },
    }


if __name__ == "__main__":
    import uvicorn

    args = parse_cli_args()
    host = validate_loopback_host(args.host)
    port = int(args.port)
    data_dir_arg = Path(args.data_dir).expanduser().resolve() if args.data_dir else None
    if data_dir_arg:
        os.environ["CTI_DATA_DIR"] = str(data_dir_arg)
        if not os.getenv("DATABASE_PATH"):
            os.environ["DATABASE_PATH"] = str(data_dir_arg / "db" / "agent_state.db")
        if not os.getenv("CTI_LOG_DIR"):
            os.environ["CTI_LOG_DIR"] = str(data_dir_arg / "logs")

    data_dir, _db_path, log_dir = resolve_runtime_paths(data_dir_override=data_dir_arg)
    configure_safe_logging(log_dir)

    try:
        # Leave use_colors=None so Uvicorn never injects use_colors into standard logging.Formatter dicts
        # (which previously raised KeyError: 'access' when running under PyInstaller console=False).
        uvicorn.run(
            create_app(data_dir_override=data_dir),
            host=host,
            port=port,
            use_colors=None,
            log_config=build_safe_uvicorn_log_config(),
        )
    except Exception:
        logging.getLogger("security_agent_backend").exception("Fatal backend startup failure")
        raise

