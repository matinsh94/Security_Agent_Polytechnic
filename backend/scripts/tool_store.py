"""GitHub Security Tool Store with URL normalization, file/script inspection, isolated installs, launch, and Termux checks."""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

try:
    import requests
except ImportError:  # pragma: no cover - stdlib fallback when requests is absent
    requests = None  # type: ignore[assignment]

from scripts.adapters.termux import evaluate_termux_compatibility
from scripts.sqlite_db import LocalPlatformDB

REPO_SLUG_RE = re.compile(r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$")
SAFE_CLI_ARG_RE = re.compile(r"^[a-zA-Z0-9_./:=+-]{1,64}$")

CATEGORY_QUERIES: dict[str, str] = {
    "all": "",
    "cti": "threat intelligence cti ioc",
    "scanner": "vulnerability scanner security",
    "osint": "osint reconnaissance",
    "network": "network security packet scanner",
    "web": "web security scanner",
    "forensics": "digital forensics incident response",
    "malware": "malware analysis yara",
}

UNTRUSTED_SCRIPT_NAMES = {"install.sh", "setup.sh", "setup.py", "Makefile", "install.ps1", "bootstrap.sh"}
MANIFEST_NAMES = {"requirements.txt", "pyproject.toml", "package.json", "Cargo.toml", "go.mod", "Dockerfile", "docker-compose.yml"}
DANGEROUS_PATTERNS = [
    (re.compile(r"(curl|wget)\s+[^\n|]+\|\s*(sh|bash)", re.I), "Pipes remote download directly into shell (curl/wget | sh)"),
    (re.compile(r"\bsudo\b", re.I), "Requests elevated sudo privileges"),
    (re.compile(r"\brm\s+-rf\b", re.I), "Contains recursive force delete (rm -rf)"),
    (re.compile(r"\b(os\.system|subprocess\.(run|Popen|call))\b"), "Executes subprocess/system commands during setup"),
    (re.compile(r"\b(eval|exec)\s*\("), "Uses dynamic eval()/exec()"),
]


class GitHubRateLimitError(RuntimeError):
    """Raised when GitHub REST API rate limits are exceeded."""


def normalize_github_repo_input(raw_input: str) -> dict[str, str]:
    """Validate and normalize a GitHub slug or URL to owner/repo."""
    text = (raw_input or "").strip()
    if not text:
        raise ValueError("Repository URL or owner/repo slug is required")

    requested_ref = ""
    if "://" not in text and not text.startswith("github.com/"):
        cleaned = text.removesuffix(".git").strip("/")
        if not REPO_SLUG_RE.match(cleaned) or ".." in cleaned:
            raise ValueError("Invalid GitHub repository format. Use owner/repo or https://github.com/owner/repo")
        owner, repo = cleaned.split("/", 1)
        return {
            "full_name": f"{owner}/{repo}",
            "owner": owner,
            "repo": repo,
            "normalized_url": f"https://github.com/{owner}/{repo}",
            "requested_ref": "",
        }

    if text.startswith("github.com/"):
        text = f"https://{text}"

    parsed = urlparse(text)
    if parsed.scheme not in {"http", "https"} or parsed.netloc.lower() not in {"github.com", "www.github.com"}:
        raise ValueError("Only https://github.com/owner/repo URLs are permitted")

    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError("GitHub URL must include both owner and repository name")

    owner = parts[0]
    repo = parts[1].removesuffix(".git")
    slug = f"{owner}/{repo}"
    if not REPO_SLUG_RE.match(slug) or ".." in slug:
        raise ValueError("Invalid GitHub owner or repository name")

    if len(parts) >= 4 and parts[2] in {"tree", "blob"}:
        requested_ref = parts[3]

    return {
        "full_name": slug,
        "owner": owner,
        "repo": repo,
        "normalized_url": f"https://github.com/{slug}",
        "requested_ref": requested_ref,
    }


def _extract_readme_commands(readme_text: str) -> list[str]:
    cmds: list[str] = []
    for line in readme_text.splitlines():
        s = line.strip()
        if any(
            s.startswith(prefix)
            for prefix in ("pip install", "pip3 install", "python -m pip", "npm install", "git clone", "cargo install", "go install", "pkg install", "docker ")
        ):
            if s not in cmds:
                cmds.append(s[:160])
        if len(cmds) >= 8:
            break
    return cmds


def _parse_dependencies(manifests: dict[str, str]) -> list[str]:
    deps: list[str] = []
    if "requirements.txt" in manifests:
        for line in manifests["requirements.txt"].splitlines():
            clean = line.strip()
            if clean and not clean.startswith("#") and not clean.startswith("-"):
                deps.append(clean.split(";")[0].strip()[:80])
    if "package.json" in manifests:
        try:
            pkg = json.loads(manifests["package.json"])
            for k in ("dependencies", "devDependencies"):
                if isinstance(pkg.get(k), dict):
                    for dep_name, ver in pkg[k].items():
                        deps.append(f"{dep_name}@{ver}")
        except Exception:
            pass
    return deps[:40]


class GitHubToolStore:
    """Discover, inspect, plan, safely isolate-install, launch, update, and remove GitHub security tools."""

    API_BASE = "https://api.github.com"

    def __init__(self, db: LocalPlatformDB, tools_dir: Path | None = None) -> None:
        self.db = db
        self.tools_dir = tools_dir or Path(os.getenv("CTI_DATA_DIR", "data")) / "tools"
        self.tools_dir.mkdir(parents=True, exist_ok=True)
        self.github_token = os.getenv("GITHUB_TOKEN", "").strip()
        self._release_cache: dict[str, tuple[float, str]] = {}

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "SecurityAgentPolytechnic/1.2",
        }
        if self.github_token:
            headers["Authorization"] = f"Bearer {self.github_token}"
        return headers

    def _http_get(self, url: str, params: dict[str, Any] | None = None, timeout: int = 15) -> tuple[int, dict[str, str], str]:
        full_url = f"{url}?{urlencode(params)}" if params else url
        if requests is not None:
            resp = requests.get(full_url, headers=self._headers(), timeout=timeout)
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status_code, hdrs, resp.text

        req = Request(full_url, headers=self._headers(), method="GET")
        try:
            with urlopen(req, timeout=timeout) as resp:  # noqa: S310 - HTTPS GitHub API only
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                body = resp.read().decode("utf-8", errors="replace")
                return resp.status, hdrs, body
        except HTTPError as err:
            hdrs = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            body = err.read().decode("utf-8", errors="replace") if err.fp else ""
            return err.code, hdrs, body
        except URLError as err:
            raise RuntimeError(f"Network error contacting GitHub: {err.reason}") from err

    def _handle_gh_response(self, status_code: int, headers: dict[str, str], body: str) -> dict[str, Any]:
        remaining = headers.get("x-ratelimit-remaining")
        reset_raw = headers.get("x-ratelimit-reset")
        if status_code in {403, 429} and (remaining == "0" or "rate limit" in body.lower()):
            reset_iso = ""
            if reset_raw and reset_raw.isdigit():
                reset_iso = datetime.fromtimestamp(int(reset_raw), tz=timezone.utc).strftime("%H:%M:%S UTC")
            raise GitHubRateLimitError(
                f"GitHub REST API rate limit exceeded{f' (resets at {reset_iso})' if reset_iso else ''}. Configure GITHUB_TOKEN for 5,000 req/hr."
            )
        if status_code >= 400:
            raise RuntimeError(f"GitHub API returned HTTP {status_code}")
        return {
            "remaining": int(remaining) if remaining and remaining.isdigit() else None,
            "limit": int(headers.get("x-ratelimit-limit", "60") or 60),
            "reset_at": reset_raw,
        }

    def _get_latest_release_cached(self, full_name: str, remaining_hint: int | None = None) -> str | None:
        cached = self._release_cache.get(full_name)
        now = time.time()
        if cached and now - cached[0] < 900:
            return cached[1]
        if remaining_hint is not None and remaining_hint <= 10:
            return None
        try:
            status, _hdrs, body = self._http_get(f"{self.API_BASE}/repos/{full_name}/releases/latest", timeout=8)
            if status == 200:
                tag = json.loads(body).get("tag_name") or ""
                if tag:
                    self._release_cache[full_name] = (now, tag)
                    return tag
        except Exception:
            pass
        return None

    def _fetch_text_content(self, full_name: str, file_path: str) -> str:
        try:
            status, _hdrs, body = self._http_get(f"{self.API_BASE}/repos/{full_name}/contents/{file_path}", timeout=10)
            if status != 200:
                return ""
            data = json.loads(body)
            if isinstance(data, dict) and data.get("encoding") == "base64" and data.get("content"):
                raw = base64.b64decode(data["content"]).decode("utf-8", errors="replace")
                return raw[:32000]
        except Exception:
            pass
        return ""

    def search(self, query: str, category: str = "all", limit: int = 12) -> dict[str, Any]:
        q_base = (query or "").strip() or "cybersecurity threat intelligence scanner"
        cat_extra = CATEGORY_QUERIES.get((category or "all").lower(), "")
        effective_q = f"{q_base} {cat_extra}".strip() if cat_extra else q_base

        status, hdrs, body = self._http_get(
            f"{self.API_BASE}/search/repositories",
            params={"q": effective_q, "sort": "stars", "order": "desc", "per_page": min(max(limit, 1), 30)},
            timeout=15,
        )
        rate_info = self._handle_gh_response(status, hdrs, body)
        payload = json.loads(body)
        items = []
        for idx, repo in enumerate(payload.get("items", [])):
            lang = repo.get("language") or "Unknown"
            topics = repo.get("topics") or []
            owner_obj = repo.get("owner") or {}
            full_name = repo["full_name"]
            rel_tag = self._get_latest_release_cached(full_name, rate_info.get("remaining")) if idx < 5 else None
            os_compat = (
                ["linux", "windows", "macos", "android_termux"]
                if lang in {"Python", "Go", "Rust", "JavaScript", "TypeScript"}
                else ["linux", "docker"]
            )
            items.append(
                {
                    "id": full_name.replace("/", "__").lower(),
                    "full_name": full_name,
                    "name": repo["name"],
                    "owner": {
                        "login": owner_obj.get("login", full_name.split("/")[0]),
                        "avatar_url": owner_obj.get("avatar_url", ""),
                        "html_url": owner_obj.get("html_url", ""),
                    },
                    "description": repo.get("description") or "",
                    "html_url": repo["html_url"],
                    "stars": repo.get("stargazers_count", 0),
                    "language": lang,
                    "license": (repo.get("license") or {}).get("spdx_id") or "Unspecified",
                    "latest_release": rel_tag or repo.get("default_branch", "main"),
                    "topics": topics[:6],
                    "default_branch": repo.get("default_branch", "main"),
                    "updated_at": repo.get("updated_at", ""),
                    "os_compatibility": os_compat,
                }
            )
        return {"total_count": payload.get("total_count", len(items)), "rate_limit": rate_info, "items": items}

    def inspect_repo(self, raw_input: str) -> dict[str, Any]:
        norm = normalize_github_repo_input(raw_input)
        full_name = norm["full_name"]

        status, hdrs, body = self._http_get(f"{self.API_BASE}/repos/{full_name}", timeout=15)
        if status == 404:
            raise ValueError(f"Repository '{full_name}' not found on GitHub")
        self._handle_gh_response(status, hdrs, body)
        repo = json.loads(body)

        release_tag = self._get_latest_release_cached(full_name)
        c_status, _c_hdrs, c_body = self._http_get(f"{self.API_BASE}/repos/{full_name}/contents", timeout=12)
        parsed_contents = json.loads(c_body) if c_status == 200 and c_body else []
        raw_contents = parsed_contents if isinstance(parsed_contents, list) else []
        root_entries = [
            {"name": f.get("name", ""), "type": f.get("type", "file"), "size": f.get("size", 0)}
            for f in raw_contents[:60]
        ]
        files = [e["name"] for e in root_entries]

        readme_text = ""
        try:
            rd_status, _rd_hdrs, rd_body = self._http_get(f"{self.API_BASE}/repos/{full_name}/readme", timeout=10)
            if rd_status == 200:
                rd_json = json.loads(rd_body)
                if rd_json.get("encoding") == "base64" and rd_json.get("content"):
                    readme_text = base64.b64decode(rd_json["content"]).decode("utf-8", errors="replace")[:16000]
        except Exception:
            pass

        manifests: dict[str, str] = {}
        for mf in files:
            if mf in MANIFEST_NAMES:
                manifests[mf] = self._fetch_text_content(full_name, mf)

        untrusted_scripts: list[dict[str, Any]] = []
        install_warnings: list[str] = []
        for sf in files:
            if sf in UNTRUSTED_SCRIPT_NAMES:
                content = self._fetch_text_content(full_name, sf)
                hits = [desc for pat, desc in DANGEROUS_PATTERNS if pat.search(content)]
                untrusted_scripts.append({"file": sf, "preview": content[:800], "risk_flags": hits})
                install_warnings.append(
                    f"Contains {sf} — inspected only; never auto-executed ({'; '.join(hits) if hits else 'manual review required'})."
                )

        if "package.json" in manifests:
            try:
                pkg = json.loads(manifests["package.json"])
                scripts = pkg.get("scripts") or {}
                lifecycle = [k for k in ("preinstall", "install", "postinstall", "prepare") if k in scripts]
                if lifecycle:
                    untrusted_scripts.append(
                        {
                            "file": "package.json (lifecycle scripts)",
                            "preview": json.dumps({k: scripts[k] for k in lifecycle}, indent=2),
                            "risk_flags": [f"Defines npm lifecycle hooks: {', '.join(lifecycle)}"],
                        }
                    )
                    install_warnings.append(
                        f"package.json defines lifecycle hooks ({', '.join(lifecycle)}) — installer enforces '--ignore-scripts'."
                    )
            except Exception:
                pass

        if repo.get("archived"):
            install_warnings.append("Repository is archived and no longer maintained upstream.")

        language = repo.get("language") or "Unknown"
        topics = repo.get("topics") or []
        deps = _parse_dependencies(manifests)
        termux_report = evaluate_termux_compatibility(
            repo_name=repo.get("name", norm["repo"]),
            language=language,
            files=files,
            manifests=manifests,
            readme_text=readme_text,
            topics=topics,
        ).to_dict()

        methods: list[str] = []
        if "requirements.txt" in files or "pyproject.toml" in files or "setup.py" in files:
            methods.append("pip")
        if "package.json" in files:
            methods.append("npm")
        if "Cargo.toml" in files:
            methods.append("cargo")
        if "go.mod" in files:
            methods.append("go")
        if "Dockerfile" in files or "docker-compose.yml" in files:
            methods.append("docker")
        if termux_report["app_type"] == "native_pkg":
            methods.append("pkg")
        if any(f in files for f in UNTRUSTED_SCRIPT_NAMES):
            methods.append("native_script_manual")
        if not methods:
            methods.append("git_source_only")

        supported_os = ["linux", "windows", "macos"]
        if termux_report["compatibility"] in {"compatible", "compatible_with_deps"}:
            supported_os.append("android_termux")
        elif termux_report["compatibility"] == "proot_required":
            supported_os.append("android_termux_proot")

        tool_id = full_name.replace("/", "__").lower()
        target_dir = (self.tools_dir / tool_id).resolve()

        if "package.json" in files:
            selected_method = "npm_isolated_ignore_scripts"
        elif "requirements.txt" in files or "pyproject.toml" in files:
            selected_method = "python_venv"
        else:
            selected_method = "git_clone_source_only"

        plan_steps = [
            f"Shallow clone https://github.com/{full_name}.git (branch {norm['requested_ref'] or repo.get('default_branch', 'main')}) into isolated path {target_dir}",
            "Verify cloned manifests and block automatic execution of setup.py / install.sh / npm lifecycle hooks",
        ]
        if selected_method == "python_venv":
            plan_steps.append(f"Create isolated Python virtual environment at {target_dir / '.venv'} and install requirements.txt if pip is present")
        elif selected_method == "npm_isolated_ignore_scripts":
            plan_steps.append("Install Node.js dependencies cleanly via 'npm install --ignore-scripts --omit=dev' inside the isolated directory")
        plan_steps.append("Register tool metadata, manifests, and compatibility profile in local database")

        risk_level = "high" if any(s["risk_flags"] for s in untrusted_scripts) else ("medium" if untrusted_scripts else "low")
        owner_obj = repo.get("owner") or {}

        return {
            "id": tool_id,
            "full_name": full_name,
            "name": repo.get("name", norm["repo"]),
            "owner": {
                "login": owner_obj.get("login", norm["owner"]),
                "avatar_url": owner_obj.get("avatar_url", ""),
                "html_url": owner_obj.get("html_url", ""),
            },
            "html_url": repo.get("html_url", norm["normalized_url"]),
            "description": repo.get("description") or "",
            "stars": repo.get("stargazers_count", 0),
            "license": (repo.get("license") or {}).get("spdx_id") or "Unspecified",
            "default_branch": repo.get("default_branch", "main"),
            "latest_release": release_tag or repo.get("default_branch", "main"),
            "updated_at": repo.get("updated_at", ""),
            "language": language,
            "topics": topics[:8],
            "files": root_entries,
            "detected_manifests": [f for f in files if f in MANIFEST_NAMES],
            "dependencies": deps,
            "readme_excerpt": readme_text[:3500],
            "readme_install_commands": _extract_readme_commands(readme_text),
            "install_methods": methods,
            "supported_os": supported_os,
            "termux_compatibility": termux_report,
            "security_audit": {
                "risk_level": risk_level,
                "untrusted_scripts": untrusted_scripts,
                "warnings": install_warnings,
            },
            "warnings": install_warnings,
            "installation_plan": {
                "requires_confirmation": True,
                "isolated_path": str(target_dir),
                "selected_method": selected_method,
                "steps": plan_steps,
                "skipped_unsafe_steps": [s["file"] for s in untrusted_scripts],
            },
        }

    def _detect_entrypoint(self, target_dir: Path, name: str, manifests: list[str]) -> str:
        if "package.json" in manifests and (target_dir / "package.json").exists():
            try:
                pkg = json.loads((target_dir / "package.json").read_text(encoding="utf-8", errors="replace"))
                bin_field = pkg.get("bin")
                if isinstance(bin_field, str):
                    return bin_field
                if isinstance(bin_field, dict) and bin_field:
                    return str(next(iter(bin_field.values())))
                if isinstance(pkg.get("main"), str):
                    return pkg["main"]
            except Exception:
                pass
        for candidate in (f"{name}.py", "main.py", "cli.py", "app.py", f"{name.replace('-', '_')}.py"):
            if (target_dir / candidate).exists():
                return candidate
        return ""

    def install_tool(
        self,
        raw_input: str,
        confirmed: bool = False,
        clone_readonly: bool = True,
        install_deps: bool = True,
    ) -> dict[str, Any]:
        if not confirmed:
            raise ValueError(
                "Explicit user confirmation of the installation plan is required before cloning or installing dependencies."
            )

        inspection = self.inspect_repo(raw_input)
        full_name = inspection["full_name"]
        tool_id = inspection["id"]
        target_dir = (self.tools_dir / tool_id).resolve()
        if not str(target_dir).startswith(str(self.tools_dir.resolve()) + os.sep):
            raise ValueError("Resolved path escapes tools directory")

        install_log: list[str] = []
        install_method = "metadata_registry"
        isolated_env_path = ""
        status = "installed_unexecuted"

        if clone_readonly and shutil.which("git") is not None:
            if not target_dir.exists():
                subprocess.run(
                    ["git", "clone", "--depth", "1", f"https://github.com/{full_name}.git", str(target_dir)],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=90,
                    shell=False,
                )
                install_log.append(f"Cloned {full_name} (--depth 1) into {target_dir}")
            else:
                install_log.append(f"Reused existing isolated clone at {target_dir}")
            install_method = "git_clone_source_only"

            manifests = inspection["detected_manifests"]
            if install_deps and "package.json" in manifests and shutil.which("npm"):
                proc = subprocess.run(
                    ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--omit=dev"],
                    cwd=str(target_dir),
                    capture_output=True,
                    text=True,
                    timeout=120,
                    shell=False,
                )
                if proc.returncode == 0:
                    install_method = "npm_isolated_ignore_scripts"
                    isolated_env_path = str(target_dir / "node_modules")
                    status = "installed_isolated"
                    install_log.append("Installed Node.js dependencies with '--ignore-scripts --omit=dev'.")
                else:
                    install_log.append(f"npm install failed (exit {proc.returncode}): {(proc.stderr or proc.stdout)[:300]}")
            elif install_deps and ("requirements.txt" in manifests or "pyproject.toml" in manifests):
                venv_dir = target_dir / ".venv"
                pip_bin = venv_dir / ("Scripts/pip.exe" if os.name == "nt" else "bin/pip")
                try:
                    subprocess.run([sys.executable, "-m", "venv", str(venv_dir)], check=True, capture_output=True, text=True, timeout=45, shell=False)
                    isolated_env_path = str(venv_dir)
                    install_log.append(f"Created isolated Python venv at {venv_dir}")
                except subprocess.CalledProcessError:
                    subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv_dir)], check=True, capture_output=True, text=True, timeout=45, shell=False)
                    isolated_env_path = str(venv_dir)
                    install_log.append(f"Created venv (--without-pip) at {venv_dir}; pip/ensurepip is absent in host Python.")

                if pip_bin.exists() and (target_dir / "requirements.txt").exists():
                    proc = subprocess.run(
                        [str(pip_bin), "install", "--no-input", "-r", "requirements.txt"],
                        cwd=str(target_dir),
                        capture_output=True,
                        text=True,
                        timeout=180,
                        shell=False,
                    )
                    if proc.returncode == 0:
                        install_method = "python_venv_isolated"
                        status = "installed_isolated"
                        install_log.append("Installed Python dependencies inside .venv.")
                    else:
                        install_log.append(f"pip install failed (exit {proc.returncode}): {(proc.stderr or proc.stdout)[:300]}")
                else:
                    install_log.append("Skipped pip dependency installation because pip is unavailable in this runtime environment.")

        entrypoint = self._detect_entrypoint(target_dir, inspection["name"], inspection["detected_manifests"]) if target_dir.exists() else ""

        now = datetime.now(timezone.utc).isoformat()
        record = {
            "id": tool_id,
            "name": inspection["name"],
            "full_name": full_name,
            "source_url": inspection["html_url"],
            "version": inspection["latest_release"],
            "install_method": install_method,
            "install_path": str(target_dir) if target_dir.exists() else "",
            "isolated_env_path": isolated_env_path,
            "os_compatibility": inspection["supported_os"],
            "license": inspection["license"],
            "language": inspection["language"],
            "status": status,
            "entrypoint": entrypoint,
            "manifests": inspection["detected_manifests"],
            "dependencies": inspection["dependencies"],
            "warnings": inspection["warnings"],
            "install_log": install_log,
            "termux_compatibility": inspection["termux_compatibility"],
            "config": {
                "full_name": full_name,
                "language": inspection["language"],
                "manifests": inspection["detected_manifests"],
                "dependencies": inspection["dependencies"],
                "warnings": inspection["warnings"],
                "security_audit": inspection["security_audit"],
                "termux_compatibility": inspection["termux_compatibility"],
                "entrypoint": entrypoint,
                "isolated_env_path": isolated_env_path,
                "install_log": install_log,
            },
            "installed_at": now,
            "updated_at": now,
        }
        self.db.upsert_installed_tool(record)
        self.db.log_audit("tool_install", full_name, f"method={install_method} status={status}")
        return record

    def launch_tool(self, tool_id: str, args: list[str] | None = None) -> dict[str, Any]:
        tools = {t["id"]: t for t in self.db.list_installed_tools()}
        tool = tools.get(tool_id)
        if not tool:
            raise KeyError("Tool not found")

        install_path_raw = tool.get("install_path") or ""
        if not install_path_raw:
            raise RuntimeError("Tool has no local cloned directory to launch.")
        install_path = Path(install_path_raw).resolve()
        if not str(install_path).startswith(str(self.tools_dir.resolve()) + os.sep) or not install_path.exists():
            raise ValueError("Invalid or missing isolated installation path")

        raw_args = [str(a).strip() for a in (args or ["--help"]) if str(a).strip()]
        if not raw_args or any(
            (not SAFE_CLI_ARG_RE.match(a)) or (".." in a) or any(ch in a for ch in ';&|`$()<>\\\'"\r\n')
            for a in raw_args
        ):
            safe_args = ["--help"]
        else:
            safe_args = raw_args[:10]

        cfg = tool.get("config_json") or tool.get("config") or {}
        if isinstance(cfg, str):
            try:
                cfg = json.loads(cfg)
            except Exception:
                cfg = {}
        entrypoint = str(cfg.get("entrypoint") or "").strip()
        if not entrypoint:
            raise RuntimeError("No safe CLI entrypoint detected in repository; inspect README to run manually.")
        ep_path = (install_path / entrypoint).resolve()
        if not str(ep_path).startswith(str(install_path) + os.sep) or not ep_path.exists():
            raise RuntimeError(f"Detected entrypoint '{entrypoint}' does not exist inside isolated path.")

        if entrypoint.endswith((".js", ".mjs", ".cjs")) and shutil.which("node"):
            cmd = ["node", str(ep_path), *safe_args]
        elif entrypoint.endswith(".py"):
            venv_py = install_path / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
            py_exec = str(venv_py) if venv_py.exists() else sys.executable
            cmd = [py_exec, str(ep_path), *safe_args]
        else:
            raise RuntimeError(f"Unsupported runtime for entrypoint '{entrypoint}'; inspect source and run manually.")

        t0 = time.monotonic()
        proc = subprocess.run(cmd, cwd=str(install_path), capture_output=True, text=True, timeout=12, shell=False)
        duration_ms = int((time.monotonic() - t0) * 1000)
        self.db.log_audit("tool_launch", tool_id, f"exit={proc.returncode} args={' '.join(safe_args)}")
        return {
            "tool_id": tool_id,
            "command": " ".join(cmd),
            "exit_code": proc.returncode,
            "duration_ms": duration_ms,
            "stdout": (proc.stdout or "")[:8000],
            "stderr": (proc.stderr or "")[:4000],
        }

    def update_tool(self, tool_id: str) -> dict[str, Any]:
        tools = {t["id"]: t for t in self.db.list_installed_tools()}
        tool = tools.get(tool_id)
        if not tool:
            raise KeyError("Tool not found")
        install_path = Path(tool.get("install_path") or "")
        if install_path.exists() and (install_path / ".git").exists() and shutil.which("git"):
            subprocess.run(["git", "-C", str(install_path), "pull", "--ff-only"], check=True, timeout=45, shell=False)
        tool["status"] = "updated"
        cfg = tool.get("config_json") or tool.get("config") or {}
        tool["config"] = cfg if isinstance(cfg, dict) else {}
        self.db.upsert_installed_tool(tool)
        self.db.log_audit("tool_update", tool_id, "updated safely")
        return tool

    def remove_tool(self, tool_id: str) -> bool:
        tools = {t["id"]: t for t in self.db.list_installed_tools()}
        tool = tools.get(tool_id)
        if tool and tool.get("install_path"):
            p = Path(tool["install_path"]).resolve()
            if str(p).startswith(str(self.tools_dir.resolve()) + os.sep) and p.exists():
                shutil.rmtree(p, ignore_errors=True)
        removed = self.db.remove_installed_tool(tool_id)
        if removed:
            self.db.log_audit("tool_remove", tool_id, "removed")
        return removed
