"""OS-aware Universal Security Tool Adapter Framework."""
from __future__ import annotations

import platform
import re
import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any


SAFE_TARGET_RE = re.compile(r"^[a-zA-Z0-9._:/-]+$")


@dataclass
class AdapterMetadata:
    id: str
    name: str
    domain: str
    execution_mode: str  # native_cli | docker | wsl2 | rest_api | rpc | python_pkg
    requires_authorization: bool
    required_permissions: str
    dependencies: list[str]
    supported_os: list[str]
    install_hints: dict[str, str]
    description: str


@dataclass
class AdapterStatus:
    id: str
    name: str
    domain: str
    host_os: str
    available: bool
    execution_mode: str
    version: str | None = None
    install_method: str = ""
    requires_authorization: bool = False
    required_permissions: str = "standard_user"
    dependencies: list[str] = field(default_factory=list)
    supported_os: list[str] = field(default_factory=list)
    install_hint: str = ""
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ToolAdapter(ABC):
    metadata: AdapterMetadata

    @staticmethod
    def host_os() -> str:
        sys_name = platform.system().lower()
        if "windows" in sys_name:
            return "windows"
        if "linux" in sys_name:
            return "linux"
        return sys_name

    @staticmethod
    def has_docker() -> bool:
        return shutil.which("docker") is not None

    @staticmethod
    def has_wsl() -> bool:
        return platform.system().lower() == "windows" and shutil.which("wsl") is not None

    @staticmethod
    def validate_target(target: str) -> str:
        cleaned = (target or "").strip()
        if not cleaned or len(cleaned) > 256 or not SAFE_TARGET_RE.match(cleaned):
            raise ValueError("Invalid target format; only hostname, IP, CIDR, or URL path characters allowed.")
        return cleaned

    @abstractmethod
    def detect(self) -> AdapterStatus:
        """Inspect host OS, binary/container/API availability, and version."""

    def execute(self, target: str, options: dict[str, Any] | None = None, authorized: bool = False) -> dict[str, Any]:
        if self.metadata.requires_authorization and not authorized:
            raise PermissionError(
                f"Tool '{self.metadata.name}' requires explicit user authorization before execution."
            )
        status = self.detect()
        if not status.available:
            raise RuntimeError(f"Tool '{self.metadata.name}' is not installed or configured on {status.host_os}: {status.reason}")
        return self._run_safe(target=self.validate_target(target), options=options or {})

    def _run_safe(self, target: str, options: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError("Execution adapter requires explicit tool-specific runner configuration.")


class CLIToolAdapter(ToolAdapter):
    def __init__(self, metadata: AdapterMetadata, binary_names: list[str], version_args: list[str], docker_image: str | None = None) -> None:
        self.metadata = metadata
        self.binary_names = binary_names
        self.version_args = version_args
        self.docker_image = docker_image

    def _find_binary(self) -> str | None:
        for name in self.binary_names:
            found = shutil.which(name)
            if found:
                return found
        return None

    def detect(self) -> AdapterStatus:
        os_name = self.host_os()
        bin_path = self._find_binary()
        version: str | None = None
        available = bin_path is not None
        mode = self.metadata.execution_mode
        reason = ""

        if bin_path:
            try:
                proc = subprocess.run(
                    [bin_path, *self.version_args],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    shell=False,
                )
                first_line = (proc.stdout or proc.stderr or "").strip().splitlines()
                version = first_line[0][:120] if first_line else "detected"
            except Exception:
                version = "detected"
        elif self.docker_image and self.has_docker():
            mode = "docker"
            reason = f"Native binary missing; Docker available for {self.docker_image}"
        elif os_name == "windows" and self.has_wsl():
            mode = "wsl2"
            reason = "Native binary missing; WSL2 bridge available"
        else:
            reason = f"'{self.binary_names[0]}' not found in PATH"

        return AdapterStatus(
            id=self.metadata.id,
            name=self.metadata.name,
            domain=self.metadata.domain,
            host_os=os_name,
            available=available,
            execution_mode=mode,
            version=version,
            install_method="native_package" if available else ("docker" if self.docker_image else "native_package"),
            requires_authorization=self.metadata.requires_authorization,
            required_permissions=self.metadata.required_permissions,
            dependencies=self.metadata.dependencies,
            supported_os=self.metadata.supported_os,
            install_hint=self.metadata.install_hints.get(os_name, self.metadata.install_hints.get("linux", "")),
            reason=reason,
        )


class ServiceAPIAdapter(ToolAdapter):
    def __init__(self, metadata: AdapterMetadata, env_url_key: str, docker_image: str) -> None:
        self.metadata = metadata
        self.env_url_key = env_url_key
        self.docker_image = docker_image

    def detect(self) -> AdapterStatus:
        import os

        os_name = self.host_os()
        configured_url = os.getenv(self.env_url_key, "").strip()
        available = bool(configured_url)
        reason = (
            f"Configured endpoint ({self.env_url_key})"
            if available
            else f"Set {self.env_url_key} or deploy {self.docker_image} via Docker"
        )
        return AdapterStatus(
            id=self.metadata.id,
            name=self.metadata.name,
            domain=self.metadata.domain,
            host_os=os_name,
            available=available,
            execution_mode="rest_api" if available else "docker",
            version="configured" if available else None,
            install_method="docker_or_remote",
            requires_authorization=self.metadata.requires_authorization,
            required_permissions=self.metadata.required_permissions,
            dependencies=self.metadata.dependencies,
            supported_os=self.metadata.supported_os,
            install_hint=self.metadata.install_hints.get(os_name, self.metadata.install_hints.get("docker", "")),
            reason=reason,
        )
