"""Central registry for all 11 cross-platform security tool adapters."""
from __future__ import annotations

import subprocess
from typing import Any

from scripts.adapters.base import AdapterMetadata, CLIToolAdapter, ServiceAPIAdapter, ToolAdapter


class NmapAdapter(CLIToolAdapter):
    def __init__(self) -> None:
        super().__init__(
            metadata=AdapterMetadata(
                id="nmap",
                name="Nmap",
                domain="network_security",
                execution_mode="native_cli",
                requires_authorization=True,
                required_permissions="standard_user (TCP -sT) / admin or CAP_NET_RAW (SYN -sS)",
                dependencies=["npcap (Windows)", "libpcap (Linux)"],
                supported_os=["windows", "linux"],
                install_hints={
                    "windows": "winget install Insecure.Nmap",
                    "linux": "sudo apt update && sudo apt install -y nmap",
                },
                description="Network discovery, port scanning, and service version detection.",
            ),
            binary_names=["nmap", "nmap.exe"],
            version_args=["--version"],
            docker_image="instrumentisto/nmap",
        )

    def _run_safe(self, target: str, options: dict[str, Any]) -> dict[str, Any]:
        bin_path = self._find_binary()
        if not bin_path:
            raise RuntimeError("nmap binary not found")
        profile = str(options.get("profile", "quick"))
        args = [bin_path, "-sT", "-Pn", "-T3", "--top-ports", "100" if profile == "quick" else "1000", "-oX", "-", target]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=60, shell=False)
        return {
            "tool": "nmap",
            "target": target,
            "returncode": proc.returncode,
            "xml_output": proc.stdout,
            "stderr": proc.stderr,
        }


def build_tool_registry() -> dict[str, ToolAdapter]:
    adapters: list[ToolAdapter] = [
        NmapAdapter(),
        CLIToolAdapter(
            AdapterMetadata(
                id="yara",
                name="YARA",
                domain="malware_analysis",
                execution_mode="native_cli",
                requires_authorization=False,
                required_permissions="standard_user",
                dependencies=["libyara"],
                supported_os=["windows", "linux"],
                install_hints={
                    "windows": "winget install VirusTotal.YARA",
                    "linux": "sudo apt update && sudo apt install -y yara",
                },
                description="Pattern matching engine for malware identification and digital forensics.",
            ),
            binary_names=["yara", "yara64.exe", "yara32.exe"],
            version_args=["--version"],
        ),
        CLIToolAdapter(
            AdapterMetadata(
                id="owasp-zap",
                name="OWASP ZAP",
                domain="web_security",
                execution_mode="docker",
                requires_authorization=True,
                required_permissions="standard_user (Docker or JVM 17+)",
                dependencies=["Java 17+ or Docker"],
                supported_os=["windows", "linux"],
                install_hints={
                    "windows": "winget install ZAP.ZAP",
                    "linux": "docker pull ghcr.io/zaproxy/zaproxy:stable",
                },
                description="Web application dynamic security scanner (DAST).",
            ),
            binary_names=["zap.sh", "zap.bat", "zaproxy"],
            version_args=["-version"],
            docker_image="ghcr.io/zaproxy/zaproxy:stable",
        ),
        CLIToolAdapter(
            AdapterMetadata(
                id="metasploit",
                name="Metasploit Framework",
                domain="penetration_testing",
                execution_mode="rpc",
                requires_authorization=True,
                required_permissions="standard_user / admin for raw sockets",
                dependencies=["Ruby", "PostgreSQL", "msfrpcd"],
                supported_os=["windows", "linux"],
                install_hints={
                    "windows": "Install Metasploit or run via WSL2 / Docker (metasploitframework/metasploit-framework)",
                    "linux": "docker pull metasploitframework/metasploit-framework",
                },
                description="Authorized penetration testing and exploit verification framework via msfrpcd.",
            ),
            binary_names=["msfconsole", "msfrpcd"],
            version_args=["--version"],
            docker_image="metasploitframework/metasploit-framework",
        ),
        ServiceAPIAdapter(
            AdapterMetadata(
                id="openvas",
                name="Greenbone / OpenVAS",
                domain="vulnerability_management",
                execution_mode="docker",
                requires_authorization=True,
                required_permissions="docker_group",
                dependencies=["Docker Compose", "Greenbone Community Containers", "python-gvm"],
                supported_os=["linux", "windows (Docker/WSL2)"],
                install_hints={
                    "linux": "Deploy Greenbone Community Edition via Docker Compose and connect GMP socket/TCP",
                    "windows": "Run Greenbone Community Containers via Docker Desktop (WSL2 backend)",
                },
                description="Full-featured vulnerability scanner via GMP XML protocol.",
            ),
            env_url_key="OPENVAS_GMP_HOST",
            docker_image="greenbone/gvmd",
        ),
        ServiceAPIAdapter(
            AdapterMetadata(
                id="wazuh",
                name="Wazuh SIEM / XDR",
                domain="security_monitoring",
                execution_mode="rest_api",
                requires_authorization=False,
                required_permissions="API credentials",
                dependencies=["Wazuh Manager & Indexer"],
                supported_os=["linux (server)", "windows (agent/remote API)"],
                install_hints={
                    "linux": "Set WAZUH_API_URL or deploy Wazuh Docker stack",
                    "windows": "Connect to remote Wazuh Manager API via HTTPS",
                },
                description="Endpoint detection, log analysis, and compliance monitoring.",
            ),
            env_url_key="WAZUH_API_URL",
            docker_image="wazuh/wazuh-manager",
        ),
        CLIToolAdapter(
            AdapterMetadata(
                id="suricata",
                name="Suricata IDS/IPS",
                domain="network_security",
                execution_mode="native_cli",
                requires_authorization=True,
                required_permissions="CAP_NET_RAW / Admin for live capture; user for PCAP/EVE logs",
                dependencies=["libpcap", "ET Open rules"],
                supported_os=["linux", "windows (WSL2/Docker recommended)"],
                install_hints={
                    "linux": "sudo apt update && sudo apt install -y suricata",
                    "windows": "Run inside WSL2 Ubuntu or Docker (jasonish/suricata)",
                },
                description="High-performance network IDS, IPS, and NSM engine producing EVE JSON.",
            ),
            binary_names=["suricata", "suricata.exe"],
            version_args=["-V"],
            docker_image="jasonish/suricata",
        ),
        CLIToolAdapter(
            AdapterMetadata(
                id="zeek",
                name="Zeek Network Monitor",
                domain="network_security",
                execution_mode="native_cli",
                requires_authorization=True,
                required_permissions="CAP_NET_RAW for live capture; user for PCAP",
                dependencies=["libpcap", "C++ runtime"],
                supported_os=["linux", "windows (WSL2/Docker)"],
                install_hints={
                    "linux": "Install Zeek via OBS Debian/Ubuntu repository or Docker (zeek/zeek)",
                    "windows": "Run inside WSL2 Ubuntu or Docker (zeek/zeek)",
                },
                description="Passive network traffic analyzer producing structured protocol logs.",
            ),
            binary_names=["zeek"],
            version_args=["--version"],
            docker_image="zeek/zeek",
        ),
        ServiceAPIAdapter(
            AdapterMetadata(
                id="misp",
                name="MISP Threat Sharing",
                domain="threat_intelligence",
                execution_mode="rest_api",
                requires_authorization=False,
                required_permissions="MISP API key",
                dependencies=["MISP server / Docker", "pymisp"],
                supported_os=["linux (server)", "windows (remote API/Docker)"],
                install_hints={"linux": "Set MISP_URL and MISP_API_KEY", "windows": "Set MISP_URL and MISP_API_KEY"},
                description="Open-source threat intelligence sharing platform integration.",
            ),
            env_url_key="MISP_URL",
            docker_image="ghcr.io/misp/misp-docker/misp-core",
        ),
        ServiceAPIAdapter(
            AdapterMetadata(
                id="thehive",
                name="TheHive Incident Response",
                domain="incident_response",
                execution_mode="rest_api",
                requires_authorization=False,
                required_permissions="TheHive API key",
                dependencies=["TheHive server / Docker"],
                supported_os=["linux (server)", "windows (remote API/Docker)"],
                install_hints={"linux": "Set THEHIVE_URL", "windows": "Set THEHIVE_URL"},
                description="Scalable incident response & case management platform.",
            ),
            env_url_key="THEHIVE_URL",
            docker_image="strangebee/thehive",
        ),
        ServiceAPIAdapter(
            AdapterMetadata(
                id="cortex",
                name="Cortex Observable Analyzer",
                domain="malware_analysis",
                execution_mode="rest_api",
                requires_authorization=False,
                required_permissions="Cortex API key",
                dependencies=["Cortex server / Docker"],
                supported_os=["linux (server)", "windows (remote API/Docker)"],
                install_hints={"linux": "Set CORTEX_URL", "windows": "Set CORTEX_URL"},
                description="Observable analysis and active response engine.",
            ),
            env_url_key="CORTEX_URL",
            docker_image="thehiveproject/cortex",
        ),
    ]
    return {a.metadata.id: a for a in adapters}
