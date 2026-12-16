"""Android & Termux 7-class compatibility evaluation and controlled installation command adapter."""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from typing import Any


NATIVE_TERMUX_PKGS: dict[str, list[str]] = {
    "nmap": ["nmap"],
    "yara": ["yara"],
    "hydra": ["hydra"],
    "radare2": ["radare2"],
    "sqlmap": ["python", "git"],
    "sherlock": ["python", "git"],
    "theharvester": ["python", "git"],
    "gobuster": ["golang", "git"],
    "nuclei": ["golang", "git"],
    "subfinder": ["golang", "git"],
    "ffuf": ["golang", "git"],
}

PYTHON_DESKTOP_BLOCKERS = {"pyqt5", "pyqt6", "pyside2", "pyside6", "tkinter", "wxpython", "kivy", "pygtk"}
PYTHON_NATIVE_BUILD_PKGS = {"cryptography", "lxml", "numpy", "scipy", "pillow", "pydantic-core", "scapy"}
NODE_DESKTOP_BLOCKERS = {"electron", "electron-builder", "@tauri-apps/cli", "@tauri-apps/api", "puppeteer", "playwright"}
LINUX_PROOT_TOOLS = {"metasploit", "openvas", "greenbone", "wazuh", "suricata", "zeek", "misp", "thehive", "cortex", "burp", "zaproxy"}

ANDROID_CLASS_LABELS = {
    "android_native": "Android Native Application",
    "termux_python": "Termux-Compatible Python Application",
    "termux_node": "Termux-Compatible Node.js Application",
    "native_termux_package": "Native Termux Package",
    "proot_linux": "PRoot-Dependent Linux Application",
    "desktop_only": "Desktop-Only Application",
    "unsupported": "Unsupported Application",
}


@dataclass
class TermuxCompatibilityReport:
    compatibility: str  # compatible | compatible_with_deps | proot_required | unsupported
    android_classification: str  # android_native | termux_python | termux_node | native_termux_package | proot_linux | desktop_only | unsupported
    classification_label: str
    app_type: str
    termux_runtime_detected: bool
    root_required: bool
    recommended_pkg_commands: list[str] = field(default_factory=list)
    recommended_install_commands: list[str] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_termux_runtime() -> bool:
    prefix = os.environ.get("PREFIX", "")
    return "/com.termux" in prefix or os.path.exists("/data/data/com.termux/files/usr")


def evaluate_termux_compatibility(
    repo_name: str,
    language: str,
    files: list[str],
    manifests: dict[str, str] | None = None,
    readme_text: str = "",
    topics: list[str] | None = None,
) -> TermuxCompatibilityReport:
    """Classify a repository into the 7 Android/Termux compatibility classes and plan Termux commands."""
    manifests = manifests or {}
    topics_lower = {t.lower() for t in (topics or [])}
    files_lower = {f.lower() for f in files}
    name_lower = repo_name.lower()
    lang_lower = (language or "").lower()
    readme_lower = (readme_text or "").lower()
    req_text = (manifests.get("requirements.txt", "") + "\n" + manifests.get("pyproject.toml", "")).lower()
    pkg_json_text = manifests.get("package.json", "").lower()

    termux_detected = is_termux_runtime()
    blockers: list[str] = []

    # 1. Android Native Application (APK / Gradle / AndroidManifest)
    if (
        "androidmanifest.xml" in files_lower
        or ("build.gradle.kts" in files_lower and "settings.gradle.kts" in files_lower and ("android" in topics_lower or lang_lower in {"kotlin", "java"}))
        or ("build.gradle" in files_lower and "gradlew" in files_lower and lang_lower in {"kotlin", "java"})
    ):
        return TermuxCompatibilityReport(
            compatibility="compatible",
            android_classification="android_native",
            classification_label=ANDROID_CLASS_LABELS["android_native"],
            app_type="android_native",
            termux_runtime_detected=termux_detected,
            root_required=False,
            recommended_pkg_commands=[],
            recommended_install_commands=["Build APK with Android Gradle (:app:assembleRelease) or install signed release APK via Android package installer"],
            blockers=[],
            notes="Native Android project — runs directly on Android OS without requiring Termux.",
        )

    # 2. Unsupported OS / Hardware / Firmware-specific targets
    if lang_lower in {"swift", "objective-c", "assembly", "vhdl", "verilog"} or any(
        ext in files_lower for ext in {"package.swift", "podfile"}
    ) or "ios only" in readme_lower or "macos only" in readme_lower:
        return TermuxCompatibilityReport(
            compatibility="unsupported",
            android_classification="unsupported",
            classification_label=ANDROID_CLASS_LABELS["unsupported"],
            app_type="platform_incompatible",
            termux_runtime_detected=termux_detected,
            root_required=False,
            recommended_pkg_commands=[],
            recommended_install_commands=[],
            blockers=["Targets iOS/macOS Apple SDKs or bare-metal firmware unsupported on Android."],
            notes="Incompatible with Android and Termux.",
        )

    # 3. Desktop-Only Applications (Tauri, Electron, PyQt/Tkinter, Windows-only)
    if any(b in files_lower for b in {"tauri.conf.json", "electron-builder.yml"}) or any(
        b in pkg_json_text for b in NODE_DESKTOP_BLOCKERS
    ):
        blockers.append("Desktop GUI / browser-engine dependency (Electron, Tauri, or headless Chromium) is desktop-only.")
        return TermuxCompatibilityReport(
            compatibility="unsupported",
            android_classification="desktop_only",
            classification_label=ANDROID_CLASS_LABELS["desktop_only"],
            app_type="desktop_gui",
            termux_runtime_detected=termux_detected,
            root_required=False,
            recommended_pkg_commands=[],
            recommended_install_commands=[],
            blockers=blockers,
            notes="Desktop GUI frameworks require X11/Wayland/Windows/macOS desktop runtime; not suitable for Android.",
        )

    if any(b in req_text for b in PYTHON_DESKTOP_BLOCKERS) or any(
        k in readme_lower for k in ("windows only", ".exe installer", "wpf", "winforms")
    ) or lang_lower in {"c#", "powershell", "visual basic"}:
        blockers.append("Requires Windows runtime or desktop GUI toolkit (PyQt/Tkinter/Win32/.NET GUI).")
        return TermuxCompatibilityReport(
            compatibility="unsupported",
            android_classification="desktop_only",
            classification_label=ANDROID_CLASS_LABELS["desktop_only"],
            app_type="windows_only" if lang_lower in {"c#", "powershell"} else "desktop_gui",
            termux_runtime_detected=termux_detected,
            root_required=False,
            recommended_pkg_commands=[],
            recommended_install_commands=[],
            blockers=blockers,
            notes="Desktop-only application; incompatible with Android/Termux userland.",
        )

    # 4. Native Termux pkg candidates
    for key, pkgs in NATIVE_TERMUX_PKGS.items():
        if key in name_lower:
            pkg_cmds = ["pkg update -y", f"pkg install -y {' '.join(pkgs)}"]
            install_cmds: list[str] = []
            if "python" in pkgs:
                install_cmds = ["python -m venv .venv", ".venv/bin/pip install -r requirements.txt"]
            elif "golang" in pkgs:
                install_cmds = ["go build ."]
            return TermuxCompatibilityReport(
                compatibility="compatible",
                android_classification="native_termux_package",
                classification_label=ANDROID_CLASS_LABELS["native_termux_package"],
                app_type="native_pkg",
                termux_runtime_detected=termux_detected,
                root_required=key == "nmap" and "syn" in readme_lower,
                recommended_pkg_commands=pkg_cmds,
                recommended_install_commands=install_cmds,
                blockers=[],
                notes=f"Available in Termux repositories or builds cleanly with Termux pkg ({', '.join(pkgs)}).",
            )

    # 5. Heavy Linux/Docker security stacks requiring PRoot
    if any(k in name_lower or k in topics_lower for k in LINUX_PROOT_TOOLS) or (
        ("dockerfile" in files_lower or "docker-compose.yml" in files_lower)
        and "requirements.txt" not in files_lower
        and "package.json" not in files_lower
        and "go.mod" not in files_lower
    ):
        blockers.append("Requires full Linux userland, glibc, systemd, or Docker daemon (Docker cannot run natively on non-rooted Android).")
        return TermuxCompatibilityReport(
            compatibility="proot_required",
            android_classification="proot_linux",
            classification_label=ANDROID_CLASS_LABELS["proot_linux"],
            app_type="linux_container_or_service",
            termux_runtime_detected=termux_detected,
            root_required=False,
            recommended_pkg_commands=["pkg update -y", "pkg install -y proot-distro", "proot-distro install ubuntu"],
            recommended_install_commands=["proot-distro login ubuntu -- bash -c 'apt update && apt install -y git'"],
            blockers=blockers,
            notes="PRoot-dependent Linux application; run inside Termux PRoot Ubuntu distro.",
        )

    # 6. Termux-compatible Python application
    if "requirements.txt" in files_lower or "pyproject.toml" in files_lower or "setup.py" in files_lower or lang_lower == "python":
        needs_compiler = any(dep in req_text for dep in PYTHON_NATIVE_BUILD_PKGS)
        root_required = False
        if "scapy" in req_text or "raw socket" in readme_lower or "cap_net_raw" in readme_lower:
            root_required = True
            blockers.append("Raw packet capture/injection requires root (su) on Android devices.")
        if needs_compiler:
            pkg_cmds = ["pkg update -y", "pkg install -y python git clang libffi openssl libxml2 libxslt"]
            blockers.append("Contains Python packages with C/Rust extensions; Termux build headers (clang, openssl, libffi) are required.")
        else:
            pkg_cmds = ["pkg update -y", "pkg install -y python git"]

        install_cmds = (
            ["python -m venv .venv", ".venv/bin/pip install --upgrade pip", ".venv/bin/pip install -r requirements.txt"]
            if "requirements.txt" in files_lower
            else ["python -m venv .venv", ".venv/bin/pip install ."]
        )

        return TermuxCompatibilityReport(
            compatibility="compatible_with_deps" if (needs_compiler or root_required) else "compatible",
            android_classification="termux_python",
            classification_label=ANDROID_CLASS_LABELS["termux_python"],
            app_type="python_cli",
            termux_runtime_detected=termux_detected,
            root_required=root_required,
            recommended_pkg_commands=pkg_cmds,
            recommended_install_commands=install_cmds,
            blockers=blockers,
            notes="Runs in isolated Python venv inside Termux." if not root_required else "Installs in Termux venv, but active packet capture needs root.",
        )

    # 7. Termux-compatible Node.js application
    if "package.json" in files_lower or lang_lower in {"javascript", "typescript"}:
        has_native_gyp = "node-gyp" in pkg_json_text or "sqlite3" in pkg_json_text or "better-sqlite3" in pkg_json_text
        pkg_cmds = ["pkg update -y", "pkg install -y nodejs git" + (" python clang make" if has_native_gyp else "")]
        if has_native_gyp:
            blockers.append("Uses native Node.js C++ addons (node-gyp/sqlite3) requiring clang/python in Termux.")
        return TermuxCompatibilityReport(
            compatibility="compatible_with_deps" if has_native_gyp else "compatible",
            android_classification="termux_node",
            classification_label=ANDROID_CLASS_LABELS["termux_node"],
            app_type="nodejs_cli",
            termux_runtime_detected=termux_detected,
            root_required=False,
            recommended_pkg_commands=pkg_cmds,
            recommended_install_commands=["npm install --ignore-scripts --omit=dev"],
            blockers=blockers,
            notes="Compatible with Termux Node.js runtime using --ignore-scripts isolation.",
        )

    # 8. Go / Rust CLIs -> Termux native pkg build toolchain
    if "go.mod" in files_lower or lang_lower == "go":
        return TermuxCompatibilityReport(
            compatibility="compatible_with_deps",
            android_classification="native_termux_package",
            classification_label=ANDROID_CLASS_LABELS["native_termux_package"],
            app_type="go_cli",
            termux_runtime_detected=termux_detected,
            root_required=False,
            recommended_pkg_commands=["pkg update -y", "pkg install -y golang git"],
            recommended_install_commands=["go build ./..."],
            blockers=[],
            notes="Can be compiled natively for Android ARM64/ARMv7 via Termux golang package.",
        )

    if "cargo.toml" in files_lower or lang_lower == "rust":
        return TermuxCompatibilityReport(
            compatibility="compatible_with_deps",
            android_classification="native_termux_package",
            classification_label=ANDROID_CLASS_LABELS["native_termux_package"],
            app_type="rust_cli",
            termux_runtime_detected=termux_detected,
            root_required=False,
            recommended_pkg_commands=["pkg update -y", "pkg install -y rust git clang"],
            recommended_install_commands=["cargo build --release"],
            blockers=["Rust compilation on mobile hardware can be memory-intensive."],
            notes="Supported via Termux rust toolchain.",
        )

    if "makefile" in files_lower or "install.sh" in files_lower or lang_lower in {"shell", "c", "c++"}:
        return TermuxCompatibilityReport(
            compatibility="proot_required",
            android_classification="proot_linux",
            classification_label=ANDROID_CLASS_LABELS["proot_linux"],
            app_type="linux_container_or_service",
            termux_runtime_detected=termux_detected,
            root_required=False,
            recommended_pkg_commands=["pkg update -y", "pkg install -y proot-distro"],
            recommended_install_commands=["proot-distro install ubuntu"],
            blockers=["Uses standard Linux shell/Makefile paths (/usr/local, apt, FHS) that often differ from Termux $PREFIX."],
            notes="Inspect install scripts carefully; PRoot Ubuntu recommended for standard FHS Linux paths.",
        )

    return TermuxCompatibilityReport(
        compatibility="unsupported",
        android_classification="unsupported",
        classification_label=ANDROID_CLASS_LABELS["unsupported"],
        app_type="unknown",
        termux_runtime_detected=termux_detected,
        root_required=False,
        recommended_pkg_commands=[],
        recommended_install_commands=[],
        blockers=["No Android, Python, Node.js, or Termux-compatible build manifest detected."],
        notes="Manual review required; unsupported for automated Android/Termux installation.",
    )
