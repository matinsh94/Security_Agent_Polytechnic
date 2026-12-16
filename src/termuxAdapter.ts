import fs from "node:fs";

export type AndroidClassification =
  | "android_native"
  | "termux_python"
  | "termux_node"
  | "native_termux_package"
  | "proot_linux"
  | "desktop_only"
  | "unsupported";

export interface TermuxCompatibilityReport {
  compatibility: "compatible" | "compatible_with_deps" | "proot_required" | "unsupported";
  android_classification: AndroidClassification;
  classification_label: string;
  app_type: string;
  termux_runtime_detected: boolean;
  root_required: boolean;
  recommended_pkg_commands: string[];
  recommended_install_commands: string[];
  blockers: string[];
  notes: string;
}

const ANDROID_CLASS_LABELS: Record<AndroidClassification, string> = {
  android_native: "Android Native Application",
  termux_python: "Termux-Compatible Python Application",
  termux_node: "Termux-Compatible Node.js Application",
  native_termux_package: "Native Termux Package",
  proot_linux: "PRoot-Dependent Linux Application",
  desktop_only: "Desktop-Only Application",
  unsupported: "Unsupported Application",
};

const NATIVE_TERMUX_PKGS: Record<string, string[]> = {
  nmap: ["nmap"],
  yara: ["yara"],
  hydra: ["hydra"],
  radare2: ["radare2"],
  sqlmap: ["python", "git"],
  sherlock: ["python", "git"],
  theharvester: ["python", "git"],
  gobuster: ["golang", "git"],
  nuclei: ["golang", "git"],
  subfinder: ["golang", "git"],
  ffuf: ["golang", "git"],
};

const PYTHON_DESKTOP_BLOCKERS = ["pyqt5", "pyqt6", "pyside2", "pyside6", "tkinter", "wxpython", "kivy", "pygtk"];
const PYTHON_NATIVE_BUILD_PKGS = ["cryptography", "lxml", "numpy", "scipy", "pillow", "pydantic-core", "scapy"];
const NODE_DESKTOP_BLOCKERS = ["electron", "electron-builder", "@tauri-apps/cli", "@tauri-apps/api", "puppeteer", "playwright"];
const LINUX_PROOT_TOOLS = ["metasploit", "openvas", "greenbone", "wazuh", "suricata", "zeek", "misp", "thehive", "cortex", "burp", "zaproxy"];

export function isTermuxRuntime(): boolean {
  const prefix = process.env.PREFIX || "";
  return prefix.includes("/com.termux") || fs.existsSync("/data/data/com.termux/files/usr");
}

export function evaluateTermuxCompatibility(params: {
  repoName: string;
  language: string;
  files: string[];
  manifests?: Record<string, string>;
  readmeText?: string;
  topics?: string[];
}): TermuxCompatibilityReport {
  const manifests = params.manifests || {};
  const filesLower = new Set(params.files.map((f) => f.toLowerCase()));
  const topicsLower = new Set((params.topics || []).map((t) => t.toLowerCase()));
  const nameLower = params.repoName.toLowerCase();
  const langLower = (params.language || "").toLowerCase();
  const readmeLower = (params.readmeText || "").toLowerCase();
  const reqText = `${manifests["requirements.txt"] || ""}\n${manifests["pyproject.toml"] || ""}`.toLowerCase();
  const pkgJsonText = (manifests["package.json"] || "").toLowerCase();
  const termuxDetected = isTermuxRuntime();

  if (
    filesLower.has("androidmanifest.xml") ||
    (filesLower.has("build.gradle.kts") && filesLower.has("settings.gradle.kts") && (topicsLower.has("android") || ["kotlin", "java"].includes(langLower))) ||
    (filesLower.has("build.gradle") && filesLower.has("gradlew") && ["kotlin", "java"].includes(langLower))
  ) {
    return {
      compatibility: "compatible",
      android_classification: "android_native",
      classification_label: ANDROID_CLASS_LABELS.android_native,
      app_type: "android_native",
      termux_runtime_detected: termuxDetected,
      root_required: false,
      recommended_pkg_commands: [],
      recommended_install_commands: ["Build APK with Android Gradle (:app:assembleRelease) or install signed release APK via Android package installer"],
      blockers: [],
      notes: "Native Android project — runs directly on Android OS without requiring Termux.",
    };
  }

  if (
    ["swift", "objective-c", "assembly", "vhdl", "verilog"].includes(langLower) ||
    filesLower.has("package.swift") ||
    filesLower.has("podfile") ||
    readmeLower.includes("ios only") ||
    readmeLower.includes("macos only")
  ) {
    return {
      compatibility: "unsupported",
      android_classification: "unsupported",
      classification_label: ANDROID_CLASS_LABELS.unsupported,
      app_type: "platform_incompatible",
      termux_runtime_detected: termuxDetected,
      root_required: false,
      recommended_pkg_commands: [],
      recommended_install_commands: [],
      blockers: ["Targets iOS/macOS Apple SDKs or bare-metal firmware unsupported on Android."],
      notes: "Incompatible with Android and Termux.",
    };
  }

  if (
    filesLower.has("tauri.conf.json") ||
    filesLower.has("electron-builder.yml") ||
    NODE_DESKTOP_BLOCKERS.some((b) => pkgJsonText.includes(b))
  ) {
    return {
      compatibility: "unsupported",
      android_classification: "desktop_only",
      classification_label: ANDROID_CLASS_LABELS.desktop_only,
      app_type: "desktop_gui",
      termux_runtime_detected: termuxDetected,
      root_required: false,
      recommended_pkg_commands: [],
      recommended_install_commands: [],
      blockers: ["Desktop GUI / browser-engine dependency (Electron, Tauri, or Chromium) is desktop-only."],
      notes: "Desktop GUI frameworks require X11/Wayland/Windows/macOS desktop runtime; not suitable for Android.",
    };
  }

  if (
    PYTHON_DESKTOP_BLOCKERS.some((b) => reqText.includes(b)) ||
    ["c#", "powershell", "visual basic"].includes(langLower) ||
    readmeLower.includes("windows only") ||
    readmeLower.includes(".exe installer")
  ) {
    return {
      compatibility: "unsupported",
      android_classification: "desktop_only",
      classification_label: ANDROID_CLASS_LABELS.desktop_only,
      app_type: ["c#", "powershell"].includes(langLower) ? "windows_only" : "desktop_gui",
      termux_runtime_detected: termuxDetected,
      root_required: false,
      recommended_pkg_commands: [],
      recommended_install_commands: [],
      blockers: ["Requires Windows runtime or desktop GUI toolkit (PyQt/Tkinter/Win32)."],
      notes: "Desktop-only application; incompatible with Android/Termux userland.",
    };
  }

  for (const [key, pkgs] of Object.entries(NATIVE_TERMUX_PKGS)) {
    if (nameLower.includes(key)) {
      const installCmds = pkgs.includes("python")
        ? ["python -m venv .venv", ".venv/bin/pip install -r requirements.txt"]
        : pkgs.includes("golang")
        ? ["go build ."]
        : [];
      return {
        compatibility: "compatible",
        android_classification: "native_termux_package",
        classification_label: ANDROID_CLASS_LABELS.native_termux_package,
        app_type: "native_pkg",
        termux_runtime_detected: termuxDetected,
        root_required: key === "nmap" && readmeLower.includes("syn"),
        recommended_pkg_commands: ["pkg update -y", `pkg install -y ${pkgs.join(" ")}`],
        recommended_install_commands: installCmds,
        blockers: [],
        notes: `Available in Termux repositories or builds cleanly with Termux pkg (${pkgs.join(", ")}).`,
      };
    }
  }

  if (
    LINUX_PROOT_TOOLS.some((k) => nameLower.includes(k) || topicsLower.has(k)) ||
    ((filesLower.has("dockerfile") || filesLower.has("docker-compose.yml")) &&
      !filesLower.has("requirements.txt") &&
      !filesLower.has("package.json") &&
      !filesLower.has("go.mod"))
  ) {
    return {
      compatibility: "proot_required",
      android_classification: "proot_linux",
      classification_label: ANDROID_CLASS_LABELS.proot_linux,
      app_type: "linux_container_or_service",
      termux_runtime_detected: termuxDetected,
      root_required: false,
      recommended_pkg_commands: ["pkg update -y", "pkg install -y proot-distro", "proot-distro install ubuntu"],
      recommended_install_commands: ["proot-distro login ubuntu -- bash -c 'apt update && apt install -y git'"],
      blockers: ["Requires full Linux userland, glibc, systemd, or Docker daemon (Docker cannot run natively on non-rooted Android)."],
      notes: "PRoot-dependent Linux application; run inside Termux PRoot Ubuntu distro.",
    };
  }

  if (
    filesLower.has("requirements.txt") ||
    filesLower.has("pyproject.toml") ||
    filesLower.has("setup.py") ||
    langLower === "python"
  ) {
    const blockers: string[] = [];
    const needsCompiler = PYTHON_NATIVE_BUILD_PKGS.some((d) => reqText.includes(d));
    const rootReq = reqText.includes("scapy") || readmeLower.includes("raw socket") || readmeLower.includes("cap_net_raw");
    if (rootReq) blockers.push("Raw packet capture/injection requires root (su) on Android devices.");
    if (needsCompiler) {
      blockers.push("Contains Python packages with C/Rust extensions; Termux build headers (clang, openssl, libffi) are required.");
    }
    const pkgCmds = needsCompiler
      ? ["pkg update -y", "pkg install -y python git clang libffi openssl libxml2 libxslt"]
      : ["pkg update -y", "pkg install -y python git"];
    const installCmds = filesLower.has("requirements.txt")
      ? ["python -m venv .venv", ".venv/bin/pip install --upgrade pip", ".venv/bin/pip install -r requirements.txt"]
      : ["python -m venv .venv", ".venv/bin/pip install ."];

    return {
      compatibility: needsCompiler || rootReq ? "compatible_with_deps" : "compatible",
      android_classification: "termux_python",
      classification_label: ANDROID_CLASS_LABELS.termux_python,
      app_type: "python_cli",
      termux_runtime_detected: termuxDetected,
      root_required: rootReq,
      recommended_pkg_commands: pkgCmds,
      recommended_install_commands: installCmds,
      blockers,
      notes: rootReq
        ? "Installs in Termux venv, but active packet capture needs root."
        : "Runs in isolated Python venv inside Termux.",
    };
  }

  if (filesLower.has("package.json") || ["javascript", "typescript"].includes(langLower)) {
    const hasNativeGyp = pkgJsonText.includes("node-gyp") || pkgJsonText.includes("sqlite3") || pkgJsonText.includes("better-sqlite3");
    return {
      compatibility: hasNativeGyp ? "compatible_with_deps" : "compatible",
      android_classification: "termux_node",
      classification_label: ANDROID_CLASS_LABELS.termux_node,
      app_type: "nodejs_cli",
      termux_runtime_detected: termuxDetected,
      root_required: false,
      recommended_pkg_commands: ["pkg update -y", `pkg install -y nodejs git${hasNativeGyp ? " python clang make" : ""}`],
      recommended_install_commands: ["npm install --ignore-scripts --omit=dev"],
      blockers: hasNativeGyp ? ["Uses native Node.js C++ addons (node-gyp/sqlite3) requiring clang/python in Termux."] : [],
      notes: "Compatible with Termux Node.js runtime using --ignore-scripts isolation.",
    };
  }

  if (filesLower.has("go.mod") || langLower === "go") {
    return {
      compatibility: "compatible_with_deps",
      android_classification: "native_termux_package",
      classification_label: ANDROID_CLASS_LABELS.native_termux_package,
      app_type: "go_cli",
      termux_runtime_detected: termuxDetected,
      root_required: false,
      recommended_pkg_commands: ["pkg update -y", "pkg install -y golang git"],
      recommended_install_commands: ["go build ./..."],
      blockers: [],
      notes: "Can be compiled natively for Android ARM64/ARMv7 via Termux golang package.",
    };
  }

  if (filesLower.has("cargo.toml") || langLower === "rust") {
    return {
      compatibility: "compatible_with_deps",
      android_classification: "native_termux_package",
      classification_label: ANDROID_CLASS_LABELS.native_termux_package,
      app_type: "rust_cli",
      termux_runtime_detected: termuxDetected,
      root_required: false,
      recommended_pkg_commands: ["pkg update -y", "pkg install -y rust git clang"],
      recommended_install_commands: ["cargo build --release"],
      blockers: ["Rust compilation on mobile hardware can be memory-intensive."],
      notes: "Supported via Termux rust toolchain.",
    };
  }

  if (filesLower.has("makefile") || filesLower.has("install.sh") || ["shell", "c", "c++"].includes(langLower)) {
    return {
      compatibility: "proot_required",
      android_classification: "proot_linux",
      classification_label: ANDROID_CLASS_LABELS.proot_linux,
      app_type: "linux_container_or_service",
      termux_runtime_detected: termuxDetected,
      root_required: false,
      recommended_pkg_commands: ["pkg update -y", "pkg install -y proot-distro"],
      recommended_install_commands: ["proot-distro install ubuntu"],
      blockers: ["Uses standard Linux shell/Makefile paths (/usr/local, apt, FHS) that often differ from Termux $PREFIX."],
      notes: "PRoot-dependent Linux application; inspect install scripts carefully before executing inside Ubuntu PRoot.",
    };
  }

  return {
    compatibility: "unsupported",
    android_classification: "unsupported",
    classification_label: ANDROID_CLASS_LABELS.unsupported,
    app_type: "unknown",
    termux_runtime_detected: termuxDetected,
    root_required: false,
    recommended_pkg_commands: [],
    recommended_install_commands: [],
    blockers: ["No Android, Python, Node.js, or Termux-compatible build manifest detected."],
    notes: "Manual review required; unsupported for automated Android/Termux installation.",
  };
}
