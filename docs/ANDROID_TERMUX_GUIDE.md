# Android & Termux Integration Guide

## Overview

The Android edition of **Security Agent Polytechnic** (`android/`) is a native **Kotlin + Jetpack Compose** application designed specifically for mobile workflows. It does **not** embed the Tauri desktop shell or Python FastAPI server. Instead:

- **GitHub Discovery, Inspection, CISA KEV Intelligence, Compatibility Classification, and SQLite Library** run natively inside the Android app using HTTPS and Android SQLite + Android Keystore (`EncryptedSharedPreferences`).
- **Optional Local CLI Execution** integrates cleanly with **Termux** via Termux's documented `com.termux.RUN_COMMAND` service (`RunCommandService`).

## 1. Prerequisites & Separate Termux Installation

Security Agent Polytechnic never silently downloads or installs Termux and never bypasses Android OS package boundaries.

1. Install **Termux** separately from **F-Droid** or **official Termux GitHub Releases** (avoid deprecated Google Play builds).
2. Open Termux once and initialize core packages:
   ```bash
   pkg update -y && pkg upgrade -y
   pkg install -y git python nodejs
   ```
3. Enable external application command execution inside Termux:
   ```bash
   mkdir -p ~/.termux
   echo "allow-external-apps=true" >> ~/.termux/termux.properties
   termux-reload-settings
   ```
4. In Android **Settings -> Apps -> Security Agent Polytechnic -> Permissions**, allow **Run commands in Termux environment** (`com.termux.permission.RUN_COMMAND`), or tap **Request RUN_COMMAND** inside the app's **Termux** tab.

## 2. Security & Isolation Architecture

- **No Arbitrary Shell Input:** Users cannot execute raw shell strings from the GUI. All Termux actions are constructed from allowlisted tool IDs, validated `github.com/owner/repo` slugs, and sanitized CLI argument tokens.
- **Directory Separation:**
  - Android app database & audit logs stay in Android app-private storage (`security_agent_android.db`).
  - Optional GitHub tokens are encrypted via **Android Keystore (`EncryptedSharedPreferences`, AES-256-GCM)**, never plaintext files.
  - Termux tool clones and isolated environments (`.venv` / `node_modules`) are strictly confined to:
    `/data/data/com.termux/files/home/security-agent-tools/<owner__repo>`
- **Script Safety:** Repositories with `install.sh`, `setup.py`, `Makefile`, or npm `preinstall`/`postinstall` hooks are flagged before installation and never auto-executed. Node.js dependencies are installed with `--ignore-scripts`.

## 3. Seven-Class Compatibility Model

Every GitHub repository is classified before installation:

1. **Android Native Application** (`android_native`) — Native Android project (`AndroidManifest.xml` / Gradle); Termux not required.
2. **Termux-Compatible Python Application** (`termux_python`) — Python CLI using isolated `.venv`.
3. **Termux-Compatible Node.js Application** (`termux_node`) — Node.js CLI installed with `npm install --ignore-scripts --omit=dev`.
4. **Native Termux Package** (`native_termux_package`) — Available via `pkg install` or Termux Go/Rust toolchains.
5. **PRoot-Dependent Linux Application** (`proot_linux`) — Linux/Docker stacks requiring `proot-distro install ubuntu`.
6. **Desktop-Only Application** (`desktop_only`) — Electron, Tauri, PyQt, Tkinter, or Windows-only apps (blocked on Android).
7. **Unsupported Application** (`unsupported`) — iOS/macOS Apple SDKs, kernel/firmware targets, or unknown incompatible projects (blocked).

## 4. Building the Android APK

```bash
chmod +x scripts/build-android.sh
./scripts/build-android.sh
```

Or via GitHub Actions workflow `.github/workflows/build-android.yml` (outputs Debug & Release APKs under `android/app/build/outputs/apk/`).
