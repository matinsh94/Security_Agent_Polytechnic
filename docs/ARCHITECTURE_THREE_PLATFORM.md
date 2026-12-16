# Three-Platform Architecture: Windows, Linux, and Android

**Security Agent Polytechnic** targets three independent platforms sharing one unified GitHub Security Tool Store specification, compatibility classifier, and security policy.

## Platform Matrix

| Platform | UI Stack | Execution Runtime | Packaging Deliverables | Build Entrypoint |
|----------|----------|-------------------|------------------------|------------------|
| **Windows 10/11** | Tauri 2 + React 19 + TS | Local Python 3.11+ FastAPI sidecar + SQLite WAL/FTS5 | `.exe` (NSIS), `.msi` | `scripts/build-desktop.ps1` / `.github/workflows/build-windows.yml` |
| **Linux (Ubuntu/Debian)** | Tauri 2 + React 19 + TS | Local Python 3.11+ FastAPI sidecar + SQLite WAL/FTS5 | `.deb`, `.AppImage` | `scripts/build-desktop.sh` / `.github/workflows/build-linux.yml` |
| **Android 8.0+ (API 26–35)** | Native Kotlin + Jetpack Compose (Material 3) | Android HTTPS REST + Keystore + SQLite + optional Termux `RUN_COMMAND` | `.apk` + Gradle project (`android/`) | `scripts/build-android.sh` / `.github/workflows/build-android.yml` |

## Unified Conceptual Components

1. **GitHub Repository Discovery & Direct URL Inspection:**
   - Normalized `https://github.com/owner/repo` parsing (strict host allowlist, `.git`, `/tree`, `/blob` normalization).
   - Rate-limit-aware GitHub REST API client (`X-RateLimit-Remaining`, `403`/`429` handling).
2. **Manifest, README & Script Security Audit:**
   - Pre-install inspection of root files, `README.md`, `requirements.txt`, `pyproject.toml`, `package.json`, `Cargo.toml`, `go.mod`, `Dockerfile`, and setup scripts (`install.sh`, `setup.py`, `Makefile`, npm lifecycle scripts).
3. **Cross-Platform Compatibility Policy:**
   - Python (`backend/scripts/adapters/termux.py`), TypeScript (`src/termuxAdapter.ts`), and Kotlin (`CompatibilityClassifier.kt`) implement the identical 7-class compatibility taxonomy.
4. **Confirmation-Gated Isolated Installation & Lifecycle:**
   - Explicit user confirmation required before cloning or installing dependencies.
   - Isolated virtual environments (`.venv`) or `npm install --ignore-scripts`.
   - Graphical library controls for **Launch**, **Update**, and **Uninstall** with audit logging.
