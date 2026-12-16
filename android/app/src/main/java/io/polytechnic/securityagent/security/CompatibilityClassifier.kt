package io.polytechnic.securityagent.security

import io.polytechnic.securityagent.model.AndroidCompatibilityClass
import io.polytechnic.securityagent.model.TermuxCompatibilityReport
import io.polytechnic.securityagent.model.UntrustedScriptAudit
import org.json.JSONObject

object CompatibilityClassifier {
    private val NATIVE_TERMUX_PKGS = mapOf(
        "nmap" to listOf("nmap"),
        "yara" to listOf("yara"),
        "hydra" to listOf("hydra"),
        "radare2" to listOf("radare2"),
        "sqlmap" to listOf("python", "git"),
        "sherlock" to listOf("python", "git"),
        "theharvester" to listOf("python", "git"),
        "gobuster" to listOf("golang", "git"),
        "nuclei" to listOf("golang", "git"),
        "subfinder" to listOf("golang", "git"),
        "ffuf" to listOf("golang", "git")
    )

    private val PYTHON_DESKTOP_BLOCKERS = setOf("pyqt5", "pyqt6", "pyside2", "pyside6", "tkinter", "wxpython", "kivy", "pygtk")
    private val PYTHON_NATIVE_BUILD_PKGS = setOf("cryptography", "lxml", "numpy", "scipy", "pillow", "pydantic-core", "scapy")
    private val NODE_DESKTOP_BLOCKERS = setOf("electron", "electron-builder", "@tauri-apps/cli", "@tauri-apps/api", "puppeteer", "playwright")
    private val LINUX_PROOT_TOOLS = setOf("metasploit", "openvas", "greenbone", "wazuh", "suricata", "zeek", "misp", "thehive", "cortex", "burp", "zaproxy")

    private val DANGEROUS_PATTERNS = listOf(
        Regex("(curl|wget)\\s+[^\\n|]+\\|\\s*(sh|bash)", RegexOption.IGNORE_CASE) to "Pipes remote download directly into shell (curl/wget | sh)",
        Regex("\\bsudo\\b", RegexOption.IGNORE_CASE) to "Requests elevated sudo privileges",
        Regex("\\brm\\s+-rf\\b", RegexOption.IGNORE_CASE) to "Contains recursive force delete (rm -rf)",
        Regex("\\b(os\\.system|subprocess\\.(run|Popen|call))\\b") to "Executes subprocess/system commands during setup",
        Regex("\\b(eval|exec)\\s*\\(") to "Uses dynamic eval()/exec()"
    )

    fun scanScript(fileName: String, content: String): UntrustedScriptAudit {
        val flags = DANGEROUS_PATTERNS.filter { it.first.containsMatchIn(content) }.map { it.second }
        return UntrustedScriptAudit(
            file = fileName,
            preview = content.take(800),
            riskFlags = flags
        )
    }

    fun inspectNpmLifecycleScripts(packageJsonText: String): UntrustedScriptAudit? {
        return try {
            val pkg = JSONObject(packageJsonText)
            val scripts = pkg.optJSONObject("scripts") ?: return null
            val lifecycle = listOf("preinstall", "install", "postinstall", "prepare").filter { scripts.has(it) }
            if (lifecycle.isEmpty()) return null
            val preview = JSONObject().apply {
                lifecycle.forEach { put(it, scripts.optString(it)) }
            }.toString(2)
            UntrustedScriptAudit(
                file = "package.json (lifecycle scripts)",
                preview = preview,
                riskFlags = listOf("Defines npm lifecycle hooks: ${lifecycle.joinToString(", ")}")
            )
        } catch (_: Exception) {
            null
        }
    }

    fun classify(
        repoName: String,
        language: String,
        files: List<String>,
        manifests: Map<String, String> = emptyMap(),
        readmeText: String = "",
        topics: List<String> = emptyList()
    ): TermuxCompatibilityReport {
        val filesLower = files.map { it.lowercase() }.toSet()
        val topicsLower = topics.map { it.lowercase() }.toSet()
        val nameLower = repoName.lowercase()
        val langLower = language.lowercase()
        val readmeLower = readmeText.lowercase()
        val reqText = ((manifests["requirements.txt"] ?: "") + "\n" + (manifests["pyproject.toml"] ?: "")).lowercase()
        val pkgJsonText = (manifests["package.json"] ?: "").lowercase()

        // 1. Android Native Application
        if ("androidmanifest.xml" in filesLower ||
            ("build.gradle.kts" in filesLower && "settings.gradle.kts" in filesLower && ("android" in topicsLower || langLower in setOf("kotlin", "java"))) ||
            ("build.gradle" in filesLower && "gradlew" in filesLower && langLower in setOf("kotlin", "java"))
        ) {
            return TermuxCompatibilityReport(
                classification = AndroidCompatibilityClass.ANDROID_NATIVE,
                rootRequired = false,
                recommendedPkgCommands = emptyList(),
                recommendedInstallCommands = listOf("Build signed APK with Gradle (:app:assembleRelease) or install release APK directly."),
                blockers = emptyList(),
                notes = "Native Android application — runs directly on Android OS without Termux."
            )
        }

        // 2. Unsupported Apple/Firmware targets
        if (langLower in setOf("swift", "objective-c", "assembly", "vhdl", "verilog") ||
            "package.swift" in filesLower || "podfile" in filesLower ||
            "ios only" in readmeLower || "macos only" in readmeLower
        ) {
            return TermuxCompatibilityReport(
                classification = AndroidCompatibilityClass.UNSUPPORTED,
                rootRequired = false,
                recommendedPkgCommands = emptyList(),
                recommendedInstallCommands = emptyList(),
                blockers = listOf("Targets iOS/macOS Apple SDKs or bare-metal firmware unsupported on Android."),
                notes = "Incompatible with Android and Termux."
            )
        }

        // 3. Desktop-Only Applications
        if ("tauri.conf.json" in filesLower || "electron-builder.yml" in filesLower ||
            NODE_DESKTOP_BLOCKERS.any { it in pkgJsonText } ||
            PYTHON_DESKTOP_BLOCKERS.any { it in reqText } ||
            langLower in setOf("c#", "powershell", "visual basic") ||
            "windows only" in readmeLower || ".exe installer" in readmeLower
        ) {
            return TermuxCompatibilityReport(
                classification = AndroidCompatibilityClass.DESKTOP_ONLY,
                rootRequired = false,
                recommendedPkgCommands = emptyList(),
                recommendedInstallCommands = emptyList(),
                blockers = listOf("Requires desktop GUI toolkit (Electron/Tauri/PyQt/Tkinter) or Windows .NET/Win32 runtime."),
                notes = "Desktop-only application — cannot run natively on Android."
            )
        }

        // 4. Native Termux Package candidates
        for ((key, pkgs) in NATIVE_TERMUX_PKGS) {
            if (key in nameLower) {
                val installCmds = when {
                    "python" in pkgs -> listOf("python -m venv .venv", ".venv/bin/pip install -r requirements.txt")
                    "golang" in pkgs -> listOf("go build .")
                    else -> emptyList()
                }
                return TermuxCompatibilityReport(
                    classification = AndroidCompatibilityClass.NATIVE_TERMUX_PACKAGE,
                    rootRequired = key == "nmap" && "syn" in readmeLower,
                    recommendedPkgCommands = listOf("pkg update -y", "pkg install -y ${pkgs.joinToString(" ")}"),
                    recommendedInstallCommands = installCmds,
                    blockers = emptyList(),
                    notes = "Available via Termux pkg (${pkgs.joinToString(", ")})."
                )
            }
        }

        // 5. PRoot-dependent Linux application
        if (LINUX_PROOT_TOOLS.any { it in nameLower || it in topicsLower } ||
            (("dockerfile" in filesLower || "docker-compose.yml" in filesLower) &&
                "requirements.txt" !in filesLower && "package.json" !in filesLower && "go.mod" !in filesLower)
        ) {
            return TermuxCompatibilityReport(
                classification = AndroidCompatibilityClass.PROOT_LINUX,
                rootRequired = false,
                recommendedPkgCommands = listOf("pkg update -y", "pkg install -y proot-distro", "proot-distro install ubuntu"),
                recommendedInstallCommands = listOf("proot-distro login ubuntu -- bash -c 'apt update && apt install -y git'"),
                blockers = listOf("Requires full Linux glibc/systemd userland or Docker (Docker daemon unavailable on non-rooted Android)."),
                notes = "PRoot-dependent Linux application; run inside Termux proot-distro Ubuntu."
            )
        }

        // 6. Termux-Compatible Python Application
        if ("requirements.txt" in filesLower || "pyproject.toml" in filesLower || "setup.py" in filesLower || langLower == "python") {
            val blockers = mutableListOf<String>()
            val needsCompiler = PYTHON_NATIVE_BUILD_PKGS.any { it in reqText }
            val rootReq = "scapy" in reqText || "raw socket" in readmeLower || "cap_net_raw" in readmeLower
            if (rootReq) blockers.add("Raw socket packet capture/injection requires root (su) on Android.")
            if (needsCompiler) blockers.add("Python native C/Rust dependencies require Termux clang, openssl, and libffi headers.")

            val pkgCmds = if (needsCompiler) {
                listOf("pkg update -y", "pkg install -y python git clang libffi openssl libxml2 libxslt")
            } else {
                listOf("pkg update -y", "pkg install -y python git")
            }
            val installCmds = if ("requirements.txt" in filesLower) {
                listOf("python -m venv .venv", ".venv/bin/pip install --upgrade pip", ".venv/bin/pip install -r requirements.txt")
            } else {
                listOf("python -m venv .venv", ".venv/bin/pip install .")
            }
            return TermuxCompatibilityReport(
                classification = AndroidCompatibilityClass.TERMUX_PYTHON,
                rootRequired = rootReq,
                recommendedPkgCommands = pkgCmds,
                recommendedInstallCommands = installCmds,
                blockers = blockers,
                notes = "Installs inside isolated Termux Python .venv."
            )
        }

        // 7. Termux-Compatible Node.js Application
        if ("package.json" in filesLower || langLower in setOf("javascript", "typescript")) {
            val hasNativeGyp = "node-gyp" in pkgJsonText || "sqlite3" in pkgJsonText || "better-sqlite3" in pkgJsonText
            val blockers = if (hasNativeGyp) listOf("Uses native C++ addons requiring clang, python, and make in Termux.") else emptyList()
            val extra = if (hasNativeGyp) " python clang make" else ""
            return TermuxCompatibilityReport(
                classification = AndroidCompatibilityClass.TERMUX_NODE,
                rootRequired = false,
                recommendedPkgCommands = listOf("pkg update -y", "pkg install -y nodejs git$extra"),
                recommendedInstallCommands = listOf("npm install --ignore-scripts --omit=dev"),
                blockers = blockers,
                notes = "Compatible with Termux Node.js runtime using --ignore-scripts isolation."
            )
        }

        // 8. Go / Rust CLIs
        if ("go.mod" in filesLower || langLower == "go") {
            return TermuxCompatibilityReport(
                classification = AndroidCompatibilityClass.NATIVE_TERMUX_PACKAGE,
                rootRequired = false,
                recommendedPkgCommands = listOf("pkg update -y", "pkg install -y golang git"),
                recommendedInstallCommands = listOf("go build ./..."),
                blockers = emptyList(),
                notes = "Builds natively on Android ARM64 via Termux golang package."
            )
        }
        if ("cargo.toml" in filesLower || langLower == "rust") {
            return TermuxCompatibilityReport(
                classification = AndroidCompatibilityClass.NATIVE_TERMUX_PACKAGE,
                rootRequired = false,
                recommendedPkgCommands = listOf("pkg update -y", "pkg install -y rust git clang"),
                recommendedInstallCommands = listOf("cargo build --release"),
                blockers = listOf("Rust compilation on mobile hardware can be memory-intensive."),
                notes = "Builds natively via Termux rust toolchain."
            )
        }

        if ("makefile" in filesLower || "install.sh" in filesLower || langLower in setOf("shell", "c", "c++")) {
            return TermuxCompatibilityReport(
                classification = AndroidCompatibilityClass.PROOT_LINUX,
                rootRequired = false,
                recommendedPkgCommands = listOf("pkg update -y", "pkg install -y proot-distro"),
                recommendedInstallCommands = listOf("proot-distro install ubuntu"),
                blockers = listOf("Uses standard Linux shell/Makefile paths (/usr/local, apt) differing from Termux \$PREFIX."),
                notes = "PRoot-dependent Linux application; inspect scripts before running inside Ubuntu PRoot."
            )
        }

        return TermuxCompatibilityReport(
            classification = AndroidCompatibilityClass.UNSUPPORTED,
            rootRequired = false,
            recommendedPkgCommands = emptyList(),
            recommendedInstallCommands = emptyList(),
            blockers = listOf("No Android, Python, Node.js, or Termux-compatible build manifest detected."),
            notes = "Unsupported for automated Android/Termux installation."
        )
    }
}
