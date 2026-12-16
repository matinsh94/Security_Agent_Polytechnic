package io.polytechnic.securityagent.termux

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import io.polytechnic.securityagent.model.AndroidCompatibilityClass
import io.polytechnic.securityagent.model.RepoInspection
import io.polytechnic.securityagent.model.TermuxEnvironmentStatus
import io.polytechnic.securityagent.security.GitHubUrlValidator
import java.util.UUID

/**
 * Controlled Termux RUN_COMMAND bridge.
 *
 * Security guarantees:
 * - Never executes arbitrary user-provided shell strings.
 * - Never silently installs Termux or bypasses Android package/permission boundaries.
 * - Confines all repository clones, virtual environments, and uninstall deletions strictly inside
 *   /data/data/com.termux/files/home/security-agent-tools/<safe_tool_id>.
 * - Never runs install.sh, setup.py, or npm lifecycle scripts.
 */
class TermuxBridge(private val context: Context) {

    fun checkEnvironment(): TermuxEnvironmentStatus {
        val pm = context.packageManager
        val pkgInfo = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(TERMUX_PACKAGE, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(TERMUX_PACKAGE, 0)
            }
        } catch (_: PackageManager.NameNotFoundException) {
            null
        }

        val permissionGranted = ContextCompat.checkSelfPermission(
            context,
            PERMISSION_RUN_COMMAND
        ) == PackageManager.PERMISSION_GRANTED

        val instructions = buildString {
            if (pkgInfo == null) {
                appendLine("1. Termux is not installed. Install Termux separately from F-Droid or official GitHub Releases (do not use outdated Play Store builds).")
            }
            if (!permissionGranted) {
                appendLine("2. Grant 'Run commands in Termux environment' permission in Android App Settings -> Permissions.")
            }
            appendLine("3. In Termux, enable external command bridge once:")
            appendLine("   mkdir -p ~/.termux && echo 'allow-external-apps=true' >> ~/.termux/termux.properties && termux-reload-settings")
        }.trim()

        return TermuxEnvironmentStatus(
            termuxInstalled = pkgInfo != null,
            termuxVersionName = pkgInfo?.versionName,
            runCommandPermissionGranted = permissionGranted,
            instructions = instructions
        )
    }

    fun dispatchControlledInstall(
        inspection: RepoInspection,
        confirmed: Boolean,
        installDeps: Boolean
    ): Result<String> {
        if (!confirmed) {
            return Result.failure(IllegalStateException("Explicit user confirmation is required before installation."))
        }
        if (!inspection.compatibility.classification.canInstallViaTermux) {
            return Result.failure(
                IllegalStateException("Repository classified as ${inspection.compatibility.classification.label}; cannot install via Termux.")
            )
        }
        val env = checkEnvironment()
        if (!env.termuxInstalled) {
            return Result.failure(IllegalStateException("Termux is not installed on this device. Install Termux separately first."))
        }
        if (!env.runCommandPermissionGranted) {
            return Result.failure(IllegalStateException("Permission $PERMISSION_RUN_COMMAND is not granted."))
        }

        val norm = GitHubUrlValidator.normalizeRepoInput(inspection.fullName)
        val toolId = inspection.id
        require(GitHubUrlValidator.isSafeToolId(toolId)) { "Invalid tool identifier" }

        val targetDir = "$TOOLS_BASE_DIR/$toolId"
        val commands = mutableListOf(
            "set -e",
            "mkdir -p '$TOOLS_BASE_DIR'",
            "if [ ! -d '$targetDir/.git' ]; then git clone --depth 1 '${norm.normalizedUrl}.git' '$targetDir'; fi",
            "cd '$targetDir'"
        )

        if (installDeps) {
            when (inspection.compatibility.classification) {
                AndroidCompatibilityClass.TERMUX_PYTHON -> {
                    commands.add("python -m venv .venv")
                    if ("requirements.txt" in inspection.detectedManifests) {
                        commands.add(".venv/bin/pip install --no-input -r requirements.txt")
                    }
                }
                AndroidCompatibilityClass.TERMUX_NODE -> {
                    commands.add("npm install --ignore-scripts --no-audit --no-fund --omit=dev")
                }
                AndroidCompatibilityClass.NATIVE_TERMUX_PACKAGE -> {
                    if ("requirements.txt" in inspection.detectedManifests) {
                        commands.add("python -m venv .venv && .venv/bin/pip install --no-input -r requirements.txt")
                    } else if ("go.mod" in inspection.detectedManifests) {
                        commands.add("go build ./...")
                    }
                }
                AndroidCompatibilityClass.PROOT_LINUX -> {
                    commands.add("echo 'Cloned source only for PRoot review; untrusted setup scripts skipped.'")
                }
                else -> Unit
            }
        }

        return sendRunCommand(
            executablePath = "$TERMUX_BIN_DIR/bash",
            arguments = arrayOf("-lc", commands.joinToString(" && ")),
            workdir = TERMUX_HOME,
            actionLabel = "install:${inspection.fullName}"
        )
    }

    fun dispatchControlledLaunch(
        toolId: String,
        entrypoint: String,
        rawArgs: String
    ): Result<String> {
        require(GitHubUrlValidator.isSafeToolId(toolId)) { "Invalid tool identifier" }
        val safeEntry = GitHubUrlValidator.sanitizeEntrypoint(entrypoint)
        val safeArgs = GitHubUrlValidator.sanitizeCliArgs(rawArgs)
        val workdir = "$TOOLS_BASE_DIR/$toolId"

        val execPath = when {
            safeEntry.endsWith(".js") || safeEntry.endsWith(".mjs") || safeEntry.endsWith(".cjs") ->
                "$TERMUX_BIN_DIR/node"
            safeEntry.endsWith(".py") ->
                "$workdir/.venv/bin/python"
            else -> return Result.failure(
                IllegalStateException("Unsupported runtime entrypoint '$safeEntry'; launch manually in Termux.")
            )
        }

        val argArray = (listOf("$workdir/$safeEntry") + safeArgs).toTypedArray()
        return sendRunCommand(
            executablePath = execPath,
            arguments = argArray,
            workdir = workdir,
            actionLabel = "launch:$toolId"
        )
    }

    fun dispatchControlledUpdate(toolId: String): Result<String> {
        require(GitHubUrlValidator.isSafeToolId(toolId)) { "Invalid tool identifier" }
        val targetDir = "$TOOLS_BASE_DIR/$toolId"
        return sendRunCommand(
            executablePath = "$TERMUX_BIN_DIR/git",
            arguments = arrayOf("-C", targetDir, "pull", "--ff-only"),
            workdir = TOOLS_BASE_DIR,
            actionLabel = "update:$toolId"
        )
    }

    fun dispatchControlledUninstall(toolId: String): Result<String> {
        require(GitHubUrlValidator.isSafeToolId(toolId)) { "Invalid tool identifier" }
        val targetDir = "$TOOLS_BASE_DIR/$toolId"
        return sendRunCommand(
            executablePath = "$TERMUX_BIN_DIR/rm",
            arguments = arrayOf("-rf", targetDir),
            workdir = TERMUX_HOME,
            actionLabel = "uninstall:$toolId"
        )
    }

    private fun sendRunCommand(
        executablePath: String,
        arguments: Array<String>,
        workdir: String,
        actionLabel: String
    ): Result<String> {
        val env = checkEnvironment()
        if (!env.termuxInstalled) {
            return Result.failure(IllegalStateException("Termux is not installed."))
        }
        if (!env.runCommandPermissionGranted) {
            return Result.failure(IllegalStateException("Termux RUN_COMMAND permission is not granted."))
        }

        val requestId = UUID.randomUUID().toString().take(8)
        val callbackIntent = Intent(context, TermuxResultReceiver::class.java).apply {
            setPackage(context.packageName)
            putExtra(TermuxResultReceiver.EXTRA_REQUEST_ID, requestId)
            putExtra(TermuxResultReceiver.EXTRA_ACTION_LABEL, actionLabel)
        }
        val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
        val pendingIntent = PendingIntent.getBroadcast(
            context,
            requestId.hashCode(),
            callbackIntent,
            flags
        )

        val runIntent = Intent(ACTION_RUN_COMMAND).apply {
            component = ComponentName(TERMUX_PACKAGE, TERMUX_RUN_COMMAND_SERVICE)
            putExtra(EXTRA_COMMAND_PATH, executablePath)
            putExtra(EXTRA_ARGUMENTS, arguments)
            putExtra(EXTRA_WORKDIR, workdir)
            putExtra(EXTRA_BACKGROUND, true)
            putExtra(EXTRA_PENDING_INTENT, pendingIntent)
        }

        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(runIntent)
            } else {
                context.startService(runIntent)
            }
            Result.success(requestId)
        } catch (se: SecurityException) {
            Result.failure(
                IllegalStateException(
                    "Termux rejected external command. Verify allow-external-apps=true in ~/.termux/termux.properties and grant $PERMISSION_RUN_COMMAND.",
                    se
                )
            )
        } catch (ex: Exception) {
            Result.failure(ex)
        }
    }

    companion object {
        const val TERMUX_PACKAGE = "com.termux"
        const val TERMUX_RUN_COMMAND_SERVICE = "com.termux.app.RunCommandService"
        const val ACTION_RUN_COMMAND = "com.termux.RUN_COMMAND"
        const val PERMISSION_RUN_COMMAND = "com.termux.permission.RUN_COMMAND"

        private const val EXTRA_COMMAND_PATH = "com.termux.RUN_COMMAND_PATH"
        private const val EXTRA_ARGUMENTS = "com.termux.RUN_COMMAND_ARGUMENTS"
        private const val EXTRA_WORKDIR = "com.termux.RUN_COMMAND_WORKDIR"
        private const val EXTRA_BACKGROUND = "com.termux.RUN_COMMAND_BACKGROUND"
        private const val EXTRA_PENDING_INTENT = "com.termux.RUN_COMMAND_PENDING_INTENT"

        const val TERMUX_HOME = "/data/data/com.termux/files/home"
        const val TERMUX_BIN_DIR = "/data/data/com.termux/files/usr/bin"
        const val TOOLS_BASE_DIR = "$TERMUX_HOME/security-agent-tools"
    }
}
