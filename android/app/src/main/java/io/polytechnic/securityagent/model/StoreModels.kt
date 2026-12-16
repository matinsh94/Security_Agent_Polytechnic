package io.polytechnic.securityagent.model

enum class AndroidCompatibilityClass(
    val id: String,
    val label: String,
    val canInstallViaTermux: Boolean
) {
    ANDROID_NATIVE("android_native", "Android Native Application", false),
    TERMUX_PYTHON("termux_python", "Termux-Compatible Python Application", true),
    TERMUX_NODE("termux_node", "Termux-Compatible Node.js Application", true),
    NATIVE_TERMUX_PACKAGE("native_termux_package", "Native Termux Package", true),
    PROOT_LINUX("proot_linux", "PRoot-Dependent Linux Application", true),
    DESKTOP_ONLY("desktop_only", "Desktop-Only Application", false),
    UNSUPPORTED("unsupported", "Unsupported Application", false)
}

data class NormalizedGitHubRepo(
    val fullName: String,
    val owner: String,
    val repo: String,
    val normalizedUrl: String,
    val requestedRef: String
)

data class GitHubRepoItem(
    val id: String,
    val fullName: String,
    val name: String,
    val ownerLogin: String,
    val description: String,
    val htmlUrl: String,
    val stars: Int,
    val language: String,
    val license: String,
    val latestRelease: String,
    val defaultBranch: String,
    val updatedAt: String
)

data class RepoFileEntry(
    val name: String,
    val type: String,
    val size: Long
)

data class UntrustedScriptAudit(
    val file: String,
    val preview: String,
    val riskFlags: List<String>
)

data class TermuxCompatibilityReport(
    val classification: AndroidCompatibilityClass,
    val rootRequired: Boolean,
    val recommendedPkgCommands: List<String>,
    val recommendedInstallCommands: List<String>,
    val blockers: List<String>,
    val notes: String
)

data class InstallationPlan(
    val isolatedToolDir: String,
    val selectedMethod: String,
    val steps: List<String>,
    val skippedUnsafeScripts: List<String>,
    val requiresConfirmation: Boolean = true
)

data class RepoInspection(
    val id: String,
    val fullName: String,
    val name: String,
    val ownerLogin: String,
    val htmlUrl: String,
    val description: String,
    val stars: Int,
    val license: String,
    val defaultBranch: String,
    val latestRelease: String,
    val updatedAt: String,
    val language: String,
    val topics: List<String>,
    val files: List<RepoFileEntry>,
    val detectedManifests: List<String>,
    val dependencies: List<String>,
    val readmeExcerpt: String,
    val readmeInstallCommands: List<String>,
    val installMethods: List<String>,
    val untrustedScripts: List<UntrustedScriptAudit>,
    val securityWarnings: List<String>,
    val riskLevel: String,
    val compatibility: TermuxCompatibilityReport,
    val plan: InstallationPlan
)

data class InstalledAppRecord(
    val id: String,
    val name: String,
    val fullName: String,
    val sourceUrl: String,
    val version: String,
    val installMethod: String,
    val isolatedPath: String,
    val classification: AndroidCompatibilityClass,
    val license: String,
    val language: String,
    val entrypoint: String,
    val status: String,
    val installedAt: String,
    val updatedAt: String
)

data class AuditLogEntry(
    val id: Long,
    val action: String,
    val resource: String,
    val details: String,
    val createdAt: String
)

data class TermuxEnvironmentStatus(
    val termuxInstalled: Boolean,
    val termuxVersionName: String?,
    val runCommandPermissionGranted: Boolean,
    val instructions: String
)

data class TermuxCommandResult(
    val requestId: String,
    val actionLabel: String,
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
    val errMsg: String
)

data class KevFeedEntry(
    val cveId: String,
    val vendorProject: String,
    val product: String,
    val vulnerabilityName: String,
    val dateAdded: String
)
