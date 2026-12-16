package io.polytechnic.securityagent.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.polytechnic.securityagent.data.AppLibraryRepository
import io.polytechnic.securityagent.data.GitHubApiClient
import io.polytechnic.securityagent.model.AuditLogEntry
import io.polytechnic.securityagent.model.GitHubRepoItem
import io.polytechnic.securityagent.model.InstalledAppRecord
import io.polytechnic.securityagent.model.KevFeedEntry
import io.polytechnic.securityagent.model.RepoInspection
import io.polytechnic.securityagent.model.TermuxCommandResult
import io.polytechnic.securityagent.model.TermuxEnvironmentStatus
import io.polytechnic.securityagent.security.EncryptedTokenStore
import io.polytechnic.securityagent.termux.TermuxBridge
import io.polytechnic.securityagent.termux.TermuxResultReceiver
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.time.Instant

data class MainUiState(
    val searchQuery: String = "security scanner cti",
    val selectedCategory: String = "all",
    val directUrlInput: String = "",
    val searchLoading: Boolean = false,
    val inspectLoading: Boolean = false,
    val searchResults: List<GitHubRepoItem> = emptyList(),
    val rateLimitRemaining: Int? = null,
    val inspection: RepoInspection? = null,
    val installedApps: List<InstalledAppRecord> = emptyList(),
    val auditLogs: List<AuditLogEntry> = emptyList(),
    val kevEntries: List<KevFeedEntry> = emptyList(),
    val kevLoading: Boolean = false,
    val termuxStatus: TermuxEnvironmentStatus? = null,
    val lastCommandResult: TermuxCommandResult? = null,
    val hasEncryptedToken: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val tokenStore = EncryptedTokenStore(application)
    private val githubClient = GitHubApiClient { tokenStore.getGitHubToken() }
    private val libraryRepo = AppLibraryRepository(application)
    private val termuxBridge = TermuxBridge(application)

    private val _uiState = MutableStateFlow(MainUiState())
    val uiState: StateFlow<MainUiState> = _uiState.asStateFlow()

    init {
        refreshLocalState()
        viewModelScope.launch {
            TermuxResultReceiver.results.collect { result ->
                libraryRepo.logAudit(
                    action = "termux_result",
                    resource = result.actionLabel,
                    details = "exit=${result.exitCode}"
                )
                _uiState.update {
                    it.copy(
                        lastCommandResult = result,
                        auditLogs = libraryRepo.listAuditLogs(),
                        statusMessage = if (result.exitCode == 0) {
                            "Termux action '${result.actionLabel}' finished cleanly."
                        } else null,
                        errorMessage = if (result.exitCode != 0) {
                            result.errMsg.ifBlank { result.stderr.ifBlank { "Termux exited with code ${result.exitCode}" } }
                        } else null
                    )
                }
            }
        }
    }

    fun refreshLocalState() {
        _uiState.update {
            it.copy(
                installedApps = libraryRepo.listInstalledApps(),
                auditLogs = libraryRepo.listAuditLogs(),
                termuxStatus = termuxBridge.checkEnvironment(),
                hasEncryptedToken = tokenStore.hasGitHubToken()
            )
        }
    }

    fun updateSearchQuery(query: String) {
        _uiState.update { it.copy(searchQuery = query) }
    }

    fun updateCategory(category: String) {
        _uiState.update { it.copy(selectedCategory = category) }
    }

    fun updateDirectUrl(url: String) {
        _uiState.update { it.copy(directUrlInput = url) }
    }

    fun clearInspection() {
        _uiState.update { it.copy(inspection = null) }
    }

    fun dismissMessages() {
        _uiState.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    fun saveEncryptedToken(token: String) {
        tokenStore.setGitHubToken(token)
        libraryRepo.logAudit("token_updated", "github_pat", "stored_encrypted=${token.isNotBlank()}")
        refreshLocalState()
        _uiState.update { it.copy(statusMessage = "GitHub token updated in Android Keystore.") }
    }

    fun searchGitHub() {
        val q = _uiState.value.searchQuery
        val cat = _uiState.value.selectedCategory
        viewModelScope.launch {
            _uiState.update { it.copy(searchLoading = true, errorMessage = null, statusMessage = null) }
            try {
                val (remaining, items) = githubClient.searchRepositories(q, cat)
                _uiState.update {
                    it.copy(
                        searchLoading = false,
                        searchResults = items,
                        rateLimitRemaining = remaining
                    )
                }
            } catch (ex: Exception) {
                _uiState.update {
                    it.copy(
                        searchLoading = false,
                        errorMessage = ex.message ?: "GitHub search failed"
                    )
                }
            }
        }
    }

    fun inspectRepository(urlOrSlug: String) {
        viewModelScope.launch {
            _uiState.update { it.copy(inspectLoading = true, errorMessage = null, statusMessage = null) }
            try {
                val inspection = githubClient.inspectRepository(urlOrSlug)
                libraryRepo.logAudit(
                    "repo_inspect",
                    inspection.fullName,
                    "class=${inspection.compatibility.classification.id} risk=${inspection.riskLevel}"
                )
                _uiState.update {
                    it.copy(
                        inspectLoading = false,
                        inspection = inspection,
                        auditLogs = libraryRepo.listAuditLogs()
                    )
                }
            } catch (ex: Exception) {
                _uiState.update {
                    it.copy(
                        inspectLoading = false,
                        errorMessage = ex.message ?: "Repository inspection failed"
                    )
                }
            }
        }
    }

    fun confirmAndInstall(confirmed: Boolean, installDeps: Boolean) {
        val inspection = _uiState.value.inspection ?: return
        if (!confirmed) {
            _uiState.update { it.copy(errorMessage = "Confirm the installation plan before executing.") }
            return
        }

        val dispatchResult = termuxBridge.dispatchControlledInstall(
            inspection = inspection,
            confirmed = true,
            installDeps = installDeps
        )
        dispatchResult.onSuccess { reqId ->
            val fileNames = inspection.files.map { it.name }.toSet()
            val guessedEntry = listOf(
                "${inspection.name}.py",
                "${inspection.name.replace('-', '_')}.py",
                "main.py",
                "cli.py",
                "cli.js",
                "index.js"
            ).firstOrNull { it in fileNames } ?: ""

            val now = Instant.now().toString()
            val record = InstalledAppRecord(
                id = inspection.id,
                name = inspection.name,
                fullName = inspection.fullName,
                sourceUrl = inspection.htmlUrl,
                version = inspection.latestRelease,
                installMethod = inspection.plan.selectedMethod,
                isolatedPath = inspection.plan.isolatedToolDir,
                classification = inspection.compatibility.classification,
                license = inspection.license,
                language = inspection.language,
                entrypoint = guessedEntry,
                status = "install_dispatched",
                installedAt = now,
                updatedAt = now
            )
            libraryRepo.upsertInstalledApp(record)
            libraryRepo.logAudit("tool_install", inspection.fullName, "req=$reqId method=${record.installMethod}")
            _uiState.update {
                it.copy(
                    inspection = null,
                    installedApps = libraryRepo.listInstalledApps(),
                    auditLogs = libraryRepo.listAuditLogs(),
                    statusMessage = "Dispatched isolated Termux install ($reqId) for ${inspection.fullName}."
                )
            }
        }.onFailure { err ->
            libraryRepo.logAudit("tool_install_blocked", inspection.fullName, err.message ?: "failed")
            _uiState.update {
                it.copy(
                    auditLogs = libraryRepo.listAuditLogs(),
                    errorMessage = err.message ?: "Termux dispatch failed"
                )
            }
        }
    }

    fun launchInstalledApp(app: InstalledAppRecord, rawArgs: String) {
        if (app.entrypoint.isBlank()) {
            _uiState.update {
                it.copy(errorMessage = "No auto-detected CLI entrypoint for ${app.name}; run inside Termux at ${app.isolatedPath}.")
            }
            return
        }
        termuxBridge.dispatchControlledLaunch(app.id, app.entrypoint, rawArgs)
            .onSuccess { reqId ->
                libraryRepo.logAudit("tool_launch", app.id, "req=$reqId")
                _uiState.update {
                    it.copy(
                        auditLogs = libraryRepo.listAuditLogs(),
                        statusMessage = "Launched ${app.name} via Termux ($reqId)."
                    )
                }
            }
            .onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message ?: "Launch failed") }
            }
    }

    fun updateInstalledApp(app: InstalledAppRecord) {
        termuxBridge.dispatchControlledUpdate(app.id)
            .onSuccess { reqId ->
                libraryRepo.upsertInstalledApp(app.copy(status = "updated", updatedAt = Instant.now().toString()))
                libraryRepo.logAudit("tool_update", app.id, "req=$reqId")
                _uiState.update {
                    it.copy(
                        installedApps = libraryRepo.listInstalledApps(),
                        auditLogs = libraryRepo.listAuditLogs(),
                        statusMessage = "Dispatched git pull update ($reqId) for ${app.name}."
                    )
                }
            }
            .onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message ?: "Update failed") }
            }
    }

    fun uninstallApp(app: InstalledAppRecord) {
        val res = termuxBridge.dispatchControlledUninstall(app.id)
        libraryRepo.removeInstalledApp(app.id)
        libraryRepo.logAudit("tool_uninstall", app.id, if (res.isSuccess) "termux_and_db_removed" else "db_removed_only")
        _uiState.update {
            it.copy(
                installedApps = libraryRepo.listInstalledApps(),
                auditLogs = libraryRepo.listAuditLogs(),
                statusMessage = res.fold(
                    onSuccess = { "Removed ${app.name} from Termux isolated directory and App Library." },
                    onFailure = { "Removed ${app.name} from App Library (Termux cleanup skipped: ${it.message})." }
                )
            )
        }
    }

    fun loadCisaKev() {
        viewModelScope.launch {
            _uiState.update { it.copy(kevLoading = true, errorMessage = null) }
            try {
                val entries = githubClient.fetchCisaKevFeed(limit = 20)
                libraryRepo.logAudit("kev_fetch", "cisa_kev", "count=${entries.size}")
                _uiState.update {
                    it.copy(
                        kevLoading = false,
                        kevEntries = entries,
                        auditLogs = libraryRepo.listAuditLogs()
                    )
                }
            } catch (ex: Exception) {
                _uiState.update {
                    it.copy(
                        kevLoading = false,
                        errorMessage = ex.message ?: "Failed to load CISA KEV feed"
                    )
                }
            }
        }
    }
}
