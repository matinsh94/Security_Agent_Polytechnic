package io.polytechnic.securityagent

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import io.polytechnic.securityagent.model.RepoInspection
import io.polytechnic.securityagent.termux.TermuxBridge
import io.polytechnic.securityagent.viewmodel.MainUiState
import io.polytechnic.securityagent.viewmodel.MainViewModel

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Color(0xFF10B981),
                    secondary = Color(0xFF38BDF8),
                    background = Color(0xFF020617),
                    surface = Color(0xFF0F172A)
                )
            ) {
                SecurityAgentMobileApp()
            }
        }
    }
}

private val CATEGORIES = listOf(
    "all" to "All",
    "cti" to "CTI",
    "scanner" to "Scanner",
    "osint" to "OSINT",
    "network" to "Network",
    "web" to "Web",
    "forensics" to "Forensics",
    "malware" to "Malware"
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecurityAgentMobileApp(vm: MainViewModel = viewModel()) {
    val state by vm.uiState.collectAsState()
    var selectedTab by remember { mutableIntStateOf(0) }

    val permLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        vm.refreshLocalState()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Security Agent Polytechnic", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Android & Termux Security Platform",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    icon = { Icon(Icons.Default.Home, contentDescription = null) },
                    label = { Text("Overview") }
                )
                NavigationBarItem(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    icon = { Icon(Icons.Default.Search, contentDescription = null) },
                    label = { Text("Store") }
                )
                NavigationBarItem(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    icon = { Icon(Icons.Default.Apps, contentDescription = null) },
                    label = { Text("Library") }
                )
                NavigationBarItem(
                    selected = selectedTab == 3,
                    onClick = { selectedTab = 3 },
                    icon = { Icon(Icons.Default.Security, contentDescription = null) },
                    label = { Text("CTI/KEV") }
                )
                NavigationBarItem(
                    selected = selectedTab == 4,
                    onClick = { selectedTab = 4 },
                    icon = { Icon(Icons.Default.Terminal, contentDescription = null) },
                    label = { Text("Termux") }
                )
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp)
        ) {
            state.errorMessage?.let { msg ->
                BannerCard(text = msg, isError = true, onDismiss = vm::dismissMessages)
                Spacer(Modifier.height(8.dp))
            }
            state.statusMessage?.let { msg ->
                BannerCard(text = msg, isError = false, onDismiss = vm::dismissMessages)
                Spacer(Modifier.height(8.dp))
            }

            when (selectedTab) {
                0 -> OverviewScreen(state, onOpenTermuxTab = { selectedTab = 4 }, onOpenStoreTab = { selectedTab = 1 })
                1 -> StoreScreen(state, vm)
                2 -> LibraryScreen(state, vm)
                3 -> CtiKevScreen(state, vm)
                4 -> TermuxSettingsScreen(
                    state = state,
                    onRequestPermission = { permLauncher.launch(TermuxBridge.PERMISSION_RUN_COMMAND) },
                    onRefresh = vm::refreshLocalState,
                    onSaveToken = vm::saveEncryptedToken
                )
            }
        }
    }

    state.inspection?.let { inspection ->
        InspectionPlanDialog(
            inspection = inspection,
            onDismiss = vm::clearInspection,
            onConfirmInstall = { confirmed, installDeps -> vm.confirmAndInstall(confirmed, installDeps) }
        )
    }
}

@Composable
private fun BannerCard(text: String, isError: Boolean, onDismiss: () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(
            containerColor = if (isError) Color(0xFF7F1D1D) else Color(0xFF064E3B)
        ),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(text, style = MaterialTheme.typography.bodySmall, modifier = Modifier.weight(1f))
            TextButton(onClick = onDismiss) { Text("Dismiss") }
        }
    }
}

@Composable
private fun OverviewScreen(
    state: MainUiState,
    onOpenTermuxTab: () -> Unit,
    onOpenStoreTab: () -> Unit
) {
    val env = state.termuxStatus
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Termux Execution Bridge", fontWeight = FontWeight.SemiBold)
                    Text(
                        "Termux Installed: ${if (env?.termuxInstalled == true) "Yes (${env.termuxVersionName ?: "detected"})" else "No"}",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        "RUN_COMMAND Permission: ${if (env?.runCommandPermissionGranted == true) "Granted" else "Missing"}",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = onOpenStoreTab) { Text("Browse GitHub Store") }
                        OutlinedButton(onClick = onOpenTermuxTab) { Text("Configure Termux") }
                    }
                }
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Installed Tools", fontWeight = FontWeight.SemiBold)
                    Text("${state.installedApps.size} tracked applications", style = MaterialTheme.typography.bodyMedium)
                    Text("Isolated directory: ${TermuxBridge.TOOLS_BASE_DIR}", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                }
            }
        }
        item {
            Text("Recent Security Audit Logs", style = MaterialTheme.typography.titleSmall)
        }
        items(state.auditLogs.take(10)) { log ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text("${log.action} · ${log.resource}", fontWeight = FontWeight.Medium, style = MaterialTheme.typography.bodySmall)
                    Text("${log.details} · ${log.createdAt}", style = MaterialTheme.typography.labelSmall)
                }
            }
        }
    }
}

@Composable
private fun StoreScreen(state: MainUiState, vm: MainViewModel) {
    val ctx = LocalContext.current
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Search GitHub Repositories", fontWeight = FontWeight.SemiBold)
                    OutlinedTextField(
                        value = state.searchQuery,
                        onValueChange = vm::updateSearchQuery,
                        label = { Text("Tool name or keywords") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        items(CATEGORIES) { (id, label) ->
                            FilterChip(
                                selected = state.selectedCategory == id,
                                onClick = { vm.updateCategory(id) },
                                label = { Text(label) }
                            )
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            state.rateLimitRemaining?.let { "Quota: $it left" } ?: "",
                            style = MaterialTheme.typography.labelSmall
                        )
                        Button(onClick = vm::searchGitHub, enabled = !state.searchLoading) {
                            Text(if (state.searchLoading) "Searching..." else "Search GitHub")
                        }
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Install from Direct GitHub URL", fontWeight = FontWeight.SemiBold)
                    OutlinedTextField(
                        value = state.directUrlInput,
                        onValueChange = vm::updateDirectUrl,
                        label = { Text("https://github.com/owner/repository") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(
                        onClick = { vm.inspectRepository(state.directUrlInput) },
                        enabled = !state.inspectLoading && state.directUrlInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(if (state.inspectLoading) "Inspecting Repository..." else "Inspect & Generate Plan")
                    }
                }
            }
        }

        items(state.searchResults, key = { it.id }) { repo ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(repo.fullName, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.primary)
                    Text(
                        "Owner: ${repo.ownerLogin} · ${repo.language} · ${repo.license} · ${repo.stars} stars · Release: ${repo.latestRelease}",
                        style = MaterialTheme.typography.labelSmall
                    )
                    if (repo.description.isNotBlank()) {
                        Text(repo.description, style = MaterialTheme.typography.bodySmall)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { vm.inspectRepository(repo.htmlUrl) },
                            enabled = !state.inspectLoading,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Inspect & Plan")
                        }
                        OutlinedButton(onClick = {
                            ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(repo.htmlUrl)))
                        }) {
                            Text("Open")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun InspectionPlanDialog(
    inspection: RepoInspection,
    onDismiss: () -> Unit,
    onConfirmInstall: (Boolean, Boolean) -> Unit
) {
    var installDeps by remember { mutableStateOf(true) }
    var confirmed by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Plan · ${inspection.fullName}") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    "Classification: ${inspection.compatibility.classification.label}",
                    fontWeight = FontWeight.SemiBold,
                    color = if (inspection.compatibility.classification.canInstallViaTermux) Color(0xFF34D399) else Color(0xFFF87171)
                )
                Text("Notes: ${inspection.compatibility.notes}", style = MaterialTheme.typography.bodySmall)
                Text(
                    "Language: ${inspection.language} · License: ${inspection.license} · Release: ${inspection.latestRelease} · Risk: ${inspection.riskLevel.uppercase()}",
                    style = MaterialTheme.typography.labelSmall
                )
                if (inspection.compatibility.blockers.isNotEmpty()) {
                    Text("Compatibility Blockers:", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                    inspection.compatibility.blockers.forEach { b ->
                        Text("• $b", style = MaterialTheme.typography.bodySmall, color = Color(0xFFFBBF24))
                    }
                }
                if (inspection.securityWarnings.isNotEmpty()) {
                    Text("Security Warnings:", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                    inspection.securityWarnings.forEach { w ->
                        Text("• $w", style = MaterialTheme.typography.bodySmall, color = Color(0xFFFBBF24))
                    }
                }
                Text("Manifests: ${inspection.detectedManifests.ifEmpty { listOf("None") }.joinToString(", ")}", style = MaterialTheme.typography.labelSmall)
                Text("Dependencies (${inspection.dependencies.size}): ${inspection.dependencies.take(8).joinToString(", ")}", style = MaterialTheme.typography.labelSmall)
                Text("Installation Steps:", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                inspection.plan.steps.forEachIndexed { idx, step ->
                    Text("${idx + 1}. $step", style = MaterialTheme.typography.bodySmall)
                }
                if (inspection.compatibility.classification.canInstallViaTermux) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = installDeps, onCheckedChange = { installDeps = it })
                        Text("Install isolated dependencies (venv / --ignore-scripts)", style = MaterialTheme.typography.bodySmall)
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = confirmed, onCheckedChange = { confirmed = it })
                        Text("I reviewed scripts & compatibility and confirm install", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
        },
        confirmButton = {
            if (inspection.compatibility.classification.canInstallViaTermux) {
                Button(
                    onClick = { onConfirmInstall(confirmed, installDeps) },
                    enabled = confirmed
                ) {
                    Text("Confirm Install")
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Close") }
        }
    )
}

@Composable
private fun LibraryScreen(state: MainUiState, vm: MainViewModel) {
    var launchArgs by remember { mutableStateOf("--help") }
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            OutlinedTextField(
                value = launchArgs,
                onValueChange = { launchArgs = it },
                label = { Text("Launch arguments (validated)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }
        state.lastCommandResult?.let { res ->
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Last Output (${res.actionLabel}) · exit=${res.exitCode}", fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                        if (res.stdout.isNotBlank()) Text(res.stdout.take(1500), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall)
                        if (res.stderr.isNotBlank()) Text(res.stderr.take(1000), fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall, color = Color(0xFFFBBF24))
                    }
                }
            }
        }
        if (state.installedApps.isEmpty()) {
            item {
                Text("No applications installed yet. Use the Store tab to inspect and install Termux-compatible tools.", style = MaterialTheme.typography.bodySmall)
            }
        }
        items(state.installedApps, key = { it.id }) { app ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(app.fullName, fontWeight = FontWeight.SemiBold)
                    Text(
                        "${app.classification.label} · ${app.installMethod} · ${app.status}",
                        style = MaterialTheme.typography.labelSmall
                    )
                    Text(app.isolatedPath, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.labelSmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { vm.launchInstalledApp(app, launchArgs) }) { Text("Launch") }
                        OutlinedButton(onClick = { vm.updateInstalledApp(app) }) { Text("Update") }
                        OutlinedButton(onClick = { vm.uninstallApp(app) }) { Text("Uninstall") }
                    }
                }
            }
        }
    }
}

@Composable
private fun CtiKevScreen(state: MainUiState, vm: MainViewModel) {
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Live CISA KEV Intelligence", style = MaterialTheme.typography.titleMedium)
                Button(onClick = vm::loadCisaKev, enabled = !state.kevLoading) {
                    Text(if (state.kevLoading) "Loading..." else "Fetch KEV")
                }
            }
        }
        items(state.kevEntries, key = { it.cveId }) { kev ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("${kev.cveId} · ${kev.vendorProject} ${kev.product}", fontWeight = FontWeight.SemiBold)
                    Text(kev.vulnerabilityName, style = MaterialTheme.typography.bodySmall)
                    Text("Added: ${kev.dateAdded}", style = MaterialTheme.typography.labelSmall)
                }
            }
        }
    }
}

@Composable
private fun TermuxSettingsScreen(
    state: MainUiState,
    onRequestPermission: () -> Unit,
    onRefresh: () -> Unit,
    onSaveToken: (String) -> Unit
) {
    var tokenDraft by remember { mutableStateOf("") }
    val env = state.termuxStatus
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Termux Integration & Permissions", fontWeight = FontWeight.SemiBold)
                    Text(env?.instructions ?: "", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = onRequestPermission) { Text("Request RUN_COMMAND") }
                        OutlinedButton(onClick = onRefresh) { Text("Re-check Status") }
                    }
                }
            }
        }
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Encrypted GitHub PAT (Android Keystore)", fontWeight = FontWeight.SemiBold)
                    Text(
                        "Status: ${if (state.hasEncryptedToken) "Stored encrypted in Keystore" else "Not configured (60 req/hr limit)"}",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedTextField(
                        value = tokenDraft,
                        onValueChange = { tokenDraft = it },
                        label = { Text("Optional GitHub Token") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = {
                            onSaveToken(tokenDraft)
                            tokenDraft = ""
                        }) {
                            Text("Save Encrypted")
                        }
                        OutlinedButton(onClick = { onSaveToken("") }) {
                            Text("Clear Token")
                        }
                    }
                }
            }
        }
    }
}
