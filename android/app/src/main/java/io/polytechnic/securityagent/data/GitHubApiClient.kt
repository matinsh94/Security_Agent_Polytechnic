package io.polytechnic.securityagent.data

import android.util.Base64
import io.polytechnic.securityagent.model.AndroidCompatibilityClass
import io.polytechnic.securityagent.model.GitHubRepoItem
import io.polytechnic.securityagent.model.InstallationPlan
import io.polytechnic.securityagent.model.KevFeedEntry
import io.polytechnic.securityagent.model.RepoFileEntry
import io.polytechnic.securityagent.model.RepoInspection
import io.polytechnic.securityagent.model.UntrustedScriptAudit
import io.polytechnic.securityagent.security.CompatibilityClassifier
import io.polytechnic.securityagent.security.GitHubUrlValidator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

class GitHubRateLimitException(message: String) : Exception(message)

class GitHubApiClient(
    private val tokenProvider: () -> String
) {
    private val categoryQueries = mapOf(
        "all" to "",
        "cti" to "threat intelligence cti ioc",
        "scanner" to "vulnerability scanner security",
        "osint" to "osint reconnaissance",
        "network" to "network security packet scanner",
        "web" to "web security scanner",
        "forensics" to "digital forensics incident response",
        "malware" to "malware analysis yara"
    )

    private val manifestNames = setOf(
        "requirements.txt", "pyproject.toml", "package.json",
        "Cargo.toml", "go.mod", "Dockerfile", "docker-compose.yml",
        "build.gradle.kts", "build.gradle", "AndroidManifest.xml"
    )

    private val untrustedScriptNames = setOf(
        "install.sh", "setup.sh", "setup.py", "Makefile", "install.ps1", "bootstrap.sh"
    )

    private val releaseCache = mutableMapOf<String, Pair<Long, String>>()

    private fun httpGet(urlString: String): Triple<Int, Map<String, String>, String> {
        val url = URL(urlString)
        require(url.protocol.equals("https", ignoreCase = true)) { "HTTPS required" }
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 12_000
            readTimeout = 15_000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "SecurityAgentPolytechnic-Android/1.2")
            val token = tokenProvider().trim()
            if (token.isNotEmpty() && url.host.equals("api.github.com", ignoreCase = true)) {
                setRequestProperty("Authorization", "Bearer $token")
            }
        }
        return try {
            val code = conn.responseCode
            val stream = if (code >= 400) conn.errorStream else conn.inputStream
            val body = stream?.bufferedReader()?.use { it.readText() } ?: ""
            val hdrs = mutableMapOf<String, String>()
            conn.headerFields.forEach { (k, v) ->
                if (k != null && !v.isNullOrEmpty()) hdrs[k.lowercase()] = v.first()
            }
            Triple(code, hdrs, body)
        } finally {
            conn.disconnect()
        }
    }

    private fun assertOk(code: Int, headers: Map<String, String>, body: String) {
        val remaining = headers["x-ratelimit-remaining"]
        val resetRaw = headers["x-ratelimit-reset"]
        if ((code == 403 || code == 429) && (remaining == "0" || body.contains("rate limit", ignoreCase = true))) {
            val resetInfo = resetRaw?.toLongOrNull()?.let { epoch ->
                val formatted = DateTimeFormatter.ofPattern("HH:mm:ss 'UTC'")
                    .withZone(ZoneOffset.UTC)
                    .format(Instant.ofEpochSecond(epoch))
                " (resets at $formatted)"
            } ?: ""
            throw GitHubRateLimitException(
                "GitHub API rate limit exceeded$resetInfo. Add a GitHub token in Termux Bridge & Security settings for higher quota."
            )
        }
        if (code >= 400) {
            throw IllegalStateException("GitHub API returned HTTP $code")
        }
    }

    private fun getLatestReleaseCached(fullName: String, remainingHint: Int? = null): String? {
        val cached = releaseCache[fullName]
        val now = System.currentTimeMillis()
        if (cached != null && now - cached.first < 900_000) return cached.second
        if (remainingHint != null && remainingHint <= 10) return null
        return try {
            val (code, _, body) = httpGet("https://api.github.com/repos/$fullName/releases/latest")
            if (code == 200) {
                val tag = JSONObject(body).optString("tag_name", "")
                if (tag.isNotBlank()) {
                    releaseCache[fullName] = now to tag
                    tag
                } else null
            } else null
        } catch (_: Exception) {
            null
        }
    }

    private fun fetchFileContent(fullName: String, filePath: String): String {
        return try {
            val (code, _, body) = httpGet("https://api.github.com/repos/$fullName/contents/$filePath")
            if (code != 200) return ""
            val obj = JSONObject(body)
            if (obj.optString("encoding") == "base64") {
                val raw = obj.optString("content").replace("\n", "")
                String(Base64.decode(raw, Base64.DEFAULT), Charsets.UTF_8).take(32_000)
            } else ""
        } catch (_: Exception) {
            ""
        }
    }

    suspend fun searchRepositories(
        query: String,
        category: String = "all",
        limit: Int = 12
    ): Pair<Int?, List<GitHubRepoItem>> = withContext(Dispatchers.IO) {
        val base = query.trim().ifEmpty { "cybersecurity threat intelligence scanner" }
        val catExtra = categoryQueries[category.lowercase()] ?: ""
        val effective = if (catExtra.isNotEmpty()) "$base $catExtra" else base
        val encoded = URLEncoder.encode(effective, "UTF-8")
        val perPage = limit.coerceIn(1, 30)

        val (code, headers, body) = httpGet(
            "https://api.github.com/search/repositories?q=$encoded&sort=stars&order=desc&per_page=$perPage"
        )
        assertOk(code, headers, body)
        val remaining = headers["x-ratelimit-remaining"]?.toIntOrNull()
        val itemsArr = JSONObject(body).optJSONArray("items") ?: JSONArray()
        val list = mutableListOf<GitHubRepoItem>()

        for (i in 0 until itemsArr.length()) {
            val repo = itemsArr.getJSONObject(i)
            val fullName = repo.optString("full_name")
            val ownerLogin = repo.optJSONObject("owner")?.optString("login") ?: fullName.substringBefore("/")
            val license = repo.optJSONObject("license")?.optString("spdx_id")?.takeIf { it.isNotBlank() && it != "null" }
                ?: "Unspecified"
            val defaultBranch = repo.optString("default_branch", "main")
            val relTag = if (i < 5) getLatestReleaseCached(fullName, remaining) else null
            list.add(
                GitHubRepoItem(
                    id = fullName.replace("/", "__").lowercase(),
                    fullName = fullName,
                    name = repo.optString("name"),
                    ownerLogin = ownerLogin,
                    description = repo.optString("description", "").takeIf { it != "null" } ?: "",
                    htmlUrl = repo.optString("html_url"),
                    stars = repo.optInt("stargazers_count", 0),
                    language = repo.optString("language", "Unknown").takeIf { it != "null" && it.isNotBlank() } ?: "Unknown",
                    license = license,
                    latestRelease = relTag ?: defaultBranch,
                    defaultBranch = defaultBranch,
                    updatedAt = repo.optString("updated_at", "")
                )
            )
        }
        remaining to list
    }

    suspend fun inspectRepository(rawInput: String): RepoInspection = withContext(Dispatchers.IO) {
        val norm = GitHubUrlValidator.normalizeRepoInput(rawInput)
        val fullName = norm.fullName

        val (code, headers, body) = httpGet("https://api.github.com/repos/$fullName")
        if (code == 404) throw IllegalArgumentException("Repository '$fullName' was not found on GitHub.")
        assertOk(code, headers, body)
        val repo = JSONObject(body)

        val relTag = getLatestReleaseCached(fullName)
        val defaultBranch = repo.optString("default_branch", "main")
        val license = repo.optJSONObject("license")?.optString("spdx_id")?.takeIf { it.isNotBlank() && it != "null" }
            ?: "Unspecified"
        val ownerLogin = repo.optJSONObject("owner")?.optString("login") ?: norm.owner
        val language = repo.optString("language", "Unknown").takeIf { it != "null" && it.isNotBlank() } ?: "Unknown"
        val topicsArr = repo.optJSONArray("topics") ?: JSONArray()
        val topics = (0 until topicsArr.length()).map { topicsArr.getString(it) }

        val (cCode, _, cBody) = httpGet("https://api.github.com/repos/$fullName/contents")
        val files = mutableListOf<RepoFileEntry>()
        if (cCode == 200 && cBody.trim().startsWith("[")) {
            val arr = JSONArray(cBody)
            for (i in 0 until minOf(arr.length(), 60)) {
                val f = arr.getJSONObject(i)
                files.add(
                    RepoFileEntry(
                        name = f.optString("name"),
                        type = f.optString("type", "file"),
                        size = f.optLong("size", 0L)
                    )
                )
            }
        }
        val fileNames = files.map { it.name }

        val readmeText = try {
            val (rCode, _, rBody) = httpGet("https://api.github.com/repos/$fullName/readme")
            if (rCode == 200) {
                val rd = JSONObject(rBody)
                if (rd.optString("encoding") == "base64") {
                    String(Base64.decode(rd.optString("content").replace("\n", ""), Base64.DEFAULT), Charsets.UTF_8)
                        .take(16_000)
                } else ""
            } else ""
        } catch (_: Exception) {
            ""
        }

        val manifests = mutableMapOf<String, String>()
        fileNames.filter { it in manifestNames }.forEach { mf ->
            manifests[mf] = fetchFileContent(fullName, mf)
        }

        val untrustedScripts = mutableListOf<UntrustedScriptAudit>()
        val warnings = mutableListOf<String>()
        fileNames.filter { it in untrustedScriptNames }.forEach { sf ->
            val content = fetchFileContent(fullName, sf)
            val audit = CompatibilityClassifier.scanScript(sf, content)
            untrustedScripts.add(audit)
            warnings.add(
                "Contains $sf — inspected only; never auto-executed (${audit.riskFlags.ifEmpty { listOf("manual review required") }.joinToString("; ")})."
            )
        }

        manifests["package.json"]?.let { pkgJson ->
            CompatibilityClassifier.inspectNpmLifecycleScripts(pkgJson)?.let { hookAudit ->
                untrustedScripts.add(hookAudit)
                warnings.add("${hookAudit.riskFlags.first()} — installer enforces '--ignore-scripts'.")
            }
        }

        if (repo.optBoolean("archived", false)) {
            warnings.add("Repository is archived upstream and no longer maintained.")
        }

        val compat = CompatibilityClassifier.classify(
            repoName = repo.optString("name", norm.repo),
            language = language,
            files = fileNames,
            manifests = manifests,
            readmeText = readmeText,
            topics = topics
        )

        val methods = buildList {
            if (fileNames.any { it in setOf("requirements.txt", "pyproject.toml", "setup.py") }) add("pip")
            if ("package.json" in fileNames) add("npm")
            if ("Cargo.toml" in fileNames) add("cargo")
            if ("go.mod" in fileNames) add("go")
            if ("Dockerfile" in fileNames || "docker-compose.yml" in fileNames) add("docker")
            if (compat.classification == AndroidCompatibilityClass.NATIVE_TERMUX_PACKAGE) add("pkg")
            if (compat.classification == AndroidCompatibilityClass.ANDROID_NATIVE) add("android_apk")
            if (isEmpty()) add("git_source_only")
        }

        val toolId = fullName.replace("/", "__").lowercase()
        val isolatedDir = "/data/data/com.termux/files/home/security-agent-tools/$toolId"
        val selectedMethod = when (compat.classification) {
            AndroidCompatibilityClass.TERMUX_NODE -> "npm_isolated_ignore_scripts"
            AndroidCompatibilityClass.TERMUX_PYTHON -> "python_venv"
            AndroidCompatibilityClass.NATIVE_TERMUX_PACKAGE -> "termux_pkg_and_git"
            AndroidCompatibilityClass.PROOT_LINUX -> "proot_ubuntu"
            AndroidCompatibilityClass.ANDROID_NATIVE -> "android_apk_manual"
            else -> "blocked_incompatible"
        }

        val steps = when {
            !compat.classification.canInstallViaTermux -> listOf(
                "Installation blocked by compatibility policy (${compat.classification.label}).",
                compat.notes
            )
            compat.classification == AndroidCompatibilityClass.PROOT_LINUX -> listOf(
                "Install PRoot Ubuntu in Termux: pkg install -y proot-distro && proot-distro install ubuntu",
                "Shallow clone https://github.com/$fullName.git into $isolatedDir",
                "Never auto-execute install.sh / setup.py; launch inside PRoot manually after review"
            )
            else -> buildList {
                add("Ensure Termux runtime packages are available (${compat.recommendedPkgCommands.lastOrNull() ?: "pkg install -y git"})")
                add("Shallow clone https://github.com/$fullName.git into isolated Termux path $isolatedDir")
                add("Block automatic execution of install.sh, setup.py, and npm lifecycle hooks")
                if ("package.json" in fileNames) {
                    add("Install Node.js dependencies cleanly via 'npm install --ignore-scripts --omit=dev'")
                } else if ("requirements.txt" in fileNames || "pyproject.toml" in fileNames) {
                    add("Create isolated Python .venv and install declared requirements")
                }
                add("Register application in Android App Library for launch, update, and uninstall")
            }
        }

        val deps = parseDependencies(manifests)
        val readmeCmds = extractReadmeCommands(readmeText)
        val riskLevel = when {
            untrustedScripts.any { it.riskFlags.isNotEmpty() } -> "high"
            untrustedScripts.isNotEmpty() -> "medium"
            else -> "low"
        }

        RepoInspection(
            id = toolId,
            fullName = fullName,
            name = repo.optString("name", norm.repo),
            ownerLogin = ownerLogin,
            htmlUrl = repo.optString("html_url", norm.normalizedUrl),
            description = repo.optString("description", "").takeIf { it != "null" } ?: "",
            stars = repo.optInt("stargazers_count", 0),
            license = license,
            defaultBranch = defaultBranch,
            latestRelease = relTag ?: defaultBranch,
            updatedAt = repo.optString("updated_at", ""),
            language = language,
            topics = topics.take(8),
            files = files,
            detectedManifests = fileNames.filter { it in manifestNames },
            dependencies = deps,
            readmeExcerpt = readmeText.take(3500),
            readmeInstallCommands = readmeCmds,
            installMethods = methods,
            untrustedScripts = untrustedScripts,
            securityWarnings = warnings,
            riskLevel = riskLevel,
            compatibility = compat,
            plan = InstallationPlan(
                isolatedToolDir = isolatedDir,
                selectedMethod = selectedMethod,
                steps = steps,
                skippedUnsafeScripts = untrustedScripts.map { it.file },
                requiresConfirmation = true
            )
        )
    }

    suspend fun fetchCisaKevFeed(limit: Int = 20): List<KevFeedEntry> = withContext(Dispatchers.IO) {
        val (code, _, body) = httpGet("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        if (code >= 400) throw IllegalStateException("CISA KEV feed returned HTTP $code")
        val vulns = JSONObject(body).optJSONArray("vulnerabilities") ?: JSONArray()
        val entries = mutableListOf<KevFeedEntry>()
        val start = maxOf(0, vulns.length() - limit)
        for (i in vulns.length() - 1 downTo start) {
            val v = vulns.getJSONObject(i)
            entries.add(
                KevFeedEntry(
                    cveId = v.optString("cveID"),
                    vendorProject = v.optString("vendorProject"),
                    product = v.optString("product"),
                    vulnerabilityName = v.optString("vulnerabilityName"),
                    dateAdded = v.optString("dateAdded")
                )
            )
        }
        entries
    }

    private fun parseDependencies(manifests: Map<String, String>): List<String> {
        val deps = mutableListOf<String>()
        manifests["requirements.txt"]?.lines()?.forEach { raw ->
            val clean = raw.trim()
            if (clean.isNotEmpty() && !clean.startsWith("#") && !clean.startsWith("-")) {
                deps.add(clean.substringBefore(";").trim().take(80))
            }
        }
        manifests["package.json"]?.let { pkgRaw ->
            try {
                val pkg = JSONObject(pkgRaw)
                listOf("dependencies", "devDependencies").forEach { section ->
                    val obj = pkg.optJSONObject(section)
                    obj?.keys()?.forEach { key ->
                        deps.add("$key@${obj.optString(key)}")
                    }
                }
            } catch (_: Exception) {
                // ignore malformed json
            }
        }
        return deps.take(40)
    }

    private fun extractReadmeCommands(readme: String): List<String> {
        val prefixes = listOf(
            "pip install", "pip3 install", "python -m pip", "npm install",
            "git clone", "cargo install", "go install", "pkg install", "docker "
        )
        return readme.lines()
            .map { it.trim() }
            .filter { line -> prefixes.any { line.startsWith(it) } }
            .distinct()
            .take(8)
            .map { it.take(160) }
    }
}
