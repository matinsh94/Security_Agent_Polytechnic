package io.polytechnic.securityagent.security

import io.polytechnic.securityagent.model.NormalizedGitHubRepo
import java.net.URI

object GitHubUrlValidator {
    private val SLUG_REGEX = Regex("^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$")
    private val TOOL_ID_REGEX = Regex("^[a-z0-9_.-]+__[a-z0-9_.-]+$")
    private val SAFE_CLI_ARG_REGEX = Regex("^[a-zA-Z0-9_./:=+-]{1,64}$")

    fun normalizeRepoInput(rawInput: String): NormalizedGitHubRepo {
        val text = rawInput.trim()
        require(text.isNotEmpty()) { "Repository URL or owner/repo slug is required." }

        if (!text.contains("://") && !text.startsWith("github.com/")) {
            val cleaned = text.removeSuffix(".git").trim('/')
            require(SLUG_REGEX.matches(cleaned) && !cleaned.contains("..")) {
                "Invalid repository format. Use owner/repo or https://github.com/owner/repo"
            }
            val (owner, repo) = cleaned.split("/", limit = 2)
            return NormalizedGitHubRepo(
                fullName = "$owner/$repo",
                owner = owner,
                repo = repo,
                normalizedUrl = "https://github.com/$owner/$repo",
                requestedRef = ""
            )
        }

        val urlWithScheme = if (text.startsWith("github.com/")) "https://$text" else text
        val uri = try {
            URI(urlWithScheme)
        } catch (e: Exception) {
            throw IllegalArgumentException("Malformed GitHub URL.")
        }

        val scheme = uri.scheme?.lowercase() ?: ""
        val host = uri.host?.lowercase() ?: ""
        require(scheme in setOf("http", "https") && host in setOf("github.com", "www.github.com")) {
            "Only https://github.com/owner/repo URLs are allowed."
        }

        val parts = (uri.path ?: "").split('/').filter { it.isNotBlank() }
        require(parts.size >= 2) { "GitHub URL must include both owner and repository name." }

        val owner = parts[0]
        val repo = parts[1].removeSuffix(".git")
        val slug = "$owner/$repo"
        require(SLUG_REGEX.matches(slug) && !slug.contains("..")) {
            "Invalid GitHub owner or repository name."
        }

        val requestedRef = if (parts.size >= 4 && (parts[2] == "tree" || parts[2] == "blob")) parts[3] else ""
        return NormalizedGitHubRepo(
            fullName = slug,
            owner = owner,
            repo = repo,
            normalizedUrl = "https://github.com/$slug",
            requestedRef = requestedRef
        )
    }

    fun isSafeToolId(toolId: String): Boolean {
        return TOOL_ID_REGEX.matches(toolId) && !toolId.contains("..")
    }

    fun sanitizeCliArgs(rawArgs: String): List<String> {
        val tokens = rawArgs.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
        val filtered = tokens.filter { SAFE_CLI_ARG_REGEX.matches(it) }.take(10)
        return filtered.ifEmpty { listOf("--help") }
    }

    fun sanitizeEntrypoint(entrypoint: String): String {
        val trimmed = entrypoint.trim().removePrefix("./")
        require(trimmed.isNotEmpty() && !trimmed.contains("..") && !trimmed.startsWith("/")) {
            "Invalid entrypoint path"
        }
        require(Regex("^[a-zA-Z0-9_./-]+$").matches(trimmed)) {
            "Unsafe characters in entrypoint path"
        }
        return trimmed
    }
}
