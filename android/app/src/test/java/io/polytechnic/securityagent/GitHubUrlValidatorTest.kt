package io.polytechnic.securityagent

import io.polytechnic.securityagent.security.GitHubUrlValidator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class GitHubUrlValidatorTest {
    @Test
    fun normalizesValidGitHubUrlsAndSlugs() {
        val fromGit = GitHubUrlValidator.normalizeRepoInput("https://github.com/sherlock-project/sherlock.git")
        assertEquals("sherlock-project/sherlock", fromGit.fullName)
        assertEquals("https://github.com/sherlock-project/sherlock", fromGit.normalizedUrl)

        val fromTree = GitHubUrlValidator.normalizeRepoInput("https://github.com/projectdiscovery/nuclei/tree/main/cmd")
        assertEquals("projectdiscovery/nuclei", fromTree.fullName)
        assertEquals("main", fromTree.requestedRef)
    }

    @Test
    fun rejectsNonGitHubHostsAndMalformedSlugs() {
        assertThrows(IllegalArgumentException::class.java) {
            GitHubUrlValidator.normalizeRepoInput("https://evil.example.com/owner/repo")
        }
        assertThrows(IllegalArgumentException::class.java) {
            GitHubUrlValidator.normalizeRepoInput("https://github.com/onlyowner")
        }
    }

    @Test
    fun validatesToolIdsAndSanitizesCliArgs() {
        assertTrue(GitHubUrlValidator.isSafeToolId("sherlock-project__sherlock"))
        assertFalse(GitHubUrlValidator.isSafeToolId("../escape"))
        assertFalse(GitHubUrlValidator.isSafeToolId("bad;rm"))
        assertEquals(listOf("--help"), GitHubUrlValidator.sanitizeCliArgs("--help; rm -rf /"))
    }
}
