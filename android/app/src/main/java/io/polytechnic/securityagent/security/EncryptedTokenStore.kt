package io.polytechnic.securityagent.security

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

class EncryptedTokenStore(context: Context) {
    private val prefs: SharedPreferences

    init {
        val masterKey = MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        prefs = EncryptedSharedPreferences.create(
            context,
            "security_agent_keystore_prefs",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    fun getGitHubToken(): String = prefs.getString(KEY_GITHUB_TOKEN, "") ?: ""

    fun setGitHubToken(token: String) {
        val cleaned = token.trim()
        prefs.edit().apply {
            if (cleaned.isEmpty()) remove(KEY_GITHUB_TOKEN)
            else putString(KEY_GITHUB_TOKEN, cleaned)
        }.apply()
    }

    fun hasGitHubToken(): Boolean = getGitHubToken().isNotBlank()

    companion object {
        private const val KEY_GITHUB_TOKEN = "github_pat_token"
    }
}
