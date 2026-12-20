package com.example.data.recon

import android.content.Context
import androidx.core.content.edit

class ScopeGuard(context: Context) {
    private val prefs = context.getSharedPreferences("reconlab_scope", Context.MODE_PRIVATE)
    private val targetRegex = Regex("^[A-Za-z0-9][A-Za-z0-9.-]*$")

    fun isEnforced(): Boolean = prefs.getBoolean(KEY_ENFORCED, true)

    fun setEnforced(enforced: Boolean) {
        prefs.edit { putBoolean(KEY_ENFORCED, enforced) }
    }

    fun getAllowlist(): List<String> {
        val stored = prefs.getStringSet(KEY_TARGETS, null)
        if (stored == null) {
            val defaults = setOf("cloudflare.com", "example.com", "1.1.1.1")
            prefs.edit { putStringSet(KEY_TARGETS, defaults) }
            return defaults.sorted()
        }
        return stored.sorted()
    }

    fun normalizeTarget(raw: String): String {
        return raw.trim()
            .lowercase()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore("?")
            .substringBefore(":")
            .trim()
    }

    fun isValidTargetSyntax(raw: String): Boolean {
        val normalized = normalizeTarget(raw)
        return normalized.isNotEmpty() && targetRegex.matches(normalized)
    }

    fun addTarget(raw: String): Result<String> {
        val normalized = normalizeTarget(raw)
        if (normalized.isEmpty() || !targetRegex.matches(normalized)) {
            return Result.failure(IllegalArgumentException("صيغة الهدف غير صالحة. أدخل نطاقاً أو عنوان IP فقط."))
        }
        val current = getAllowlist().toMutableSet()
        current.add(normalized)
        prefs.edit { putStringSet(KEY_TARGETS, current) }
        return Result.success(normalized)
    }

    fun removeTarget(target: String) {
        val current = getAllowlist().toMutableSet()
        current.remove(normalizeTarget(target))
        prefs.edit { putStringSet(KEY_TARGETS, current) }
    }

    fun isAllowed(raw: String): Boolean {
        if (!isEnforced()) return true
        val normalized = normalizeTarget(raw)
        val allowlist = getAllowlist().toSet()
        return allowlist.contains(normalized)
    }

    private companion object {
        const val KEY_TARGETS = "allowed_targets"
        const val KEY_ENFORCED = "scope_enforced"
    }
}
