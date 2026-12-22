package com.example.data.recon

import android.content.Context
import androidx.core.content.edit

/**
 * Fail-closed authorization guard.
 * Uses the dedicated "netshield_scope" namespace so legacy defaults are never implicitly trusted.
 */
class ScopeGuard(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    /** Scope enforcement is always active and cannot be disabled. */
    fun isEnforced(): Boolean = true

    /** Kept for call-site compatibility; ignores disable requests (fail-closed). */
    @Suppress("UNUSED_PARAMETER")
    fun setEnforced(enforced: Boolean) {
        prefs.edit { putBoolean(KEY_ENFORCED, true) }
    }

    fun getAllowlist(): List<String> {
        val stored = prefs.getStringSet(KEY_TARGETS, null) ?: return emptyList()
        return stored.map { it.trim().lowercase() }.filter { it.isNotEmpty() }.sorted()
    }

    fun normalizeTarget(raw: String): String = raw.trim().lowercase()

    /**
     * Validates an exact hostname or IPv4 literal.
     * Rejects URL schemes, paths, queries, fragments, credentials, ports, wildcards, and malformed IPv4 literals.
     */
    fun isValidTargetSyntax(raw: String): Boolean {
        val target = normalizeTarget(raw)
        if (target.isEmpty() || target.length > 253) return false
        if (FORBIDDEN_CHARS.any { target.contains(it) }) return false
        if (target.startsWith(".") || target.endsWith(".") || target.contains("..")) return false

        // All-numeric dot-separated strings must be valid strict IPv4 literals (0..255 each)
        if (NUMERIC_IPV4_CANDIDATE.matches(target)) {
            return isValidIpv4(target)
        }
        if (target.equals("localhost", ignoreCase = true)) return true

        val labels = target.split('.')
        if (labels.size < 2) return false
        if (labels.last().all { it.isDigit() }) return false
        return labels.all { LABEL_REGEX.matches(it) }
    }

    fun addTarget(raw: String): Result<String> {
        val normalized = normalizeTarget(raw)
        if (!isValidTargetSyntax(normalized)) {
            return Result.failure(
                IllegalArgumentException(
                    "صيغة الهدف غير صالحة. أدخل اسم نطاق دقيقاً أو عنوان IPv4 فقط بدون http:// أو منفذ أو مسار أو رموز عامة."
                )
            )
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

    /** Exact-match allowlist check; defaults to deny on empty or invalid input. */
    fun isAllowed(raw: String): Boolean {
        val normalized = normalizeTarget(raw)
        if (!isValidTargetSyntax(normalized)) return false
        return getAllowlist().toSet().contains(normalized)
    }

    private fun isValidIpv4(value: String): Boolean {
        val parts = value.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            if (part.isEmpty() || part.length > 3) return false
            if (part.length > 1 && part.startsWith("0")) return false
            val num = part.toIntOrNull() ?: return false
            num in 0..255
        }
    }

    private companion object {
        const val PREFS_NAME = "netshield_scope"
        const val KEY_TARGETS = "allowed_targets"
        const val KEY_ENFORCED = "scope_enforced"
        val FORBIDDEN_CHARS = listOf(":", "/", "?", "#", "@", "*", " ", "\\", "\t", "\n", "\r")
        val NUMERIC_IPV4_CANDIDATE = Regex("^[0-9.]+$")
        val LABEL_REGEX = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    }
}
