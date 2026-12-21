package com.example.data.recon

import android.content.Context
import androidx.core.content.edit
import java.net.IDN
import java.util.Locale

/**
 * Enforces an explicit target allowlist for every reconnaissance operation.
 *
 * The guard is intentionally fail-closed: an empty allowlist authorizes no target,
 * and callers cannot disable enforcement from the application UI.
 */
class ScopeGuard(context: Context) {
    private val prefs = context.getSharedPreferences("netshield_scope", Context.MODE_PRIVATE)

    fun isEnforced(): Boolean = true

    /** Kept for source compatibility; scope enforcement cannot be disabled. */
    fun setEnforced(@Suppress("UNUSED_PARAMETER") enforced: Boolean) = Unit

    fun getAllowlist(): List<String> =
        prefs.getStringSet(KEY_TARGETS, emptySet()).orEmpty().toList().sorted()

    /**
     * Converts a host-only input to a canonical representation.
     * URL paths, credentials, query strings and fragments are rejected rather than
     * silently discarded, preventing a misleading scope entry.
     */
    fun normalizeTarget(raw: String): String {
        var value = raw.trim()
        if (value.isEmpty()) return ""

        value = value.removeSuffix("/")
        value = when {
            value.startsWith("https://", ignoreCase = true) -> value.substring(8)
            value.startsWith("http://", ignoreCase = true) -> value.substring(7)
            else -> value
        }

        if (value.isBlank() || value.any { it.isWhitespace() } ||
            value.contains('/') || value.contains('?') || value.contains('#') ||
            value.contains('@')
        ) return ""

        // Bracketed IPv6, optionally with a port.
        if (value.startsWith("[") && value.contains("]")) {
            val close = value.indexOf(']')
            val address = value.substring(1, close)
            val suffix = value.substring(close + 1)
            if (suffix.isNotEmpty() && !suffix.matches(Regex("^:[0-9]{1,5}$"))) return ""
            if (suffix.startsWith(":")) {
                val port = suffix.drop(1).toIntOrNull() ?: return ""
                if (port !in 1..65535) return ""
            }
            return address.lowercase(Locale.ROOT)
        }

        // A single colon denotes host:port. Multiple colons are treated as IPv6.
        when (value.count { it == ':' }) {
            1 -> {
                val host = value.substringBeforeLast(':')
                val port = value.substringAfterLast(':').toIntOrNull() ?: return ""
                if (port !in 1..65535) return ""
                value = host
            }
            in 2..Int.MAX_VALUE -> return value.lowercase(Locale.ROOT)
        }

        return try {
            IDN.toASCII(value.trimEnd('.'), IDN.USE_STD3_ASCII_RULES)
                .lowercase(Locale.ROOT)
        } catch (_: IllegalArgumentException) {
            ""
        }
    }

    fun isValidTargetSyntax(raw: String): Boolean {
        val host = normalizeTarget(raw)
        if (host.isEmpty() || host.length > 253) return false
        if (isValidIpv4(host)) return true
        if (host.contains(':')) return isValidIpv6Shape(host)
        // Do not reinterpret malformed dotted-decimal IPs as DNS names.
        if (host.matches(Regex("^[0-9.]+$"))) return false

        val labels = host.split('.')
        return labels.size >= 2 && labels.all { label ->
            label.isNotEmpty() && label.length <= 63 &&
                label.first().isLetterOrDigit() &&
                label.last().isLetterOrDigit() &&
                label.all { it.isLetterOrDigit() || it == '-' }
        }
    }

    fun addTarget(raw: String): Result<String> {
        val normalized = normalizeTarget(raw)
        if (normalized.isEmpty() || !isValidTargetSyntax(normalized)) {
            return Result.failure(
                IllegalArgumentException("صيغة الهدف غير صالحة. أدخل نطاقاً أو عنوان IP صحيحاً دون مسار.")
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

    /** Exact-match allowlisting only; no wildcard or suffix-based authorization. */
    fun isAllowed(raw: String): Boolean {
        val normalized = normalizeTarget(raw)
        return normalized.isNotEmpty() && getAllowlist().contains(normalized)
    }

    private fun isValidIpv4(host: String): Boolean {
        val parts = host.split('.')
        return parts.size == 4 && parts.all { part ->
            part.isNotEmpty() && part.length <= 3 &&
                (part == "0" || !part.startsWith('0')) &&
                part.toIntOrNull()?.let { it in 0..255 } == true
        }
    }

    private fun isValidIpv6Shape(host: String): Boolean {
        if (!host.contains(':') || host.any { !(it.isDigit() || it.lowercaseChar() in 'a'..'f' || it == ':') }) {
            return false
        }
        return host.count { it == ':' } >= 2 && host.length <= 39
    }

    private companion object {
        const val KEY_TARGETS = "allowed_targets"
    }
}
