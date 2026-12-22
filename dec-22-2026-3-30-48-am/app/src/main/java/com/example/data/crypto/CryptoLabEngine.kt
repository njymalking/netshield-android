package com.example.data.crypto

import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.math.log2
import kotlin.math.pow

data class PasswordAnalysis(
    val password: String,
    val length: Int,
    val entropyBits: Double,
    val score: Int, // 0..100
    val strengthLabel: String,
    val crackTimeEstimate: String,
    val hasLowercase: Boolean,
    val hasUppercase: Boolean,
    val hasDigits: Boolean,
    val hasSymbols: Boolean,
    val hasRepeatedChars: Boolean,
    val isCommonPattern: Boolean
)

object CryptoLabEngine {
    private val secureRandom = SecureRandom()

    private const val LOWER = "abcdefghijkmnopqrstuvwxyz"
    private const val UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    private const val DIGITS = "23456789"
    private const val SYMBOLS = "!@#\$%^&*()-_=+[]{};:,.?"

    private val commonWeakPatterns = listOf(
        "123456", "password", "qwerty", "admin", "letmein", "welcome",
        "111111", "000000", "abc123", "iloveyou", "pass123"
    )

    fun analyzePassword(password: String): PasswordAnalysis {
        if (password.isEmpty()) {
            return PasswordAnalysis(
                password = "",
                length = 0,
                entropyBits = 0.0,
                score = 0,
                strengthLabel = "أدخل كلمة مرور للفحص",
                crackTimeEstimate = "—",
                hasLowercase = false,
                hasUppercase = false,
                hasDigits = false,
                hasSymbols = false,
                hasRepeatedChars = false,
                isCommonPattern = false
            )
        }

        val hasLower = password.any { it.isLowerCase() }
        val hasUpper = password.any { it.isUpperCase() }
        val hasDigit = password.any { it.isDigit() }
        val hasSymbol = password.any { !it.isLetterOrDigit() }

        var charsetSize = 0
        if (hasLower) charsetSize += 26
        if (hasUpper) charsetSize += 26
        if (hasDigit) charsetSize += 10
        if (hasSymbol) charsetSize += 32
        if (charsetSize == 0) charsetSize = 26

        val rawEntropy = password.length * log2(charsetSize.toDouble())
        val hasRepeated = Regex("(.)\\1\\1").containsMatchIn(password)
        val lowered = password.lowercase()
        val isCommon = commonWeakPatterns.any { lowered.contains(it) } ||
            isSequentialRun(lowered)

        var penalty = 0.0
        if (hasRepeated) penalty += 14.0
        if (isCommon) penalty += 26.0
        val effectiveEntropy = (rawEntropy - penalty).coerceAtLeast(0.0)

        val score = when {
            effectiveEntropy >= 95 -> 100
            effectiveEntropy >= 75 -> (80 + (effectiveEntropy - 75)).toInt().coerceAtMost(99)
            effectiveEntropy >= 55 -> (60 + (effectiveEntropy - 55)).toInt().coerceAtMost(79)
            effectiveEntropy >= 36 -> (35 + (effectiveEntropy - 36)).toInt().coerceAtMost(59)
            else -> (effectiveEntropy * 0.95).toInt().coerceIn(5, 34)
        }

        val strengthLabel = when {
            score >= 85 -> "قوية جداً"
            score >= 65 -> "قوية"
            score >= 45 -> "متوسطة"
            else -> "ضعيفة"
        }

        return PasswordAnalysis(
            password = password,
            length = password.length,
            entropyBits = effectiveEntropy,
            score = score,
            strengthLabel = strengthLabel,
            crackTimeEstimate = estimateCrackTime(effectiveEntropy),
            hasLowercase = hasLower,
            hasUppercase = hasUpper,
            hasDigits = hasDigit,
            hasSymbols = hasSymbol,
            hasRepeatedChars = hasRepeated,
            isCommonPattern = isCommon
        )
    }

    fun generatePassword(
        length: Int = 18,
        includeUppercase: Boolean = true,
        includeDigits: Boolean = true,
        includeSymbols: Boolean = true
    ): String {
        val pools = mutableListOf(LOWER)
        if (includeUppercase) pools.add(UPPER)
        if (includeDigits) pools.add(DIGITS)
        if (includeSymbols) pools.add(SYMBOLS)

        val allChars = pools.joinToString("")
        val safeLength = length.coerceIn(8, 48)
        val result = mutableListOf<Char>()

        // Guarantee at least one character from each enabled pool.
        pools.forEach { pool ->
            result.add(pool[secureRandom.nextInt(pool.length)])
        }
        while (result.size < safeLength) {
            result.add(allChars[secureRandom.nextInt(allChars.length)])
        }

        // Fisher-Yates shuffle with SecureRandom.
        for (i in result.lastIndex downTo 1) {
            val j = secureRandom.nextInt(i + 1)
            val tmp = result[i]
            result[i] = result[j]
            result[j] = tmp
        }
        return result.joinToString("")
    }

    fun computeHash(input: String, algorithm: String): String {
        if (input.isEmpty()) return ""
        val digest = MessageDigest.getInstance(algorithm)
        val bytes = digest.digest(input.toByteArray(Charsets.UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun isSequentialRun(s: String): Boolean {
        if (s.length < 4) return false
        var asc = 1
        var desc = 1
        for (i in 1 until s.length) {
            val diff = s[i] - s[i - 1]
            if (diff == 1) {
                asc++
                desc = 1
            } else if (diff == -1) {
                desc++
                asc = 1
            } else {
                asc = 1
                desc = 1
            }
            if (asc >= 4 || desc >= 4) return true
        }
        return false
    }

    private fun estimateCrackTime(entropyBits: Double): String {
        // Offline GPU cracking estimate: ~10^10 guesses/sec average half-space = 2^(bits-1) / 10^10
        val seconds = if (entropyBits >= 100.0) {
            Double.POSITIVE_INFINITY
        } else {
            2.0.pow(entropyBits - 1.0) / 10_000_000_000.0
        }
        return when {
            seconds.isInfinite() || seconds > 3.15e16 -> "ملايين السنين"
            seconds >= 3.15e10 -> "أكثر من ألف عام"
            seconds >= 3.15e7 -> "${(seconds / 3.15e7).toLong()} سنة"
            seconds >= 86400 -> "${(seconds / 86400).toLong()} يوم"
            seconds >= 3600 -> "${(seconds / 3600).toLong()} ساعة"
            seconds >= 60 -> "${(seconds / 60).toLong()} دقيقة"
            else -> "أقل من دقيقة"
        }
    }
}
