package com.example.data.recon

import java.security.MessageDigest

object PriorityScoring {
    fun priorityScore(
        cvss: Double?,
        kev: Boolean,
        epss: Double?,
        confidence: String,
        hasExploitRef: Boolean = false
    ): Double {
        var s = cvss ?: 5.0
        if (kev) s += 3.0
        s += (epss ?: 0.0) * 4.0
        if (confidence == "verified") s += 1.5
        if (hasExploitRef) s += 0.5
        return s
    }

    fun priorityTier(score: Double): String = when {
        score >= 12.0 -> "P1"
        score >= 10.0 -> "P2"
        score >= 7.0 -> "P3"
        else -> "P4"
    }

    fun severityFromCvss(score: Double?, kev: Boolean = false): String = when {
        kev -> "critical"
        score == null -> "medium"
        score >= 9.0 -> "critical"
        score >= 7.0 -> "high"
        score >= 4.0 -> "medium"
        score > 0.0 -> "low"
        else -> "info"
    }

    fun severityLabelAr(severity: String): String = when (severity.lowercase()) {
        "critical" -> "حرج"
        "high" -> "مرتفع"
        "medium" -> "متوسط"
        "low" -> "منخفض"
        else -> "معلوماتي"
    }

    fun statusLabelAr(status: String): String = when (status.lowercase()) {
        "remediated" -> "تمت المعالجة"
        "retest_passed" -> "اجتاز إعادة الفحص"
        else -> "مفتوحة"
    }

    fun confidenceLabelAr(confidence: String): String = when (confidence.lowercase()) {
        "verified" -> "مؤكدة"
        else -> "نظرية"
    }

    fun sha256(text: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }
}
