package com.example.data.recon

import com.example.data.local.FindingEntity
import com.example.data.local.RiskLevel
import com.example.data.network.NetworkDiagnosticsEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit

data class HeaderCheckItem(
    val name: String,
    val present: Boolean,
    val value: String?,
    val severity: String,
    val note: String,
    val remediation: String
)

data class HttpAuditResult(
    val host: String,
    val url: String,
    val statusCode: Int,
    val latencyMs: Long,
    val serverBanner: String?,
    val headers: List<HeaderCheckItem>,
    val findings: List<FindingEntity>,
    val summary: String,
    val riskLevel: RiskLevel
)

object HttpSecurityChecker {

    private data class HeaderRule(
        val name: String,
        val missingSeverity: String,
        val missingCvss: Double,
        val note: String,
        val remediation: String
    )

    private val securityRules = listOf(
        HeaderRule(
            name = "Strict-Transport-Security",
            missingSeverity = "high",
            missingCvss = 7.4,
            note = "غياب HSTS قد يسمح بهجمات خفض البروتوكول (SSL Stripping) في أول اتصال.",
            remediation = "أضف الترويسة: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
        ),
        HeaderRule(
            name = "Content-Security-Policy",
            missingSeverity = "medium",
            missingCvss = 6.1,
            note = "غياب CSP يزيد من أثر ثغرات XSS وحقن السكربتات غير الموثوقة.",
            remediation = "عرّف سياسة Content-Security-Policy صارمة تقيد مصادر السكربتات والاتصال."
        ),
        HeaderRule(
            name = "X-Frame-Options",
            missingSeverity = "medium",
            missingCvss = 5.4,
            note = "قد يكون الموقع معرضاً لهجمات Clickjacking داخل إطارات iframe خارجية.",
            remediation = "أضف X-Frame-Options: DENY أو SAMEORIGIN (أو استخدم frame-ancestors في CSP)."
        ),
        HeaderRule(
            name = "X-Content-Type-Options",
            missingSeverity = "low",
            missingCvss = 3.7,
            note = "بدون nosniff قد تحاول بعض المتصفحات تخمين نوع الملف وتنفيذه.",
            remediation = "أضف الترويسة: X-Content-Type-Options: nosniff"
        ),
        HeaderRule(
            name = "Referrer-Policy",
            missingSeverity = "low",
            missingCvss = 3.1,
            note = "قد تتسرّب المسارات أو المعاملات الحساسة عبر ترويسة Referer للجهات الخارجية.",
            remediation = "أضف الترويسة: Referrer-Policy: strict-origin-when-cross-origin"
        ),
        HeaderRule(
            name = "Permissions-Policy",
            missingSeverity = "info",
            missingCvss = 2.0,
            note = "لا توجد سياسة لتقييد صلاحيات المتصفح مثل الكاميرا والميكروفون والموقع.",
            remediation = "أضف Permissions-Policy لتعطيل الميزات غير المطلوبة."
        )
    )

    suspend fun inspect(rawHost: String): Result<HttpAuditResult> = withContext(Dispatchers.IO) {
        val host = NetworkDiagnosticsEngine.sanitizeHost(rawHost)
        if (host.isEmpty()) {
            return@withContext Result.failure(IllegalArgumentException("يرجى إدخال اسم نطاق صالح."))
        }
        runCatching {
            val targetUrl = "https://$host/"
            val start = System.nanoTime()
            val conn = (URL(targetUrl).openConnection() as HttpURLConnection).apply {
                requestMethod = "HEAD"
                connectTimeout = 5000
                readTimeout = 5000
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", "ReconLab-NetShield-Audit/1.0")
            }

            val statusCode = try {
                conn.responseCode
            } catch (_: Exception) {
                conn.disconnect()
                val fallbackConn = (URL(targetUrl).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = 5000
                    readTimeout = 5000
                    instanceFollowRedirects = false
                    setRequestProperty("User-Agent", "ReconLab-NetShield-Audit/1.0")
                }
                try {
                    fallbackConn.responseCode.also {
                        return@runCatching buildAudit(host, targetUrl, it, fallbackConn, start)
                    }
                } finally {
                    fallbackConn.disconnect()
                }
            }
            try {
                buildAudit(host, targetUrl, statusCode, conn, start)
            } finally {
                conn.disconnect()
            }
        }
    }

    private fun buildAudit(
        host: String,
        targetUrl: String,
        statusCode: Int,
        conn: HttpURLConnection,
        startNano: Long
    ): HttpAuditResult {
        val latencyMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNano).coerceAtLeast(1)
        val rawHeaders = conn.headerFields
            .filterKeys { it != null }
            .mapKeys { it.key.lowercase() }
            .mapValues { it.value.joinToString(", ") }

        val serverBanner = rawHeaders["server"]
        val evidenceRaw = buildString {
            appendLine("HTTP AUDIT $targetUrl -> $statusCode (${latencyMs}ms)")
            rawHeaders.toSortedMap().forEach { (k, v) -> appendLine("$k: $v") }
        }.trim()
        val evidenceHash = PriorityScoring.sha256(evidenceRaw)

        val checkedItems = mutableListOf<HeaderCheckItem>()
        val generatedFindings = mutableListOf<FindingEntity>()

        for (rule in securityRules) {
            val value = rawHeaders[rule.name.lowercase()]
            val present = !value.isNullOrBlank()
            checkedItems.add(
                HeaderCheckItem(
                    name = rule.name,
                    present = present,
                    value = value,
                    severity = if (present) "info" else rule.missingSeverity,
                    note = if (present) "مفعّلة بشكل صحيح." else rule.note,
                    remediation = rule.remediation
                )
            )

            if (!present) {
                val score = PriorityScoring.priorityScore(
                    cvss = rule.missingCvss,
                    kev = false,
                    epss = 0.0,
                    confidence = "verified"
                )
                generatedFindings.add(
                    FindingEntity(
                        id = "http:$host:${rule.name.lowercase()}",
                        host = host,
                        port = 443,
                        source = "http-headers",
                        title = "غياب ترويسة ${rule.name}",
                        description = rule.note,
                        remediation = rule.remediation,
                        cvss = rule.missingCvss,
                        confidence = "verified",
                        severity = rule.missingSeverity,
                        status = "open",
                        priorityScore = score,
                        priorityTier = PriorityScoring.priorityTier(score),
                        evidenceCommand = "HEAD $targetUrl",
                        evidenceSha256 = evidenceHash
                    )
                )
            }
        }

        // Check server version banner leak
        if (!serverBanner.isNullOrBlank() && Regex("\\d+\\.\\d+").containsMatchIn(serverBanner)) {
            val score = PriorityScoring.priorityScore(
                cvss = 3.7,
                kev = false,
                epss = 0.0,
                confidence = "verified"
            )
            generatedFindings.add(
                FindingEntity(
                    id = "http:$host:server-version",
                    host = host,
                    port = 443,
                    source = "http-headers",
                    title = "كشف إصدار خادم الويب في ترويسة Server",
                    description = "الخادم يكشف النسخة ($serverBanner) مما يسهّل استهداف الثغرات المرتبطة بالإصدار.",
                    remediation = "قم بإخفاء رقم الإصدار (مثل server_tokens off في Nginx أو ServerTokens Prod في Apache).",
                    cvss = 3.7,
                    confidence = "verified",
                    severity = "low",
                    status = "open",
                    priorityScore = score,
                    priorityTier = PriorityScoring.priorityTier(score),
                    evidenceCommand = "HEAD $targetUrl (Server: $serverBanner)",
                    evidenceSha256 = evidenceHash
                )
            )
        }

        val missingCount = checkedItems.count { !it.present }
        val risk = when {
            generatedFindings.any { it.severity == "high" } -> RiskLevel.WARNING
            missingCount >= 3 -> RiskLevel.WARNING
            missingCount > 0 -> RiskLevel.INFO
            else -> RiskLevel.SAFE
        }
        val summary = if (missingCount == 0) {
            "ممتاز! جميع ترويسات الحماية الأساسية مفعّلة (HTTP $statusCode)."
        } else {
            "تم رصد $missingCount ترويسة حماية مفقودة من أصل ${checkedItems.size} (HTTP $statusCode)."
        }

        return HttpAuditResult(
            host = host,
            url = targetUrl,
            statusCode = statusCode,
            latencyMs = latencyMs,
            serverBanner = serverBanner,
            headers = checkedItems,
            findings = generatedFindings,
            summary = summary,
            riskLevel = risk
        )
    }
}
