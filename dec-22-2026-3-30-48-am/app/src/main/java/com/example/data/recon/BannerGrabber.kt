package com.example.data.recon

import com.example.data.local.FindingEntity
import com.example.data.local.RiskLevel
import com.example.data.network.NetworkDiagnosticsEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket

data class BannerItem(
    val port: Int,
    val service: String,
    val banner: String,
    val revealsVersion: Boolean
)

data class BannerGrabResult(
    val host: String,
    val items: List<BannerItem>,
    val findings: List<FindingEntity>,
    val summary: String,
    val riskLevel: RiskLevel
)

object BannerGrabber {
    private val probePorts = listOf(
        21 to "FTP",
        22 to "SSH",
        25 to "SMTP",
        80 to "HTTP",
        110 to "POP3",
        143 to "IMAP",
        8080 to "HTTP-Alt"
    )

    suspend fun grab(rawHost: String): Result<BannerGrabResult> = withContext(Dispatchers.IO) {
        val host = NetworkDiagnosticsEngine.sanitizeHost(rawHost)
        if (host.isEmpty()) {
            return@withContext Result.failure(IllegalArgumentException("يرجى إدخال اسم نطاق أو عنوان IP صحيح."))
        }
        runCatching {
            val found = mutableListOf<BannerItem>()
            val findings = mutableListOf<FindingEntity>()

            for ((port, service) in probePorts) {
                val rawBanner = readBannerSafe(host, port) ?: continue
                val clean = rawBanner.replace(Regex("[\\r\\n]+"), " | ").trim().take(180)
                if (clean.isEmpty()) continue

                val revealsVersion = Regex("\\d+\\.\\d+").containsMatchIn(clean)
                found.add(
                    BannerItem(
                        port = port,
                        service = service,
                        banner = clean,
                        revealsVersion = revealsVersion
                    )
                )

                if (revealsVersion || port in listOf(21, 110, 143)) {
                    val cvss = if (port in listOf(21, 110, 143)) 5.3 else 3.1
                    val sev = if (port in listOf(21, 110, 143)) "medium" else "low"
                    val score = PriorityScoring.priorityScore(
                        cvss = cvss,
                        kev = false,
                        epss = 0.0,
                        confidence = "verified"
                    )
                    val evidence = "BANNER $host:$port -> $clean"
                    findings.add(
                        FindingEntity(
                            id = "banner:$host:$port",
                            host = host,
                            port = port,
                            source = "banner",
                            title = "كشف معلومات خدمة $service على المنفذ $port",
                            description = "الخدمة تعرض بانر التعريف: $clean",
                            remediation = if (port in listOf(21, 110, 143)) {
                                "انتقل إلى البديل المشفّر (SFTP/IMAPS/POP3S) وأخفِ معلومات الإصدار."
                            } else {
                                "قلّل معلومات البانر في إعدادات الخدمة لتصعيب الاستطلاع."
                            },
                            cvss = cvss,
                            confidence = "verified",
                            severity = sev,
                            status = "open",
                            priorityScore = score,
                            priorityTier = PriorityScoring.priorityTier(score),
                            evidenceCommand = "TCP banner read $host:$port",
                            evidenceSha256 = PriorityScoring.sha256(evidence)
                        )
                    )
                }
            }

            val risk = when {
                findings.any { it.severity == "medium" } -> RiskLevel.WARNING
                found.isNotEmpty() -> RiskLevel.INFO
                else -> RiskLevel.SAFE
            }
            val summary = if (found.isEmpty()) {
                "لم يتم التقاط أي بانر نصي مكشوف على المنافذ القياسية."
            } else {
                "تم التقاط ${found.size} بانر خدمة (${found.count { it.revealsVersion }} منها يكشف رقم الإصدار)."
            }

            BannerGrabResult(
                host = host,
                items = found,
                findings = findings,
                summary = summary,
                riskLevel = risk
            )
        }
    }

    private fun readBannerSafe(host: String, port: Int): String? {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(host, port), 1500)
                socket.soTimeout = 1500
                if (port == 80 || port == 8080) {
                    val out = socket.getOutputStream()
                    out.write("HEAD / HTTP/1.0\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray())
                    out.flush()
                    val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
                    val lines = mutableListOf<String>()
                    repeat(6) {
                        val line = reader.readLine() ?: return@repeat
                        if (line.startsWith("HTTP/", true) || line.startsWith("Server:", true) || line.startsWith("X-Powered-By:", true)) {
                            lines.add(line.trim())
                        }
                    }
                    lines.joinToString(" | ").ifBlank { null }
                } else {
                    val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
                    reader.readLine()?.trim()?.ifBlank { null }
                }
            }
        } catch (_: Exception) {
            null
        }
    }
}
