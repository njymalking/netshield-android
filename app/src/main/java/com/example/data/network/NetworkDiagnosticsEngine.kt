package com.example.data.network

import com.example.data.local.RiskLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class ReachabilityResult(
    val host: String,
    val resolvedIps: List<String>,
    val dnsLatencyMs: Long,
    val tcpLatencyMs: Long,
    val reachedPort: Int?,
    val isReachable: Boolean,
    val summary: String,
    val riskLevel: RiskLevel
)

data class PortSpec(
    val port: Int,
    val service: String,
    val isSensitive: Boolean,
    val note: String
)

data class PortScanItem(
    val spec: PortSpec,
    val isOpen: Boolean,
    val latencyMs: Long
)

data class PortScanResult(
    val host: String,
    val resolvedIp: String,
    val items: List<PortScanItem>,
    val durationMs: Long,
    val riskLevel: RiskLevel,
    val summary: String
)

data class SslInspectionResult(
    val host: String,
    val protocol: String,
    val cipherSuite: String,
    val subject: String,
    val issuer: String,
    val validFrom: String,
    val validUntil: String,
    val daysRemaining: Long,
    val sanCount: Int,
    val isValid: Boolean,
    val riskLevel: RiskLevel,
    val summary: String
)

data class DnsLookupResult(
    val host: String,
    val ipv4Addresses: List<String>,
    val ipv6Addresses: List<String>,
    val latencyMs: Long,
    val systemDnsLabels: List<String>,
    val summary: String,
    val riskLevel: RiskLevel
)

object NetworkDiagnosticsEngine {

    val commonPorts = listOf(
        PortSpec(21, "FTP", true, "بروتوكول نقل ملفات غير مشفّر؛ يُفضّل SFTP."),
        PortSpec(22, "SSH", false, "إدارة عن بُعد مشفّرة؛ استخدم المصادقة بالمفاتيح."),
        PortSpec(23, "Telnet", true, "خطير: اتصال إداري غير مشفّر ينقل كلمات المرور كنص واضح."),
        PortSpec(25, "SMTP", false, "خادم إرسال البريد الإلكتروني."),
        PortSpec(53, "DNS", false, "خدمة تحليل أسماء النطاقات."),
        PortSpec(80, "HTTP", true, "ويب غير مشفّر؛ يجب التحويل التلقائي إلى HTTPS."),
        PortSpec(110, "POP3", true, "استقبال بريد غير مشفّر؛ استخدم المنفذ 995."),
        PortSpec(143, "IMAP", true, "بريد إلكتروني غير مشفّر؛ استخدم المنفذ 993."),
        PortSpec(443, "HTTPS", false, "اتصال ويب مشفّر بـ TLS."),
        PortSpec(445, "SMB", true, "مشاركة ملفات Windows؛ يجب عدم كشفه للإنترنت العام."),
        PortSpec(993, "IMAPS", false, "بريد IMAP مشفّر عبر TLS."),
        PortSpec(995, "POP3S", false, "بريد POP3 مشفّر عبر TLS."),
        PortSpec(3306, "MySQL", true, "قاعدة بيانات؛ يجب تقييد الوصول إليها داخلياً فقط."),
        PortSpec(3389, "RDP", true, "سطح مكتب بعيد؛ هدف شائع لهجمات التخمين والفدية."),
        PortSpec(8080, "HTTP-Alt", true, "خدمة ويب أو بروكسي بديلة غير مشفّرة."),
        PortSpec(8443, "HTTPS-Alt", false, "خدمة ويب بديلة مشفّرة.")
    )

    private val knownDnsProviders = mapOf(
        "1.1.1.1" to "Cloudflare DNS",
        "1.0.0.1" to "Cloudflare DNS",
        "8.8.8.8" to "Google Public DNS",
        "8.8.4.4" to "Google Public DNS",
        "9.9.9.9" to "Quad9 (حماية أمنية)",
        "149.112.112.112" to "Quad9 (حماية أمنية)",
        "94.140.14.14" to "AdGuard DNS",
        "94.140.15.15" to "AdGuard DNS",
        "208.67.222.222" to "OpenDNS",
        "208.67.220.220" to "OpenDNS"
    )

    fun sanitizeHost(raw: String): String {
        return raw.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
            .substringBefore("?")
            .substringBefore(":")
            .trim()
    }

    suspend fun checkReachability(rawHost: String): Result<ReachabilityResult> = withContext(Dispatchers.IO) {
        val host = sanitizeHost(rawHost)
        if (host.isEmpty()) {
            return@withContext Result.failure(IllegalArgumentException("يرجى إدخال نطاق أو عنوان IP صحيح."))
        }
        runCatching {
            val dnsStart = System.nanoTime()
            val addresses = InetAddress.getAllByName(host)
            val dnsMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - dnsStart).coerceAtLeast(1)
            val ipList = addresses.mapNotNull { it.hostAddress }.distinct()
            val targetAddr = addresses.firstOrNull { it is Inet4Address } ?: addresses.first()

            val probePorts = listOf(443, 80, 53, 22)
            var reachedPort: Int? = null
            var tcpLatency = -1L

            for (port in probePorts) {
                val start = System.nanoTime()
                val ok = try {
                    Socket().use { socket ->
                        socket.connect(InetSocketAddress(targetAddr, port), 1800)
                        true
                    }
                } catch (_: Exception) {
                    false
                }
                if (ok) {
                    reachedPort = port
                    tcpLatency = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start).coerceAtLeast(1)
                    break
                }
            }

            if (reachedPort != null) {
                val risk = if (reachedPort == 443) RiskLevel.SAFE else RiskLevel.INFO
                val summary = "المضيف يستجيب عبر المنفذ $reachedPort بزمن $tcpLatency مللي ثانية"
                ReachabilityResult(
                    host = host,
                    resolvedIps = ipList,
                    dnsLatencyMs = dnsMs,
                    tcpLatencyMs = tcpLatency,
                    reachedPort = reachedPort,
                    isReachable = true,
                    summary = summary,
                    riskLevel = risk
                )
            } else {
                ReachabilityResult(
                    host = host,
                    resolvedIps = ipList,
                    dnsLatencyMs = dnsMs,
                    tcpLatencyMs = -1L,
                    reachedPort = null,
                    isReachable = false,
                    summary = "تم تحليل العنوان لكن المنافذ القياسية (443/80/53/22) لم تستجب.",
                    riskLevel = RiskLevel.WARNING
                )
            }
        }
    }

    suspend fun scanCommonPorts(
        rawHost: String,
        onProgress: (completed: Int, total: Int) -> Unit
    ): Result<PortScanResult> = withContext(Dispatchers.IO) {
        val host = sanitizeHost(rawHost)
        if (host.isEmpty()) {
            return@withContext Result.failure(IllegalArgumentException("يرجى إدخال نطاق أو عنوان IP صحيح."))
        }
        runCatching {
            val startAll = System.nanoTime()
            val addr = InetAddress.getByName(host)
            val ip = addr.hostAddress ?: host
            val semaphore = Semaphore(6)
            val total = commonPorts.size
            var done = 0
            val lock = Any()

            val items = coroutineScope {
                commonPorts.map { spec ->
                    async {
                        semaphore.withPermit {
                            val start = System.nanoTime()
                            val open = try {
                                Socket().use { socket ->
                                    socket.connect(InetSocketAddress(addr, spec.port), 900)
                                    true
                                }
                            } catch (_: Exception) {
                                false
                            }
                            val elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
                            synchronized(lock) {
                                done++
                                onProgress(done, total)
                            }
                            PortScanItem(spec = spec, isOpen = open, latencyMs = elapsed)
                        }
                    }
                }.awaitAll()
            }.sortedBy { it.spec.port }

            val duration = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startAll)
            val openItems = items.filter { it.isOpen }
            val sensitiveOpen = openItems.filter { it.spec.isSensitive }

            val risk = when {
                sensitiveOpen.any { it.spec.port in listOf(23, 445, 3389, 3306) } -> RiskLevel.HIGH
                sensitiveOpen.isNotEmpty() -> RiskLevel.WARNING
                openItems.isNotEmpty() -> RiskLevel.SAFE
                else -> RiskLevel.INFO
            }
            val summary = if (openItems.isEmpty()) {
                "لم يتم رصد أي منافذ مفتوحة من بين $total منفذاً شائعاً."
            } else {
                "تم رصد ${openItems.size} منفذاً مفتوحاً (${sensitiveOpen.size} منها حسّاس)."
            }

            PortScanResult(
                host = host,
                resolvedIp = ip,
                items = items,
                durationMs = duration,
                riskLevel = risk,
                summary = summary
            )
        }
    }

    suspend fun inspectSslTls(rawHost: String): Result<SslInspectionResult> = withContext(Dispatchers.IO) {
        val host = sanitizeHost(rawHost)
        if (host.isEmpty()) {
            return@withContext Result.failure(IllegalArgumentException("يرجى إدخال اسم نطاق صالح مثل cloudflare.com."))
        }
        runCatching {
            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val socket = factory.createSocket() as SSLSocket
            socket.use { ssl ->
                val params = ssl.sslParameters
                params.serverNames = listOf(SNIHostName(host))
                params.endpointIdentificationAlgorithm = "HTTPS"
                ssl.sslParameters = params
                ssl.soTimeout = 5000
                ssl.connect(InetSocketAddress(host, 443), 5000)
                ssl.startHandshake()

                val session = ssl.session
                val protocol = session.protocol ?: "غير معروف"
                val cipher = session.cipherSuite ?: "غير معروف"
                val cert = session.peerCertificates.firstOrNull() as? X509Certificate
                    ?: throw IllegalStateException("تعذّر استخراج شهادة X.509 من الخادم.")

                val dateFormat = SimpleDateFormat("yyyy-MM-dd", Locale.US)
                val now = System.currentTimeMillis()
                val diffMs = cert.notAfter.time - now
                val daysRemaining = TimeUnit.MILLISECONDS.toDays(diffMs)
                val isCurrentlyValid = now in cert.notBefore.time..cert.notAfter.time
                val sanCount = try { cert.subjectAlternativeNames?.size ?: 0 } catch (_: Exception) { 0 }

                val subjectCn = extractCn(cert.subjectX500Principal.name)
                val issuerCn = extractCn(cert.issuerX500Principal.name)

                val weakProtocol = protocol == "TLSv1" || protocol == "TLSv1.1" || protocol.startsWith("SSL")
                val risk = when {
                    !isCurrentlyValid || weakProtocol -> RiskLevel.HIGH
                    daysRemaining < 21 -> RiskLevel.WARNING
                    else -> RiskLevel.SAFE
                }
                val summary = when {
                    !isCurrentlyValid -> "الشهادة منتهية أو غير صالحة حالياً ($protocol)."
                    weakProtocol -> "بروتوكول تشفير قديم ($protocol) — يُنصح بالترقية إلى TLS 1.3."
                    daysRemaining < 21 -> "الشهادة صالحة لكنها تنتهي خلال $daysRemaining يوماً."
                    else -> "شهادة صالحة عبر $protocol — متبقي $daysRemaining يوماً."
                }

                SslInspectionResult(
                    host = host,
                    protocol = protocol,
                    cipherSuite = cipher,
                    subject = subjectCn,
                    issuer = issuerCn,
                    validFrom = dateFormat.format(Date(cert.notBefore.time)),
                    validUntil = dateFormat.format(Date(cert.notAfter.time)),
                    daysRemaining = daysRemaining,
                    sanCount = sanCount,
                    isValid = isCurrentlyValid,
                    riskLevel = risk,
                    summary = summary
                )
            }
        }
    }

    suspend fun lookupDns(rawHost: String, systemDns: List<String>): Result<DnsLookupResult> =
        withContext(Dispatchers.IO) {
            val host = sanitizeHost(rawHost)
            if (host.isEmpty()) {
                return@withContext Result.failure(IllegalArgumentException("يرجى إدخال اسم نطاق صالح."))
            }
            runCatching {
                val start = System.nanoTime()
                val addresses = InetAddress.getAllByName(host)
                val latency = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start).coerceAtLeast(1)

                val v4 = addresses.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }.distinct()
                val v6 = addresses.filter { it !is Inet4Address }
                    .mapNotNull { it.hostAddress?.substringBefore("%") }
                    .distinct()

                val dnsLabels = systemDns.map { server ->
                    val known = knownDnsProviders[server]
                    if (known != null) "$server ($known)" else server
                }

                val summary = "تم العثور على ${v4.size} سجل IPv4 و ${v6.size} سجل IPv6 خلال $latency مللي ثانية."
                DnsLookupResult(
                    host = host,
                    ipv4Addresses = v4,
                    ipv6Addresses = v6,
                    latencyMs = latency,
                    systemDnsLabels = dnsLabels,
                    summary = summary,
                    riskLevel = RiskLevel.INFO
                )
            }
        }

    private fun extractCn(dn: String): String {
        val parts = dn.split(",")
        val cn = parts.firstOrNull { it.trim().startsWith("CN=", ignoreCase = true) }
            ?.trim()
            ?.substringAfter("=")
        val org = parts.firstOrNull { it.trim().startsWith("O=", ignoreCase = true) }
            ?.trim()
            ?.substringAfter("=")
        return cn ?: org ?: dn.take(64)
    }
}
