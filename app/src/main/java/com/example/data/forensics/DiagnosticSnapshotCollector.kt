package com.example.data.forensics

import android.content.Context
import android.net.Uri
import android.os.Build
import com.example.data.local.FindingEntity
import com.example.data.local.ScanRecord
import com.example.data.network.NetworkSnapshot
import com.example.ui.state.ScopeUiState
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedOutputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Collects live, real-time diagnostic & investigative artifacts from NetShield itself
 * (network snapshot, authorized scope allowlist, device metadata, security findings,
 * and scan history) and seals them into a tamper-evident .zip forensic evidence container
 * compatible with ZipEvidenceInspector (manifest.json + per-file SHA-256 + outer SHA-256).
 */
object DiagnosticSnapshotCollector {

    fun collectAndSaveZip(
        context: Context,
        destZipUri: Uri,
        archiveFileName: String,
        snapshot: NetworkSnapshot,
        scopeState: ScopeUiState,
        findings: List<FindingEntity>,
        scanHistory: List<ScanRecord>,
        caseCode: String = "",
        examiner: String = ""
    ): Result<LogicalArchiveResult> = runCatching {
        val nowUtc = utcNow()
        val entries = buildArtifacts(
            nowUtc = nowUtc,
            snapshot = snapshot,
            scopeState = scopeState,
            findings = findings,
            scanHistory = scanHistory,
            caseCode = caseCode,
            examiner = examiner
        )

        val manifestFiles = mutableListOf<AcquiredFileMeta>()
        var totalUncompressed = 0L

        context.contentResolver.openOutputStream(destZipUri)?.use { rawOut ->
            ZipOutputStream(BufferedOutputStream(rawOut)).use { zos ->
                for ((path, contentBytes) in entries) {
                    val sha = sha256Hex(contentBytes)
                    zos.putNextEntry(ZipEntry(path))
                    zos.write(contentBytes)
                    zos.closeEntry()
                    totalUncompressed += contentBytes.size.toLong()
                    manifestFiles.add(
                        AcquiredFileMeta(
                            archivePath = path,
                            sizeBytes = contentBytes.size.toLong(),
                            lastModifiedUtc = nowUtc,
                            sha256 = sha
                        )
                    )
                }

                val manifestJson = buildManifestJson(nowUtc, caseCode, examiner, manifestFiles)
                zos.putNextEntry(ZipEntry("manifest.json"))
                zos.write(manifestJson.toByteArray(Charsets.UTF_8))
                zos.closeEntry()
                zos.finish()
            }
        } ?: error("تعذّر فتح ملف الوجهة لحفظ لقطة الأدلة.")

        // Re-read saved ZIP to compute verifiable outer SHA-256
        val outerMd = MessageDigest.getInstance("SHA-256")
        var archiveSize = 0L
        val buffer = ByteArray(32 * 1024)
        context.contentResolver.openInputStream(destZipUri)?.use { stream ->
            while (true) {
                val n = stream.read(buffer)
                if (n <= 0) break
                outerMd.update(buffer, 0, n)
                archiveSize += n
            }
        } ?: error("تعذّر إعادة قراءة الحاوية لحساب بصمتها.")

        val outerSha = outerMd.digest().joinToString("") { "%02x".format(it) }
        val manifestJson = buildManifestJson(nowUtc, caseCode, examiner, manifestFiles)
        LogicalArchiveResult(
            fileName = archiveFileName,
            destUri = destZipUri.toString(),
            entryCount = manifestFiles.size,
            totalUncompressedBytes = totalUncompressed,
            archiveSizeBytes = archiveSize,
            outerSha256 = outerSha,
            manifestJson = manifestJson,
            sha256SidecarText = "$outerSha  $archiveFileName\n",
            warnings = emptyList()
        )
    }

    internal fun buildArtifacts(
        nowUtc: String,
        snapshot: NetworkSnapshot,
        scopeState: ScopeUiState,
        findings: List<FindingEntity>,
        scanHistory: List<ScanRecord>,
        caseCode: String,
        examiner: String
    ): List<Pair<String, ByteArray>> {
        val deviceJson = JSONObject().apply {
            put("capturedAtUtc", nowUtc)
            put("manufacturer", Build.MANUFACTURER ?: "unknown")
            put("model", Build.MODEL ?: "unknown")
            put("device", Build.DEVICE ?: "unknown")
            put("androidRelease", Build.VERSION.RELEASE ?: "unknown")
            put("sdkInt", Build.VERSION.SDK_INT)
            put("securityPatch", snapshot.securityPatch)
            put("timezone", TimeZone.getDefault().id)
            put("supportedAbis", JSONArray(Build.SUPPORTED_ABIS?.toList() ?: emptyList<String>()))
        }.toString(2)

        val networkJson = JSONObject().apply {
            put("capturedAtUtc", formatUtc(snapshot.capturedAtMillis))
            put("isConnected", snapshot.isConnected)
            put("transportLabel", snapshot.transportLabel)
            put("isVpnActive", snapshot.isVpnActive)
            put("isValidated", snapshot.isValidated)
            put("isCaptivePortal", snapshot.isCaptivePortal)
            put("isMetered", snapshot.isMetered)
            put("isPrivateDnsActive", snapshot.isPrivateDnsActive)
            put("privateDnsServer", snapshot.privateDnsServer ?: JSONObject.NULL)
            put("interfaceName", snapshot.interfaceName)
            put("ipv4Address", snapshot.ipv4Address)
            put("ipv6Address", snapshot.ipv6Address)
            put("gatewayIp", snapshot.gatewayIp)
            put("dnsServers", JSONArray(snapshot.dnsServers))
            put("mtu", snapshot.mtu)
            put("downstreamKbps", snapshot.downstreamKbps)
            put("upstreamKbps", snapshot.upstreamKbps)
            put("securityScore", snapshot.securityScore)
            put("scoreSummary", snapshot.scoreSummary)
            put("deviceChecks", JSONArray().apply {
                snapshot.deviceChecks.forEach { ch ->
                    put(JSONObject().apply {
                        put("id", ch.id)
                        put("title", ch.title)
                        put("statusText", ch.statusText)
                        put("detail", ch.detail)
                        put("severity", ch.severity.name)
                    })
                }
            })
        }.toString(2)

        val scopeJson = JSONObject().apply {
            put("capturedAtUtc", nowUtc)
            put("failClosedEnforced", scopeState.enforced)
            put("allowedTargetCount", scopeState.allowedTargets.size)
            put("allowedTargets", JSONArray(scopeState.allowedTargets))
        }.toString(2)

        val findingsJson = JSONObject().apply {
            put("capturedAtUtc", nowUtc)
            put("count", findings.size)
            put("findings", JSONArray().apply {
                findings.forEach { f ->
                    put(JSONObject().apply {
                        put("id", f.id)
                        put("host", f.host)
                        put("port", f.port)
                        put("source", f.source)
                        put("title", f.title)
                        put("severity", f.severity)
                        put("priorityTier", f.priorityTier)
                        put("status", f.status)
                        put("description", f.description)
                        put("remediation", f.remediation)
                    })
                }
            })
        }.toString(2)

        val scansJson = JSONObject().apply {
            put("capturedAtUtc", nowUtc)
            put("count", scanHistory.size)
            put("scans", JSONArray().apply {
                scanHistory.take(100).forEach { s ->
                    put(JSONObject().apply {
                        put("id", s.id)
                        put("timestampUtc", formatUtc(s.timestamp))
                        put("type", s.type)
                        put("target", s.target)
                        put("riskLevel", s.riskLevel)
                        put("latencyMs", s.latencyMs)
                        put("summary", s.summary)
                        put("details", s.details)
                    })
                }
            })
        }.toString(2)

        val summaryAr = buildString {
            appendLine("درع الشبكة — ملخص لقطة جمع البيانات الجنائية")
            appendLine("============================================")
            appendLine("وقت الالتقاط (UTC): $nowUtc")
            if (caseCode.isNotBlank()) appendLine("رمز القضية: $caseCode")
            if (examiner.isNotBlank()) appendLine("المحقق: $examiner")
            appendLine()
            appendLine("1) الشبكة الحالية:")
            appendLine("   - الاتصال: ${snapshot.transportLabel} (${if (snapshot.isConnected) "متصل" else "غير متصل"})")
            appendLine("   - IPv4: ${snapshot.ipv4Address}")
            appendLine("   - IPv6: ${snapshot.ipv6Address}")
            appendLine("   - البوابة (Gateway): ${snapshot.gatewayIp}")
            appendLine("   - خوادم DNS: ${snapshot.dnsServers.ifEmpty { listOf("غير متاح") }.joinToString(", ")}")
            appendLine("   - VPN نشط: ${if (snapshot.isVpnActive) "نعم" else "لا"} | DNS خاص: ${if (snapshot.isPrivateDnsActive) "نعم" else "لا"}")
            appendLine("   - تقييم الأمان: ${snapshot.securityScore}/100 — ${snapshot.scoreSummary}")
            appendLine()
            appendLine("2) النطاق المصرّح به (Scope):")
            appendLine("   - الحماية مغلقة افتراضياً (Fail-Closed): ${if (scopeState.enforced) "مفعّلة" else "غير مفعّلة"}")
            appendLine("   - الأهداف المصرّح بها (${scopeState.allowedTargets.size}): ${scopeState.allowedTargets.ifEmpty { listOf("لا توجد") }.joinToString(", ")}")
            appendLine()
            appendLine("3) النتائج والسجلات:")
            appendLine("   - الثغرات والملاحظات المسجّلة: ${findings.size}")
            appendLine("   - سجلات الفحص المحفوظة: ${scanHistory.size}")
        }

        return listOf(
            "summary_ar.txt" to summaryAr.toByteArray(Charsets.UTF_8),
            "device_info.json" to deviceJson.toByteArray(Charsets.UTF_8),
            "network_snapshot.json" to networkJson.toByteArray(Charsets.UTF_8),
            "scope_allowlist.json" to scopeJson.toByteArray(Charsets.UTF_8),
            "findings_report.json" to findingsJson.toByteArray(Charsets.UTF_8),
            "scan_history.json" to scansJson.toByteArray(Charsets.UTF_8)
        )
    }

    private fun buildManifestJson(
        nowUtc: String,
        caseCode: String,
        examiner: String,
        files: List<AcquiredFileMeta>
    ): String = JSONObject().apply {
        put("schema", "netshield-logical-acquisition/1.0")
        put("source", "in-app-diagnostic-collector")
        put("createdAtUtc", nowUtc)
        put("caseCode", caseCode)
        put("examiner", examiner)
        put("fileCount", files.size)
        put("files", JSONArray().apply {
            files.forEach { f ->
                put(JSONObject().apply {
                    put("path", f.archivePath)
                    put("sizeBytes", f.sizeBytes)
                    put("lastModifiedUtc", f.lastModifiedUtc)
                    put("sha256", f.sha256)
                })
            }
        })
        put("warnings", JSONArray())
    }.toString(2)

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun utcNow(): String = formatUtc(System.currentTimeMillis())

    private fun formatUtc(ms: Long): String = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }.format(Date(ms))
}
