package com.example.data.forensics

import com.example.data.local.CustodyEventEntity
import com.example.data.local.CustodyVerificationResult
import com.example.data.local.EvidenceEntity
import com.example.data.local.EvidenceIntegrity
import com.example.data.local.FindingEntity
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

enum class CorrelationSeverity(val labelAr: String, val rank: Int) {
    CRITICAL("حرج", 4),
    HIGH("عالي", 3),
    MEDIUM("متوسط", 2),
    INFO("معلومة", 1)
}

data class CorrelationAlert(
    val id: String,
    val title: String,
    val severity: CorrelationSeverity,
    val sourceModules: String,
    val detail: String,
    val recommendation: String
)

data class CorrelationReport(
    val generatedAtUtc: String,
    val alerts: List<CorrelationAlert>,
    val criticalCount: Int,
    val highCount: Int,
    val mediumCount: Int
)

/**
 * Deterministic cross-module correlation engine (Stages 11–12).
 * Correlates findings, evidence integrity, custody chain checks, disk geometry,
 * signature hits, and NTFS metadata disagreements without fabricating claims.
 */
object ForensicCorrelationEngine {

    fun correlate(
        evidence: List<EvidenceEntity>,
        custodyEvents: List<CustodyEventEntity>,
        chainVerification: CustodyVerificationResult?,
        findings: List<FindingEntity>,
        diskReport: DiskImageAnalysisReport?,
        deepReport: DeepFilesystemReport?,
        fat32ForensicReport: Fat32ForensicReport? = null
    ): CorrelationReport {
        val alerts = mutableListOf<CorrelationAlert>()

        // 1. Chain-of-custody breakage
        if (chainVerification != null && !chainVerification.isValid) {
            alerts.add(
                CorrelationAlert(
                    id = "custody:broken",
                    title = "انقطاع أو تلاعب في سلسلة الحيازة",
                    severity = CorrelationSeverity.CRITICAL,
                    sourceModules = "Custody Ledger",
                    detail = chainVerification.reason,
                    recommendation = "أوقف التصدير فوراً وراجع النسخة الاحتياطية وسجل الوصول المادي للجهاز."
                )
            )
        }

        // 2. Evidence SHA-256 integrity mismatch or missing source
        evidence.forEach { ev ->
            when (EvidenceIntegrity.fromStored(ev.integrityStatus)) {
                EvidenceIntegrity.MISMATCH -> alerts.add(
                    CorrelationAlert(
                        id = "ev:mismatch:${ev.id}",
                        title = "تباين بصمة SHA-256 للدليل ${ev.evidenceCode}",
                        severity = CorrelationSeverity.CRITICAL,
                        sourceModules = "Evidence + SHA-256",
                        detail = "البصمة الحالية لا تطابق البصمة المرجعية المسجّلة للدليل (${ev.label}).",
                        recommendation = "اعزل المصدر الأصلي وقارن بالنسخة المرجعية المختومة."
                    )
                )
                EvidenceIntegrity.MISSING_SOURCE -> alerts.add(
                    CorrelationAlert(
                        id = "ev:missing:${ev.id}",
                        title = "تعذّر الوصول إلى مصدر الدليل ${ev.evidenceCode}",
                        severity = CorrelationSeverity.MEDIUM,
                        sourceModules = "Evidence SAF",
                        detail = "تم نقل الملف أو إلغاء صلاحية القراءة للدليل (${ev.label}).",
                        recommendation = "أعد ربط الدليل عبر منتقي النظام وتحقق من البصمة المرجعية."
                    )
                )
                EvidenceIntegrity.UNVERIFIED -> if (ev.sha256.isBlank()) {
                    alerts.add(
                        CorrelationAlert(
                            id = "ev:nohash:${ev.id}",
                            title = "دليل مسجّل بدون بصمة مرجعية (${ev.evidenceCode})",
                            severity = CorrelationSeverity.INFO,
                            sourceModules = "Evidence",
                            detail = "الدليل (${ev.label}) لا يملك بصمة SHA-256 أولية للتحقق المستقبلي.",
                            recommendation = "احسب بصمة SHA-256 وسجّلها عند الاستلام."
                        )
                    )
                }
                EvidenceIntegrity.VERIFIED -> Unit
            }
        }

        // 3. Custody transfer gaps: evidence with zero custody events
        val evidencedIds = custodyEvents.mapNotNull { it.evidenceId }.toSet()
        evidence.filter { it.id !in evidencedIds }.forEach { ev ->
            alerts.add(
                CorrelationAlert(
                    id = "gap:${ev.id}",
                    title = "دليل بدون أحداث حيازة (${ev.evidenceCode})",
                    severity = CorrelationSeverity.MEDIUM,
                    sourceModules = "Evidence + Custody",
                    detail = "لم يتم تسجيل حدث جمع أو إيداع للدليل (${ev.label}) في سلسلة الحيازة.",
                    recommendation = "وثّق حدث الاستلام الأولي وموقع الحفظ."
                )
            )
        }

        // 4. Disk geometry & GPT CRC32 anomalies
        diskReport?.gptHeader?.let { gpt ->
            if (!gpt.headerCrcValid || !gpt.partitionArrayCrcValid) {
                alerts.add(
                    CorrelationAlert(
                        id = "disk:gpt_crc",
                        title = "فشل التحقق من GPT CRC32",
                        severity = CorrelationSeverity.HIGH,
                        sourceModules = "Disk Analyzer",
                        detail = "ترويسة GPT أو مصفوفة الأقسام غير مطابقة لـ CRC32 — احتمال تلف أو تعديل.",
                        recommendation = "قارن برأس GPT الاحتياطي وأعد التحقق من سلامة صورة القرص."
                    )
                )
            }
        }
        diskReport?.warnings?.forEachIndexed { idx, warn ->
            if (warn.contains("تداخل") || warn.contains("يتجاوز")) {
                alerts.add(
                    CorrelationAlert(
                        id = "disk:warn:$idx",
                        title = "خلل في هندسة جدول الأقسام",
                        severity = CorrelationSeverity.HIGH,
                        sourceModules = "Disk Analyzer",
                        detail = warn,
                        recommendation = "تحقق من حجم القطاع الصحيح (512 أو 4096) وراجع مخطط الأقسام يدوياً."
                    )
                )
            }
        }

        // 5. NTFS $SI vs $FN timestamp disagreements (Stages 10 -> 11)
        deepReport?.ntfsStreams?.forEach { stream ->
            val disagreements = stream.timeline.filter { it.timestampDisagreement }
            if (disagreements.isNotEmpty()) {
                val sample = disagreements.take(3).joinToString(", ") { "${it.fileName} (MFT #${it.mftRecordNumber})" }
                alerts.add(
                    CorrelationAlert(
                        id = "ntfs:timestomp:${stream.volumeOffset}",
                        title = "اختلاف طوابع زمنية بين \$SI و\$FN (${disagreements.size} سجل)",
                        severity = CorrelationSeverity.HIGH,
                        sourceModules = "NTFS Timeline",
                        detail = "أمثلة: $sample. هذه ملاحظة وصفية وقد تنتج عن نقل مشروع أو تعديل زمني.",
                        recommendation = "طابق الطوابع الزمنية مع السجلات الأخرى و\$LogFile قبل استخلاص أي استنتاج."
                    )
                )
            }
        }

        // 5b. FAT32 deleted entries & MAC timestamp anomalies
        fat32ForensicReport?.let { fat ->
            if (fat.totalDeleted > 0) {
                val sampleNames = fat.volumes.flatMap { it.entries }.filter { it.isDeleted }
                    .take(3).joinToString(", ") { it.displayName }
                alerts.add(
                    CorrelationAlert(
                        id = "fat32:deleted",
                        title = "ملفات محذوفة مكتشفة في FAT32 (${fat.totalDeleted})",
                        severity = CorrelationSeverity.MEDIUM,
                        sourceModules = "FAT32 Forensics",
                        detail = "أمثلة: $sampleNames. يمكن محاولة الاسترداد التجريبي من تبويب FAT32/NTFS.",
                        recommendation = "استخرج الملفات المحذوفة فوراً للقراءة فقط واحسب بصمتها قبل الكتابة على أي وسيط."
                    )
                )
            }
            if (fat.totalAnomalies > 0) {
                val sampleNames = fat.volumes.flatMap { it.entries }.filter { it.timestampAnomaly }
                    .take(3).joinToString(", ") { it.displayName }
                alerts.add(
                    CorrelationAlert(
                        id = "fat32:mac_anomaly",
                        title = "شذوذ في الطوابع الزمنية MAC في FAT32 (${fat.totalAnomalies})",
                        severity = CorrelationSeverity.HIGH,
                        sourceModules = "FAT32 Metadata",
                        detail = "تاريخ التعديل أقدم من تاريخ الإنشاء في: $sampleNames (قد ينتج عن نسخ الملف أو تعديل الزمن).",
                        recommendation = "قارن بيانات الملف ومحتواه مع السجلات الأخرى."
                    )
                )
            }
        }

        // 6. Cross-link high-severity network/device findings
        val criticalFindings = findings.filter {
            it.status == "open" && (it.severity.equals("CRITICAL", true) || it.priorityTier == "P0" || it.priorityTier == "P1")
        }
        if (criticalFindings.isNotEmpty()) {
            alerts.add(
                CorrelationAlert(
                    id = "findings:open_high",
                    title = "ثغرات مفتوحة ذات أولوية عالية (${criticalFindings.size})",
                    severity = CorrelationSeverity.HIGH,
                    sourceModules = "Findings + Intel",
                    detail = criticalFindings.take(3).joinToString(" • ") { it.title },
                    recommendation = "اربط الأدلة ذات الصلة وتابع المعالجة ضمن خطة الاستجابة للحوادث."
                )
            )
        }

        // 7. Executable / capture artifacts in raw disk signature scan
        val execHits = diskReport?.signatureHits?.filter {
            it.signatureName in setOf("ELF", "PE/MZ", "PCAP (LE)", "PCAP (BE)", "PCAPNG", "SQLite 3")
        }.orEmpty()
        if (execHits.isNotEmpty()) {
            val grouped = execHits.groupingBy { it.signatureName }.eachCount()
                .entries.joinToString(", ") { "${it.key}×${it.value}" }
            alerts.add(
                CorrelationAlert(
                    id = "disk:sig_cluster",
                    title = "مرشحات ملفات حساسة ضمن الصورة ($grouped)",
                    severity = CorrelationSeverity.INFO,
                    sourceModules = "Signature Scan",
                    detail = "رُصدت تواقيع ملفات تنفيذية أو قواعد بيانات أو التقاطات شبكة مرشحة في النطاق المفحوص.",
                    recommendation = "تحقق من البنية الكاملة لكل إزاحة قبل اعتبارها ملفات صالحة."
                )
            )
        }

        val sorted = alerts.sortedByDescending { it.severity.rank }
        val nowUtc = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())

        return CorrelationReport(
            generatedAtUtc = nowUtc,
            alerts = sorted,
            criticalCount = sorted.count { it.severity == CorrelationSeverity.CRITICAL },
            highCount = sorted.count { it.severity == CorrelationSeverity.HIGH },
            mediumCount = sorted.count { it.severity == CorrelationSeverity.MEDIUM }
        )
    }

    fun toJson(report: CorrelationReport): String = buildString {
        appendLine("{")
        appendLine("""  "schema": "netshield-correlation/1.0",""")
        appendLine("""  "generatedAtUtc": "${report.generatedAtUtc}",""")
        appendLine("""  "counts": {"critical": ${report.criticalCount}, "high": ${report.highCount}, "medium": ${report.mediumCount}},""")
        appendLine("""  "limitation": "Heuristic correlation observations only; not proof of attribution or intent.",""")
        appendLine("""  "alerts": [""")
        report.alerts.forEachIndexed { idx, a ->
            val comma = if (idx < report.alerts.lastIndex) "," else ""
            appendLine("""    {"id":"${esc(a.id)}","severity":"${a.severity.name}","source":"${esc(a.sourceModules)}","title":"${esc(a.title)}","detail":"${esc(a.detail)}","recommendation":"${esc(a.recommendation)}"}$comma""")
        }
        appendLine("  ]")
        append("}")
    }

    private fun esc(s: String): String = s
        .replace("\\", "\\\\")
        .replace("\"", "\\\"")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
}
