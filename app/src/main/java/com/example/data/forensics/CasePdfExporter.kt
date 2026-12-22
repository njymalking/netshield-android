package com.example.data.forensics

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.net.Uri
import android.text.Layout
import android.text.StaticLayout
import android.text.TextDirectionHeuristics
import android.text.TextPaint
import com.example.data.local.CaseEntity
import com.example.data.local.CasePriority
import com.example.data.local.CaseStatus
import com.example.data.local.CustodyAction
import com.example.data.local.CustodyEventEntity
import com.example.data.local.CustodyVerificationResult
import com.example.data.local.EvidenceEntity
import com.example.data.local.EvidenceIntegrity
import com.example.data.local.EvidenceType
import java.io.OutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Generates a polished, multi-page RTL Arabic PDF case dossier using Android's native
 * PdfDocument + StaticLayout API (zero external PDF library dependencies, full Arabic shaping).
 * Documents the entire case lifecycle: metadata, custody integrity & Keystore signature,
 * evidence register, custody chain timeline, forensic analysis/recovery counts, and correlation alerts.
 */
object CasePdfExporter {
    private const val PAGE_WIDTH = 595   // A4 portrait @ 72 dpi
    private const val PAGE_HEIGHT = 842
    private const val MARGIN_X = 36f
    private const val CONTENT_WIDTH = (PAGE_WIDTH - MARGIN_X * 2).toInt()
    private const val TOP_MARGIN = 44f
    private const val BOTTOM_LIMIT = PAGE_HEIGHT - 54f

    private val colorPrimary = Color.parseColor("#0F172A")
    private val colorAccent = Color.parseColor("#0284C7")
    private val colorSuccess = Color.parseColor("#059669")
    private val colorDanger = Color.parseColor("#DC2626")
    private val colorWarn = Color.parseColor("#D97706")
    private val colorCardBg = Color.parseColor("#F1F5F9")
    private val colorBorder = Color.parseColor("#CBD5E1")
    private val colorMuted = Color.parseColor("#475569")

    fun exportToUri(
        context: Context,
        destUri: Uri,
        forensicCase: CaseEntity,
        evidence: List<EvidenceEntity>,
        custodyEvents: List<CustodyEventEntity>,
        verification: CustodyVerificationResult,
        signature: CustodyHeadSignature? = null,
        diskReport: DiskImageAnalysisReport? = null,
        fat32Report: Fat32ForensicReport? = null,
        exFatReport: ExFatForensicReport? = null,
        ntfsRecoveryReport: NtfsRecoveryReport? = null,
        zipReport: ZipContainerReport? = null,
        correlationReport: CorrelationReport? = null
    ): Result<Unit> = runCatching {
        context.contentResolver.openOutputStream(destUri)?.use { out ->
            writePdf(
                out = out,
                forensicCase = forensicCase,
                evidence = evidence,
                custodyEvents = custodyEvents,
                verification = verification,
                signature = signature,
                diskReport = diskReport,
                fat32Report = fat32Report,
                exFatReport = exFatReport,
                ntfsRecoveryReport = ntfsRecoveryReport,
                zipReport = zipReport,
                correlationReport = correlationReport
            )
        } ?: error("تعذّر فتح ملف الوجهة لحفظ تقرير PDF.")
    }

    fun writePdf(
        out: OutputStream,
        forensicCase: CaseEntity,
        evidence: List<EvidenceEntity>,
        custodyEvents: List<CustodyEventEntity>,
        verification: CustodyVerificationResult,
        signature: CustodyHeadSignature? = null,
        diskReport: DiskImageAnalysisReport? = null,
        fat32Report: Fat32ForensicReport? = null,
        exFatReport: ExFatForensicReport? = null,
        ntfsRecoveryReport: NtfsRecoveryReport? = null,
        zipReport: ZipContainerReport? = null,
        correlationReport: CorrelationReport? = null
    ) {
        val doc = PdfDocument()
        val writer = PdfPageWriter(doc, forensicCase.caseCode)
        val generatedUtc = utcNow()

        try {
            // ── Header Banner ──
            writer.drawBanner(
                title = "درع الشبكة — تقرير التحقيق الجنائي الرقمي",
                subtitle = "${forensicCase.caseCode}  |  تاريخ التصدير (UTC): $generatedUtc"
            )

            // ── Section 1: Case Metadata ──
            writer.drawSectionTitle("1. بيانات القضية")
            writer.drawCard(
                lines = listOf(
                    "عنوان القضية: ${forensicCase.title}",
                    "الحالة: ${CaseStatus.fromStored(forensicCase.status).labelAr}   |   الأولوية: ${CasePriority.fromStored(forensicCase.priority).labelAr}   |   مؤرشفة: ${if (forensicCase.isArchived) "نعم" else "لا"}",
                    "المحقق المسؤول: ${forensicCase.investigatorName}",
                    "مرجع التصريح: ${forensicCase.authorizationRef.ifBlank { "غير مدخل" }}",
                    "الوصف: ${forensicCase.description.ifBlank { "—" }}"
                ),
                borderColor = colorAccent
            )

            // ── Section 2: Integrity Summary & Keystore Signature ──
            writer.drawSectionTitle("2. سلامة سلسلة الحيازة والتوقيع الرقمي")
            val chainColor = if (verification.isValid) colorSuccess else colorDanger
            val summaryLines = mutableListOf(
                "حالة السلسلة: ${if (verification.isValid) "سليمة ومترابطة ✓" else "تحذير: كسر أو تلاعب!"}",
                "عدد الأدلة المسجلة: ${evidence.size}   |   عدد أحداث الحيازة: ${custodyEvents.size}",
                "التفاصيل: ${verification.reason}"
            )
            if (signature != null) {
                summaryLines.add("توقيع Keystore: ${signature.algorithm} | التحقق المحلي: ${if (signature.verifiedLocally) "سليم" else "فشل"}")
                summaryLines.add("Key FP: ${signature.publicKeyFingerprintSha256}")
            }
            writer.drawCard(lines = summaryLines, borderColor = chainColor)

            // ── Section 3: Evidence Register ──
            writer.drawSectionTitle("3. سجل الأدلة الرقمية (${evidence.size})")
            if (evidence.isEmpty()) {
                writer.drawBody("لا توجد أدلة رقمية مرتبطة بهذه القضية حتى الآن.", colorMuted)
            } else {
                evidence.forEachIndexed { idx, ev ->
                    val status = EvidenceIntegrity.fromStored(ev.integrityStatus).labelAr
                    val typeLabel = EvidenceType.fromStored(ev.type).labelAr
                    val cardBorder = when (EvidenceIntegrity.fromStored(ev.integrityStatus)) {
                        EvidenceIntegrity.VERIFIED -> colorSuccess
                        EvidenceIntegrity.MISMATCH -> colorDanger
                        EvidenceIntegrity.MISSING_SOURCE -> colorWarn
                        EvidenceIntegrity.UNVERIFIED -> colorBorder
                    }
                    writer.drawCard(
                        lines = listOf(
                            "${idx + 1}. ${ev.evidenceCode} — ${ev.label}",
                            "النوع: $typeLabel   |   الحالة: $status   |   الحجم: ${ev.fileSizeBytes} B",
                            "اسم الملف: ${ev.fileName.ifBlank { "—" }}   |   التوقيع: ${ev.headerSignature.ifBlank { "—" }}",
                            "SHA-256: ${ev.sha256.ifBlank { "—" }}",
                            "الجامع: ${ev.collectedBy.ifBlank { "—" }}   |   ملاحظات: ${ev.notes.ifBlank { "—" }}"
                        ),
                        borderColor = cardBorder,
                        monoLastLines = 0
                    )
                }
            }

            // ── Section 4: Chain of Custody Timeline ──
            writer.drawSectionTitle("4. سجل سلسلة الحيازة الزمني (${custodyEvents.size})")
            if (custodyEvents.isEmpty()) {
                writer.drawBody("لا توجد أحداث حيازة مسجلة بعد.", colorMuted)
            } else {
                custodyEvents.sortedBy { it.sequence }.forEach { ce ->
                    writer.drawCard(
                        lines = listOf(
                            "#${ce.sequence} — ${CustodyAction.fromStored(ce.action).labelAr}   |   ${ce.timestampUtc}",
                            "المنفّذ: ${ce.actor}   |   من: ${ce.fromHolder.ifBlank { "—" }} ← إلى: ${ce.toHolder.ifBlank { "—" }}",
                            "الغرض: ${ce.purpose.ifBlank { "—" }}   |   ملاحظات: ${ce.notes.ifBlank { "—" }}",
                            "Event Hash: ${ce.eventHash}",
                            "Prev Hash:  ${ce.previousHash.ifBlank { "GENESIS" }}"
                        ),
                        borderColor = colorAccent
                    )
                }
            }

            // ── Section 5: Active Forensic Lab Analysis Summary (if available) ──
            val hasAnalysis = diskReport != null || zipReport != null || correlationReport != null ||
                (fat32Report?.volumes?.isNotEmpty() == true) ||
                (exFatReport?.volumes?.isNotEmpty() == true) ||
                (ntfsRecoveryReport?.volumes?.isNotEmpty() == true)

            if (hasAnalysis) {
                writer.drawSectionTitle("5. ملخص التحليل الجنائي والارتباط")
                diskReport?.let { dr ->
                    writer.drawCard(
                        lines = listOf(
                            "تحليل صورة القرص: ${dr.detectedScheme} | الحجم: ${dr.totalSizeBytes} B | القطاع: ${dr.sectorSize} B",
                            "الأقسام: ${dr.partitions.size} | أنظمة الملفات: ${dr.filesystems.size} | التواقيع المرشحة: ${dr.signatureHits.size}"
                        ),
                        borderColor = colorAccent
                    )
                }
                if ((fat32Report?.volumes?.isNotEmpty() == true) ||
                    (exFatReport?.volumes?.isNotEmpty() == true) ||
                    (ntfsRecoveryReport?.volumes?.isNotEmpty() == true)
                ) {
                    val recLines = mutableListOf<String>()
                    fat32Report?.takeIf { it.volumes.isNotEmpty() }?.let {
                        recLines.add("FAT32 — نشط: ${it.totalActive} | محذوف: ${it.totalDeleted} | شذوذ زمني: ${it.totalAnomalies}")
                    }
                    exFatReport?.takeIf { it.volumes.isNotEmpty() }?.let {
                        recLines.add("exFAT — نشط: ${it.totalActive} | محذوف: ${it.totalDeleted} | شذوذ زمني: ${it.totalAnomalies}")
                    }
                    ntfsRecoveryReport?.takeIf { it.volumes.isNotEmpty() }?.let {
                        recLines.add("NTFS — نشط: ${it.totalActive} | محذوف: ${it.totalDeleted} | تباين \$SI/\$FN: ${it.totalAnomalies}")
                    }
                    writer.drawCard(lines = recLines, borderColor = colorWarn)
                }
                zipReport?.let { zr ->
                    writer.drawCard(
                        lines = listOf(
                            "حاوية الأدلة ZIP — manifest.json: ${if (zr.hasManifest) "موجود" else "غير موجود"} | الملفات: ${zr.entries.size}",
                            "مطابق: ${zr.verifiedCount} | تباين: ${zr.mismatchCount} | غير مدرج: ${zr.unlistedCount} | مفقود: ${zr.missingFromArchive.size}"
                        ),
                        borderColor = if (zr.mismatchCount > 0 || zr.missingFromArchive.isNotEmpty()) colorDanger else colorSuccess
                    )
                }
                correlationReport?.let { cr ->
                    writer.drawCard(
                        lines = listOf(
                            "محرك الارتباط — الملاحظات: ${cr.alerts.size} (حرج: ${cr.criticalCount} | عالي: ${cr.highCount} | متوسط: ${cr.mediumCount})"
                        ) + cr.alerts.take(8).map { a -> "[${a.severity.labelAr}] ${a.title}: ${a.detail}" },
                        borderColor = if (cr.criticalCount > 0) colorDanger else colorWarn
                    )
                }
            }

            // ── Disclaimer ──
            writer.drawSectionTitle("تنويه فني وقانوني")
            writer.drawCard(
                lines = listOf(
                    "سلسلة SHA-256 وسجل الإلحاق فقط (Append-Only) أدوات كاشفة للتلاعب، وليست توقيعاً قانونياً أو طابعاً زمنياً معتمداً من جهة خارجية. يتم جميع عمليات القراءة والتحليل على نسخ أو مصادر للقراءة فقط دون تعديل الدليل الأصلي.",
                    "برمجة وتطوير المهندس نجم الدين الشعبي — تطبيق درع الشبكة (NetShield)"
                ),
                borderColor = colorWarn
            )

            writer.finishCurrentPage()
            doc.writeTo(out)
        } finally {
            doc.close()
        }
    }

    private class PdfPageWriter(
        private val doc: PdfDocument,
        private val caseCode: String
    ) {
        private var pageNumber = 0
        private var page: PdfDocument.Page? = null
        private var canvas: Canvas? = null
        private var y = TOP_MARGIN

        private val titlePaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
            color = colorPrimary
            textSize = 13f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        }
        private val bodyPaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
            color = colorPrimary
            textSize = 9.5f
        }
        private val whiteTitlePaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.WHITE
            textSize = 15f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        }
        private val whiteSubPaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.parseColor("#E2E8F0")
            textSize = 9.5f
        }
        private val footerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = colorMuted
            textSize = 8f
        }
        private val fillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }
        private val strokePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = 1f
        }

        init {
            startNewPage()
        }

        private fun startNewPage() {
            finishCurrentPage()
            pageNumber++
            val info = PdfDocument.PageInfo.Builder(PAGE_WIDTH, PAGE_HEIGHT, pageNumber).create()
            page = doc.startPage(info)
            canvas = page!!.canvas
            y = TOP_MARGIN
        }

        fun finishCurrentPage() {
            val c = canvas ?: return
            val p = page ?: return
            // Draw footer
            strokePaint.color = colorBorder
            c.drawLine(MARGIN_X, PAGE_HEIGHT - 38f, PAGE_WIDTH - MARGIN_X, PAGE_HEIGHT - 38f, strokePaint)
            val footerLeft = "صفحة $pageNumber — $caseCode"
            val footerRight = "برمجة وتطوير المهندس نجم الدين الشعبي"
            c.drawText(footerLeft, MARGIN_X, PAGE_HEIGHT - 24f, footerPaint)
            val rightW = footerPaint.measureText(footerRight)
            c.drawText(footerRight, PAGE_WIDTH - MARGIN_X - rightW, PAGE_HEIGHT - 24f, footerPaint)
            doc.finishPage(p)
            page = null
            canvas = null
        }

        private fun ensureSpace(neededHeight: Float) {
            if (y + neededHeight > BOTTOM_LIMIT) {
                startNewPage()
            }
        }

        fun drawBanner(title: String, subtitle: String) {
            val titleLayout = buildRtlLayout(title, whiteTitlePaint, CONTENT_WIDTH - 24)
            val subLayout = buildRtlLayout(subtitle, whiteSubPaint, CONTENT_WIDTH - 24)
            val h = 16f + titleLayout.height + 6f + subLayout.height + 16f
            ensureSpace(h + 12f)
            val c = canvas!!
            fillPaint.color = colorPrimary
            val rect = RectF(MARGIN_X, y, PAGE_WIDTH - MARGIN_X, y + h)
            c.drawRoundRect(rect, 10f, 10f, fillPaint)
            // Accent bar
            fillPaint.color = colorAccent
            c.drawRoundRect(RectF(PAGE_WIDTH - MARGIN_X - 6f, y, PAGE_WIDTH - MARGIN_X, y + h), 4f, 4f, fillPaint)

            c.save()
            c.translate(MARGIN_X + 8f, y + 14f)
            titleLayout.draw(c)
            c.translate(0f, titleLayout.height + 6f)
            subLayout.draw(c)
            c.restore()
            y += h + 14f
        }

        fun drawSectionTitle(title: String) {
            val layout = buildRtlLayout(title, titlePaint, CONTENT_WIDTH)
            ensureSpace(layout.height + 28f)
            val c = canvas!!
            c.save()
            c.translate(MARGIN_X, y)
            layout.draw(c)
            c.restore()
            y += layout.height + 3f
            strokePaint.color = colorAccent
            c.drawLine(MARGIN_X, y, PAGE_WIDTH - MARGIN_X, y, strokePaint)
            y += 8f
        }

        fun drawBody(text: String, textColor: Int = colorPrimary) {
            bodyPaint.color = textColor
            val layout = buildRtlLayout(text, bodyPaint, CONTENT_WIDTH)
            ensureSpace(layout.height + 8f)
            val c = canvas!!
            c.save()
            c.translate(MARGIN_X, y)
            layout.draw(c)
            c.restore()
            y += layout.height + 6f
            bodyPaint.color = colorPrimary
        }

        fun drawCard(lines: List<String>, borderColor: Int = colorBorder, monoLastLines: Int = 0) {
            val text = lines.joinToString("\n")
            val layout = buildRtlLayout(text, bodyPaint, CONTENT_WIDTH - 24)
            val h = layout.height + 16f
            ensureSpace(h + 8f)
            val c = canvas!!
            fillPaint.color = colorCardBg
            val rect = RectF(MARGIN_X, y, PAGE_WIDTH - MARGIN_X, y + h)
            c.drawRoundRect(rect, 7f, 7f, fillPaint)
            strokePaint.color = borderColor
            c.drawRoundRect(rect, 7f, 7f, strokePaint)
            // Right-edge RTL accent strip
            fillPaint.color = borderColor
            c.drawRect(PAGE_WIDTH - MARGIN_X - 4f, y + 2f, PAGE_WIDTH - MARGIN_X, y + h - 2f, fillPaint)

            c.save()
            c.translate(MARGIN_X + 8f, y + 8f)
            layout.draw(c)
            c.restore()
            y += h + 8f
        }

        private fun buildRtlLayout(text: String, paint: TextPaint, width: Int): StaticLayout =
            StaticLayout.Builder.obtain(text, 0, text.length, paint, width.coerceAtLeast(50))
                .setAlignment(Layout.Alignment.ALIGN_NORMAL)
                .setTextDirection(TextDirectionHeuristics.RTL)
                .setLineSpacing(2f, 1.15f)
                .setIncludePad(false)
                .build()
    }

    private fun utcNow(): String = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }.format(Date())
}
