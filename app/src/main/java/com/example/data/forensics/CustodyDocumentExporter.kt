package com.example.data.forensics

import android.graphics.Color
import android.graphics.pdf.PdfDocument
import android.text.Layout
import android.text.StaticLayout
import android.text.TextDirectionHeuristics
import android.text.TextPaint
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/** Human-readable derivatives of the same exported ledger, not signed documents. */
object CustodyDocumentExporter {
    fun render(json: String, format: String): ByteArray = when (format) {
        "json" -> json.toByteArray(Charsets.UTF_8)
        "pdf" -> pdf(lines(json))
        "docx" -> docx(lines(json))
        "zip" -> archive(mapOf("custody.json" to render(json, "json"), "custody.pdf" to render(json, "pdf"), "custody.docx" to render(json, "docx")))
        else -> error("Unsupported report format")
    }

    internal fun lines(json: String): List<String> {
        val root = JSONObject(json)
        val events = root.getJSONArray("events")
        return buildList {
            add("درع الشبكة — تقرير سلسلة حيازة الدليل الرقمي")
            add("تاريخ التصدير UTC: ${root.getString("exportedAtUtc")}")
            add("الأحداث المصدرة: ${events.length()} من ${root.getInt("totalChainEvents")}")
            add("نتيجة التحقق الداخلي وقت التصدير: ${if (root.getBoolean("chainVerified")) "سليمة" else "غير سليمة"}")
            add("قد يكون السجل مقتطفاً من السلسلة العامة؛ لا يمثل توقيعاً رقمياً على التقرير.")
            root.optJSONObject("headSignature")?.let { sig ->
                add("توقيع رأس عام سابق؛ قد لا يطابق المقتطف أو الرأس الحالي.")
                add("بصمة المفتاح العام: ${sig.optString("publicKeyFingerprintSha256")}")
                add("البيانات الموقعة: ${sig.optString("signedPayload")}")
            }
            val fields = listOf("caseCode" to "القضية", "evidenceCode" to "الدليل", "timestampUtc" to "الوقت UTC", "action" to "الإجراء", "actor" to "المنفذ", "fromHolder" to "المسلّم", "toHolder" to "المستلم", "purpose" to "الغرض", "notes" to "الملاحظات", "previousHash" to "البصمة السابقة", "eventHash" to "بصمة الحدث")
            for (i in 0 until events.length()) {
                val e = events.getJSONObject(i)
                add("الحدث رقم ${e.getLong("sequence")}")
                fields.forEach { (key, label) -> add("$label: ${e.optString(key).ifBlank { "غير مسجل" }}") }
                add("")
            }
            add("سجل كاشف للتلاعب، وليس إثباتاً مستقلاً للهوية أو توقيعاً قانونياً.")
        }
    }

    private fun pdf(lines: List<String>): ByteArray {
        val doc = PdfDocument()
        val out = ByteArrayOutputStream()
        val paint = TextPaint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply { color = Color.rgb(20, 40, 60); textSize = 11f }
        var number = 1
        var page = doc.startPage(PdfDocument.PageInfo.Builder(595, 842, number).create())
        var y = 36f
        try {
            for (line in lines) {
                val layout = StaticLayout.Builder.obtain(line, 0, line.length, paint, 523)
                    .setAlignment(Layout.Alignment.ALIGN_NORMAL)
                    .setTextDirection(TextDirectionHeuristics.RTL).build()
                for (i in 0 until layout.lineCount) {
                    val top = layout.getLineTop(i)
                    val height = layout.getLineBottom(i) - top
                    if (y + height > 800f) {
                        doc.finishPage(page)
                        page = doc.startPage(PdfDocument.PageInfo.Builder(595, 842, ++number).create())
                        y = 36f
                    }
                    val canvas = page.canvas
                    canvas.save()
                    canvas.clipRect(36f, y, 559f, y + height)
                    canvas.translate(36f, y - top)
                    layout.draw(canvas)
                    canvas.restore()
                    y += height
                }
                y += 5f
            }
        } finally { doc.finishPage(page) }
        try { doc.writeTo(out); return out.toByteArray() } finally { doc.close() }
    }

    internal fun xml(s: String): String = s.filter { it >= ' ' || it == '\n' || it == '\t' || it == '\r' }
        .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    private fun docx(lines: List<String>): ByteArray {
        val body = lines.joinToString("") { line ->
            "<w:p><w:pPr><w:bidi/><w:jc w:val=\"right\"/></w:pPr><w:r><w:rPr><w:rtl/></w:rPr><w:t xml:space=\"preserve\">${xml(line)}</w:t></w:r></w:p>"
        }
        return archive(mapOf(
            "[Content_Types].xml" to """<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>""".toByteArray(),
            "_rels/.rels" to """<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>""".toByteArray(),
            "word/document.xml" to """<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>$body<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="900" w:right="900" w:bottom="900" w:left="900"/></w:sectPr></w:body></w:document>""".toByteArray(Charsets.UTF_8)
        ))
    }

    private fun archive(entries: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            entries.forEach { (name, bytes) -> zip.putNextEntry(ZipEntry(name)); zip.write(bytes); zip.closeEntry() }
        }
        return out.toByteArray()
    }
}
