package com.example.data.forensics

import android.graphics.Color
import android.graphics.Typeface
import android.graphics.Paint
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
        "zip" -> evidenceArchive(json)
        else -> error("Unsupported report format")
    }

    internal fun renderAnalysis(lines: List<String>, format: String): ByteArray = when (format) {
        "pdf" -> pdf(lines)
        "docx" -> docx(lines)
        else -> error("Unsupported analysis document")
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
            add("الملخص التنفيذي")
            add("يوثق التقرير الأحداث المصدرة من سجل الحيازة؛ ولا يثبت وحده سلامة الجهاز المصدر أو هوية المنفذ.")
            val cases = (0 until events.length()).map { events.getJSONObject(it).optString("caseCode") }.filter { it.isNotBlank() }.distinct()
            val evidence = (0 until events.length()).map { events.getJSONObject(it).optString("evidenceCode") }.filter { it.isNotBlank() }.distinct()
            add("القضايا: " + cases.joinToString("، ").ifBlank { "غير مسجل" })
            add("الأدلة: " + evidence.joinToString("، ").ifBlank { "غير مسجل" })
            add("التسلسل الزمني")
            for (i in 0 until events.length()) {
                val event = events.getJSONObject(i)
                val action = when (val raw = event.optString("action")) {
                    "COLLECTED" -> "جمع الدليل"
                    "VERIFIED" -> "التحقق من البصمة"
                    "TRANSFERRED" -> "نقل الحيازة"
                    else -> raw
                }
                add("رقم ${event.optLong("sequence")} | ${event.optString("timestampUtc")} | $action")
            }
            add("تفاصيل الأحداث")
            val fields = listOf("caseCode" to "القضية", "evidenceCode" to "الدليل", "timestampUtc" to "الوقت UTC", "action" to "الإجراء", "actor" to "المنفذ", "fromHolder" to "المسلّم", "toHolder" to "المستلم", "purpose" to "الغرض", "notes" to "الملاحظات", "previousHash" to "البصمة السابقة", "eventHash" to "بصمة الحدث")
            for (i in 0 until events.length()) {
                val e = events.getJSONObject(i)
                add("الحدث رقم ${e.getLong("sequence")}")
                fields.forEach { (key, label) ->
                    val raw = e.optString(key)
                    val value = if (key == "action") when (raw) {
                        "COLLECTED" -> "جمع الدليل"
                        "VERIFIED" -> "التحقق من البصمة"
                        "TRANSFERRED" -> "نقل الحيازة"
                        else -> raw
                    } else raw
                    add("$label: ${value.ifBlank { "غير مسجل" }}")
                }
                add("")
            }
            add("الملحق الفني للتوقيع")
            if (root.optJSONObject("headSignature") == null) add("لا يوجد توقيع مرفق بالسجل المصدر.")
            root.optJSONObject("headSignature")?.let { sig ->
                val last = if (events.length() > 0) events.getJSONObject(events.length() - 1) else null
                val expected = last?.let { "netshield-custody-head/v1|seq=${it.optLong("sequence")}|hash=${it.optString("eventHash")}" }
                add(if (expected != null && sig.optString("signedPayload") == expected && events.length() == root.getInt("totalChainEvents"))
                    "النص الموقّع يطابق رأس السجل الكامل؛ يلزم التحقق المستقل من التوقيع."
                    else "التوقيع لا يثبت اكتمال المقتطف أو مطابقته للرأس الحالي.")
                add("بصمة المفتاح العام: ${sig.optString("publicKeyFingerprintSha256")}")
                add("البيانات الموقعة: ${sig.optString("signedPayload")}")
            }
            add("المراجعة والاعتماد")
            add("اسم المراجع: __________________")
            add("التاريخ: __________________")
            add("التوقيع اليدوي: __________________")
            add("سجل كاشف للتلاعب، وليس إثباتاً مستقلاً للهوية أو توقيعاً قانونياً.")
        }
    }

    private fun pdf(lines: List<String>): ByteArray {
        val doc = PdfDocument()
        val out = ByteArrayOutputStream()
        val navy = Color.rgb(21, 54, 77)
        val chrome = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = navy; textSize = 10f }
        var number = 0
        fun newPage(): PdfDocument.Page {
            val p = doc.startPage(PdfDocument.PageInfo.Builder(595, 842, ++number).create())
            p.canvas.drawRect(36f, 30f, 559f, 33f, chrome)
            p.canvas.drawText("NETSHIELD | DIGITAL FORENSICS", 36f, 22f, chrome)
            p.canvas.drawRect(36f, 804f, 559f, 805f, chrome)
            p.canvas.drawText("NETSHIELD | " + number, 36f, 821f, chrome)
            return p
        }
        fun layout(line: String): StaticLayout {
            val heading = (line.startsWith("الحدث رقم ") || line.startsWith("القسم رقم ")) || (line.startsWith("درع الشبكة") || line in setOf("الملخص التنفيذي", "التسلسل الزمني", "تفاصيل الأحداث", "الملحق الفني للتوقيع", "المراجعة والاعتماد"))
            val technical = line.startsWith("بصمة") || line.startsWith("البصمة") || line.startsWith("البيانات الموقعة")
            val paint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
                color = navy
                textSize = if (heading) 15f else if (technical) 10f else 12f
                typeface = if (heading) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
            }
            return StaticLayout.Builder.obtain(line, 0, line.length, paint, 507)
                .setAlignment(Layout.Alignment.ALIGN_NORMAL)
                .setTextDirection(TextDirectionHeuristics.RTL).build()
        }
        val groups = mutableListOf<MutableList<String>>()
        lines.forEach { line ->
            if (groups.isEmpty() || (line.startsWith("الحدث رقم ") || line.startsWith("القسم رقم ")) || line in setOf("الملخص التنفيذي", "التسلسل الزمني", "تفاصيل الأحداث", "الملحق الفني للتوقيع", "المراجعة والاعتماد")) groups.add(mutableListOf())
            groups.last().add(line)
        }
        var page = newPage()
        var y = 48f
        try {
            for (group in groups) {
                val layouts = group.map { layout(it) }
                val height = layouts.sumOf { it.height + 3 }
                if (height <= 744 && y + height > 792f) {
                    doc.finishPage(page); page = newPage(); y = 48f
                }
                for (l in layouts) {
                    for (i in 0 until l.lineCount) {
                        val top = l.getLineTop(i)
                        val h = l.getLineBottom(i) - top
                        if (y + h > 792f) {
                            doc.finishPage(page); page = newPage(); y = 48f
                        }
                        val canvas = page.canvas
                        canvas.save()
                        canvas.clipRect(44f, y, 551f, y + h)
                        canvas.translate(44f, y - top)
                        l.draw(canvas)
                        canvas.restore()
                        y += h
                    }
                    y += 3f
                }
            }
        } finally { doc.finishPage(page) }
        try { doc.writeTo(out); return out.toByteArray() } finally { doc.close() }
    }

    internal fun xml(s: String): String = buildString {
        var i=0
        while(i<s.length) {
            val cp=Character.codePointAt(s,i)
            if(cp==9 || cp==10 || cp==13 || cp in 0x20..0xd7ff || cp in 0xe000..0xfffd || cp in 0x10000..0x10ffff)
                appendCodePoint(cp)
            else append('\uFFFD')
            i+=Character.charCount(cp)
        }
    }.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    private fun docx(lines: List<String>): ByteArray {
        fun paragraph(line: String, heading: Boolean = false, ltr: Boolean = false): String {
            val size = if (heading) 30 else 22
            val direction = if (ltr) "<w:bidi w:val=\"0\"/>" else "<w:bidi w:val=\"1\"/>"
            val emphasis = if (heading) "<w:b/><w:bCs/>" else ""
            val keep = if (heading) "<w:keepNext/>" else ""
            return """<w:p><w:pPr>$keep$direction<w:spacing w:after="80"/><w:jc w:val="right"/></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/>$emphasis<w:color w:val="15364D"/><w:sz w:val="$size"/><w:szCs w:val="$size"/>${if (ltr) "<w:rtl w:val=\"0\"/>" else "<w:rtl w:val=\"1\"/>"}</w:rPr><w:t xml:space="preserve">${xml(line)}</w:t></w:r></w:p>"""
        }
        val body = buildString {
            var timeline = false
            var inTable = false
            fun closeTable() { if (inTable) { append("</w:tbl>"); inTable = false } }
            for (line in lines) {
                if (line == "التسلسل الزمني") {
                    closeTable()
                    append(paragraph(line, heading = true))
                    append("""<w:tbl><w:tblPr><w:bidiVisual w:val="1"/><w:tblW w:w="5000" w:type="pct"/><w:jc w:val="right"/></w:tblPr><w:tblGrid><w:gridCol w:w="1500"/><w:gridCol w:w="4000"/><w:gridCol w:w="4300"/></w:tblGrid>""")
                    fun row(values: List<String>, header: Boolean) {
                        append("<w:tr>")
                        if (header) append("<w:trPr><w:tblHeader/></w:trPr>")
                        values.forEachIndexed { i, v ->
                            append("<w:tc><w:tcPr>" + (if (header) "<w:shd w:fill=\"EAF0F5\"/>" else "") + "</w:tcPr>" + paragraph(v, ltr = !header && i == 1) + "</w:tc>")
                        }
                        append("</w:tr>")
                    }
                    row(listOf("الرقم", "الوقت UTC", "الإجراء"), true)
                    timeline = true
                } else if (timeline && line.startsWith("رقم ")) {
                    val cells = line.split(" | ", limit = 3)
                    append("<w:tr>" + cells.mapIndexed { i, v -> "<w:tc>" + paragraph(v, ltr = i == 1) + "</w:tc>" }.joinToString("") + "</w:tr>")
                } else if ((line.startsWith("الحدث رقم ") || line.startsWith("القسم رقم "))) {
                    if(timeline) { append("</w:tbl>"); timeline=false }
                    closeTable()
                    append(paragraph(line, heading = true))
                    append("""<w:tbl><w:tblPr><w:bidiVisual w:val="1"/><w:tblW w:w="5000" w:type="pct"/><w:jc w:val="right"/><w:tblBorders><w:top w:val="single" w:sz="4" w:color="CBD5E1"/><w:left w:val="single" w:sz="4" w:color="CBD5E1"/><w:bottom w:val="single" w:sz="4" w:color="CBD5E1"/><w:right w:val="single" w:sz="4" w:color="CBD5E1"/><w:insideH w:val="single" w:sz="4" w:color="CBD5E1"/><w:insideV w:val="single" w:sz="4" w:color="CBD5E1"/></w:tblBorders></w:tblPr><w:tblGrid><w:gridCol w:w="2500"/><w:gridCol w:w="7300"/></w:tblGrid>""")
                    inTable = true
                } else if (inTable && line.contains(": ")) {
                    val label = line.substringBefore(": ")
                    val value = line.substringAfter(": ")
                    val technical = value.isNotBlank() && value.all { it.code in 32..126 }
                    val rowProperties = if (value.length <= 500 && value.count { it == '\n' } <= 4) "<w:trPr><w:cantSplit/></w:trPr>" else ""
                    append("""<w:tr>$rowProperties<w:tc><w:tcPr><w:tcW w:w="2500" w:type="dxa"/><w:shd w:fill="EAF0F5"/></w:tcPr>${paragraph(label + ":")}</w:tc><w:tc><w:tcPr><w:tcW w:w="7300" w:type="dxa"/></w:tcPr>${paragraph(value, ltr = technical)}</w:tc></w:tr>""")
                } else {
                    if (timeline) { append("</w:tbl>"); timeline = false }
                    closeTable()
                    if (line.isNotBlank()) append(paragraph(line, heading = (line.startsWith("درع الشبكة") || line in setOf("الملخص التنفيذي", "التسلسل الزمني", "تفاصيل الأحداث", "الملحق الفني للتوقيع", "المراجعة والاعتماد"))))
                }
            }
            if (timeline) append("</w:tbl>")
            closeTable()
        }
        return archive(mapOf(
            "[Content_Types].xml" to """<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>""".toByteArray(),
            "_rels/.rels" to """<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>""".toByteArray(),
            "word/document.xml" to """<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>$body<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="900" w:right="900" w:bottom="900" w:left="900" w:header="450" w:footer="450" w:gutter="0"/><w:bidi w:val="1"/></w:sectPr></w:body></w:document>""".toByteArray(Charsets.UTF_8)
        ))
    }

    private fun evidenceArchive(json: String): ByteArray {
        val entries = linkedMapOf("custody.json" to render(json, "json"),
            "custody.pdf" to render(json, "pdf"), "custody.docx" to render(json, "docx"))
        val signature = JSONObject(json).optJSONObject("headSignature")
        if (signature != null) {
            entries["Signature.json"] = signature.toString(2).toByteArray(Charsets.UTF_8)
            val key = signature.optString("publicKeyBase64")
            if (key.isNotBlank()) {
                entries["Public-Key.pem"] = ("-----BEGIN PUBLIC KEY-----\n" +
                    key.chunked(64).joinToString("\n") + "\n-----END PUBLIC KEY-----\n").toByteArray(Charsets.UTF_8)
            }
        }
        entries["Verification-Guide.txt"] = """Verify SHA256SUMS.txt against the extracted files.
Use tools/verify_custody.py from the NetShield repository to verify custody.json.
Compare the public key fingerprint with an independently trusted reference.
The checksum manifest is not signed. PDF and DOCX are unsigned derivatives.
A valid ledger signature does not establish legal identity or source-device integrity.
""".toByteArray(Charsets.UTF_8)
        val manifest = entries.entries.joinToString("\n", postfix = "\n") { (name, bytes) ->
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
            digest.joinToString("") { "%02x".format(it.toInt() and 255) } + "  " + name
        }
        entries["SHA256SUMS.txt"] = manifest.toByteArray(Charsets.UTF_8)
        return archive(entries)
    }

    private fun archive(entries: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            entries.forEach { (name, bytes) -> zip.putNextEntry(ZipEntry(name)); zip.write(bytes); zip.closeEntry() }
        }
        return out.toByteArray()
    }
}
