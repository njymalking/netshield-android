package com.example

import com.example.data.forensics.CustodyDocumentExporter
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.util.zip.ZipInputStream
import javax.xml.parsers.DocumentBuilderFactory

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class CustodyDocumentExporterTest {
    private fun ledger(count: Int): String {
        val events = JSONArray()
        repeat(count) { i ->
            events.put(JSONObject().put("sequence", i + 1)
                .put("caseCode", "NS-LAB-001").put("evidenceCode", "EV-001")
                .put("actor", "المحقق").put("notes", "مكان الاستلام & <المخزن>")
                .put("eventHash", "a".repeat(64)).put("previousHash", "b".repeat(64)))
        }
        return JSONObject().put("exportedAtUtc", "2026-12-24T00:00:00Z")
            .put("totalChainEvents", count).put("chainVerified", true)
            .put("events", events).toString()
    }

    private fun unzip(bytes: ByteArray): Map<String, ByteArray> {
        val entries = mutableMapOf<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(bytes)).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                assertFalse(entries.containsKey(entry.name))
                entries[entry.name] = zip.readBytes()
                zip.closeEntry()
            }
        }
        return entries
    }

    @Test fun docxContainsAllArabicEventsAndValidXml() {
        val files = unzip(CustodyDocumentExporter.render(ledger(100), "docx"))
        assertEquals(setOf("[Content_Types].xml", "_rels/.rels", "word/document.xml"), files.keys)
        val factory = DocumentBuilderFactory.newInstance().apply { isNamespaceAware = true }
        files.values.forEach { factory.newDocumentBuilder().parse(ByteArrayInputStream(it)) }
        val document = factory.newDocumentBuilder().parse(ByteArrayInputStream(files.getValue("word/document.xml")))
        val text = document.documentElement.textContent
        assertTrue(text.contains("مكان الاستلام & <المخزن>"))
        assertTrue(text.contains("الحدث رقم 100"))
        assertEquals(100, Regex("بصمة الحدث:").findAll(text).count())
        val ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        assertEquals(101, document.getElementsByTagNameNS(ns, "tbl").length)
        assertEquals(1100, document.getElementsByTagNameNS(ns, "cantSplit").length)
        assertTrue(document.getElementsByTagNameNS(ns, "keepNext").length >= 100)
        assertEquals(101, document.getElementsByTagNameNS(ns, "bidiVisual").length)
        assertTrue(text.contains("الملحق الفني للتوقيع"))
        assertEquals(1, document.getElementsByTagNameNS(ns, "tblHeader").length)
        assertTrue(document.getElementsByTagNameNS("http://schemas.openxmlformats.org/wordprocessingml/2006/main", "bidi").length > 100)
    }

    @Test fun jsonIsPreservedAndReportIncludesLastEvent() {
        val input = ledger(100)
        assertArrayEquals(input.toByteArray(Charsets.UTF_8), CustodyDocumentExporter.render(input, "json"))
        val lines = CustodyDocumentExporter.lines(input)
        assertTrue(lines.contains("الحدث رقم 100"))
        assertEquals(100, lines.count { it.startsWith("الحدث رقم ") })
    }
}
