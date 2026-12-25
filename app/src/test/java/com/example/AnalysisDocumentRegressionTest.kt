package com.example
import com.example.data.forensics.CustodyDocumentExporter
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.zip.ZipInputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class AnalysisDocumentRegressionTest {
    @Test fun longMixedContentIsWellFormedAndRowsCanPaginate() {
        val longValue="محتوى ".repeat(1000)+" 😀 & < > "+'\u0001'+'\uFFFF'
        val bytes=CustodyDocumentExporter.renderAnalysis(listOf("درع الشبكة","التسلسل الزمني",
            "رقم 1 | 2026-12-25T00:00:00Z | تحقق","الحدث رقم 1","الملاحظات: "+longValue,
            "البصمة: "+"a".repeat(64)), "docx")
        var xml=""
        ZipInputStream(bytes.inputStream()).use { zip ->
            while(true) {
                val entry=zip.nextEntry ?: break
                if(entry.name=="word/document.xml") xml=zip.readBytes().toString(Charsets.UTF_8)
            }
        }
        assertTrue(xml.contains("😀 &amp; &lt; &gt;"))
        assertFalse(xml.contains('\u0001')); assertFalse(xml.contains('\uFFFF'))
        val factory=javax.xml.parsers.DocumentBuilderFactory.newInstance().apply { isNamespaceAware=true }
        val document=factory.newDocumentBuilder().parse(xml.byteInputStream())
        val ns="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        assertEquals(2,document.getElementsByTagNameNS(ns,"tbl").length)
        assertEquals(1,document.getElementsByTagNameNS(ns,"cantSplit").length)
        assertTrue(xml.contains("<w:jc w:val=\"right\"/>"))
    }
    @Test fun docxContainsArabicAndPartitionTable() {
        val bytes = CustodyDocumentExporter.renderAnalysis(listOf("درع الشبكة — تقرير تحليل صورة أندرويد", "الملخص التنفيذي", "القسم رقم 1", "الاسم: userdata", "الإزاحة: 1048576"), "docx")
        var xml = ""
        ZipInputStream(bytes.inputStream()).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                if (entry.name == "word/document.xml") xml = zip.readBytes().toString(Charsets.UTF_8)
            }
        }
        assertTrue(xml.contains("القسم رقم 1"))
        assertTrue(xml.contains("userdata"))
        assertTrue(xml.contains("<w:tbl>"))
        assertTrue(xml.contains("w:bidi"))
    }
}
