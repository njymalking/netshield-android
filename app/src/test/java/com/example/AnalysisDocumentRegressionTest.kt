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
