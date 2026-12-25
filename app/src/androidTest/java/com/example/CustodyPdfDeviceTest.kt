package com.example

import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.data.forensics.CustodyDocumentExporter
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.io.ByteArrayInputStream
import java.util.zip.ZipInputStream

@RunWith(AndroidJUnit4::class)
class CustodyPdfDeviceTest {
    @Test fun longArabicLedgerProducesNonBlankPagesAndCompleteZip() {
        val events = JSONArray()
        repeat(40) { i ->
            events.put(JSONObject().put("sequence", i + 1)
                .put("caseCode", "NS-LAB-001").put("actor", "المحقق")
                .put("notes", "تسليم الدليل إلى مخزن الأدلة الرقمية")
                .put("eventHash", "a".repeat(64)))
        }
        val json = JSONObject().put("exportedAtUtc", "2026-12-24T00:00:00Z")
            .put("totalChainEvents", 40).put("chainVerified", true)
            .put("events", events).toString()
        val files = mutableMapOf<String, ByteArray>()
        ZipInputStream(ByteArrayInputStream(CustodyDocumentExporter.render(json, "zip"))).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                assertFalse(files.containsKey(entry.name))
                files[entry.name] = zip.readBytes()
                zip.closeEntry()
            }
        }
        assertEquals(setOf("custody.json", "custody.pdf", "custody.docx", "Verification-Guide.txt", "SHA256SUMS.txt"), files.keys)
        val manifest = files.getValue("SHA256SUMS.txt").toString(Charsets.UTF_8).trim().lines()
        assertEquals(files.size - 1, manifest.size)
        for (line in manifest) {
            val name = line.substringAfter("  ")
            val digest = java.security.MessageDigest.getInstance("SHA-256").digest(files.getValue(name))
            assertEquals(line.substringBefore("  "), digest.joinToString("") { "%02x".format(it.toInt() and 255) })
        }
        assertArrayEquals(json.toByteArray(Charsets.UTF_8), files.getValue("custody.json"))
        assertTrue(files.getValue("custody.docx").size > 100)
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val file = File.createTempFile("custody-test", ".pdf", context.cacheDir)
        try {
            file.writeBytes(files.getValue("custody.pdf"))
            PdfRenderer(ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)).use { renderer ->
                assertTrue(renderer.pageCount > 1)
                for (i in 0 until renderer.pageCount) {
                    renderer.openPage(i).use { page ->
                        val bitmap = Bitmap.createBitmap(page.width, page.height, Bitmap.Config.ARGB_8888)
                        try {
                            bitmap.eraseColor(Color.WHITE)
                            page.render(bitmap, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                            val pixels = IntArray(bitmap.width * bitmap.height)
                            bitmap.getPixels(pixels, 0, bitmap.width, 0, 0, bitmap.width, bitmap.height)
                            val bodyPixels=(48 until minOf(792,bitmap.height)).sumOf { y ->
                                (44 until minOf(551,bitmap.width)).count { x ->
                                    val pixel=pixels[y*bitmap.width+x]
                                    Color.red(pixel)<180 && Color.alpha(pixel)>0
                                }
                            }
                            assertTrue("Blank report body on page ${i + 1}",bodyPixels>100)
                        } finally { bitmap.recycle() }
                    }
                }
            }
        } finally { file.delete() }
    }
}
