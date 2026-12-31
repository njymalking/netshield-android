package com.example

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import com.example.data.forensics.*
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.SQLiteMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk=[33])
@SQLiteMode(SQLiteMode.Mode.NATIVE)
class ExplorerAndroidTest {
    private val context get()=ApplicationProvider.getApplicationContext<Context>()

    private fun database(vararg statements:String):ByteArray {
        val f=File.createTempFile("demo-",".sqlite",context.cacheDir)
        try {
            SQLiteDatabase.openOrCreateDatabase(f,null).use { db ->
                db.disableWriteAheadLogging()
                for (s in statements) db.execSQL(s)
            }
            return f.readBytes()
        } finally { SQLiteDatabase.deleteDatabase(f) }
    }

    @Test fun browserRecordsAndPrivateCopyCleanup() {
        val db=database("CREATE TABLE urls(id INTEGER PRIMARY KEY,url TEXT)",
            "CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER,visit_time INTEGER)",
            "CREATE TABLE downloads(id INTEGER PRIMARY KEY,target_path TEXT,start_time INTEGER)",
            "INSERT INTO urls VALUES(1,'https://example.invalid/')",
            "INSERT INTO visits VALUES(1,1,13348540800000000)",
            "INSERT INTO downloads VALUES(1,'demo.pdf',13348540800000000)")
        val rows=ExplorerArtifacts.parse(context,"ZIP/Profile/History",db)
        assertEquals(setOf("سجل التصفح","التنزيلات"),rows.map { it.group }.toSet())
        assertTrue(rows.all { it.utc=="2024-01-01T00:00:00Z" })
        val cookies=database("CREATE TABLE cookies(host_key TEXT,name TEXT,value TEXT,creation_utc INTEGER)",
            "INSERT INTO cookies VALUES('example.invalid','demo','secret-cookie',13348540800000000)")
        val row=ExplorerArtifacts.parse(context,"ZIP/Profile/Cookies",cookies).single()
        assertTrue("demo" in row.detail && "secret-cookie" !in row.detail)
        assertFalse(context.cacheDir.listFiles().orEmpty().any { it.name.startsWith("ns-reader-") })
    }

    @Test fun firefoxBookmarksAndVisitTime() {
        val db=database("CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT)",
            "CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY,fk INTEGER,type INTEGER,dateAdded INTEGER)",
            "CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,place_id INTEGER,visit_date INTEGER,visit_type INTEGER)",
            "INSERT INTO moz_places VALUES(1,'https://example.invalid/')",
            "INSERT INTO moz_bookmarks VALUES(1,1,1,1704067200000000)",
            "INSERT INTO moz_historyvisits VALUES(1,1,1704067200000000,7)")
        val rows=ExplorerArtifacts.parse(context,"ZIP/places.sqlite",db)
        assertEquals(3,rows.size)
        assertTrue(rows.all { it.utc=="2024-01-01T00:00:00Z" })
    }

    @Test fun exifOmitsSyntheticUndefinedOrientation() {
        val hex = "ffd8ffe1002845786966000049492a000800000001000f010200060000001a0000000000000044656d6f5800ffd9"
        val jpg = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val row = ExplorerArtifacts.parse(context,"ZIP/camera.jpg",jpg).single()
        assertTrue("DemoX" in row.detail)
        assertFalse("Orientation" in row.detail)
    }

    @Test fun imageScopedArchiveScan() {
        val f=File.createTempFile("sample-",".zip",context.cacheDir)
        try {
            ZipOutputStream(f.outputStream()).use { z ->
                z.putNextEntry(ZipEntry("Android/data/profile/Bookmarks"))
                z.write("""{"roots":{"bar":{"children":[{"name":"demo","url":"https://example.invalid/","type":"url"}]}}}""".toByteArray())
                z.closeEntry()
                z.putNextEntry(ZipEntry("Windows.evtx"))
                z.write("dummy".toByteArray())
                z.closeEntry()
            }
            val bytes=f.readBytes()
            val report=DiskImageAnalyzer.analyze(ByteArrayEvidenceReader(bytes))
            val zip=ZipEvidenceInspector.inspectStream(bytes.inputStream())
            val data=ExplorerReader(context) { false }.read(Uri.fromFile(f),report,zip)
            assertEquals("الإشارات المرجعية",data.traces.single().group)
            assertTrue(data.notes.first().contains("Android"))
            assertTrue(data.files.all { it.hash?.length==64 })
            assertArrayEquals(bytes,f.readBytes())
        } finally { f.delete() }
    }
}
