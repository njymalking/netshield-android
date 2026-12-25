package com.example

import com.example.data.forensics.ExternalAcquisitionArchive
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.util.UUID
import java.util.zip.ZipInputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class ExternalAcquisitionArchiveTest {
    @get:Rule val folder = TemporaryFolder()
    @Test fun catalogExportAndTamperRejection() {
        val id = UUID.randomUUID().toString()
        val dir = folder.newFolder(id)
        val evidence = dir.resolve("evidence.bin")
        evidence.writeText("abc")
        val hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        dir.resolve("acquisition.json").writeText(JSONObject().put("originalName", "test.txt")
            .put("bytes", 3).put("sha256", hash).toString())
        assertEquals(1, ExternalAcquisitionArchive.list(folder.root).size)
        assertEquals(hash, ExternalAcquisitionArchive.verify(folder.root, id).sha256)
        val out = ByteArrayOutputStream()
        ExternalAcquisitionArchive.export(folder.root, id, out)
        val entries = mutableMapOf<String, String>()
        ZipInputStream(out.toByteArray().inputStream()).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                entries[entry.name] = zip.readBytes().toString(Charsets.UTF_8)
                zip.closeEntry()
            }
        }
        assertEquals(setOf("evidence.bin", "acquisition.json", "SHA256SUMS.txt"), entries.keys)
        assertEquals("abc", entries["evidence.bin"])
        assertTrue(entries.getValue("SHA256SUMS.txt").contains(hash))
        evidence.writeText("xyz")
        assertTrue(runCatching { ExternalAcquisitionArchive.verify(folder.root, id) }.isFailure)
        assertTrue(runCatching { ExternalAcquisitionArchive.export(folder.root, id, ByteArrayOutputStream()) }.isFailure)
        assertTrue(runCatching { ExternalAcquisitionArchive.record(folder.root, "../outside") }.isFailure)
    }
}
