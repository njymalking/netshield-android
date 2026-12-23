package com.example.data.forensics

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.json.JSONObject
import org.json.JSONArray

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ZipValidationRegressionTest {
    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    private fun zip(entries: List<Pair<String, ByteArray>>): ByteArray = ByteArrayOutputStream().use { out ->
        ZipOutputStream(out).use { stream ->
            entries.forEach { (name, bytes) ->
                stream.putNextEntry(ZipEntry(name))
                stream.write(bytes)
                stream.closeEntry()
            }
        }
        out.toByteArray()
    }
    private fun manifest(entries: List<Pair<String, ByteArray>>, incorrectSize: Boolean = false,
                         complete: Boolean = true): ByteArray {
        val files = JSONArray()
        entries.forEach { (name, bytes) ->
            files.put(JSONObject().put("path", name).put("sizeBytes", bytes.size + if (incorrectSize) 1 else 0)
                .put("sha256", sha(bytes)))
        }
        return JSONObject().put("schema", "netshield-logical-acquisition/1.0")
            .put("fileCount", entries.size).put("acquisitionComplete", complete)
            .put("files", files).toString().toByteArray()
    }
    private fun inspect(entries: List<Pair<String, ByteArray>>, files: Int = 3, per: Long = 32, total: Long = 64) =
        ZipEvidenceInspector.inspectBounded(ByteArrayInputStream(zip(entries)), files, per, total)

    @Test fun exactFileAndByteLimitsStillReadManifest() {
        val entries = (1..500).map { "file-$it" to byteArrayOf(1) }
        val r = inspect(entries + ("manifest.json" to manifest(entries)), 500, 1, 500)
        assertTrue(r.scanComplete)
        assertTrue(r.contentsMatchManifest)
        assertEquals(500, r.verifiedCount)
    }
    @Test fun overLimitStopsWithoutHashingPartialOrLaterEntries() {
        val r = inspect(listOf("large" to ByteArray(100000), "later" to byteArrayOf(1)), per = 16)
        assertFalse(r.scanComplete)
        assertTrue(r.entries.isEmpty())
        assertFalse(r.contentsMatchManifest)
    }
    @Test fun totalLimitAndCountLimitFailClosed() {
        val entries = listOf("a" to ByteArray(3), "b" to ByteArray(3))
        assertFalse(inspect(entries, total = 5).scanComplete)
        assertFalse(inspect(entries, files = 1).scanComplete)
    }
    @Test fun identicalHashWithWrongSizeIsMismatch() {
        val entries = listOf("a" to byteArrayOf(1))
        val r = inspect(entries + ("manifest.json" to manifest(entries, incorrectSize = true)))
        assertEquals(1, r.mismatchCount)
        assertFalse(r.contentsMatchManifest)
    }
    @Test fun partialManifestCannotClaimOverallSuccess() {
        val entries = listOf("a" to byteArrayOf(1))
        val r = inspect(entries + ("manifest.json" to manifest(entries, complete = false)))
        assertEquals(1, r.verifiedCount)
        assertFalse(r.contentsMatchManifest)
    }
    @Test fun malformedManifestAndAliasedNamesFailClosed() {
        val entries = listOf("a" to byteArrayOf(1))
        val invalid = inspect(entries + ("manifest.json" to "invalid".toByteArray()))
        assertTrue(invalid.manifestEncountered)
        assertFalse(invalid.contentsMatchManifest)
        assertFalse(inspect(entries + ("./a" to byteArrayOf(2))).scanComplete)
    }
    @Test fun directoryDataAndTooManyDirectoryHeadersAreBounded() {
        assertFalse(inspect(listOf("folder/" to byteArrayOf(1))).scanComplete)
        assertFalse(inspect((1..4).map { "folder$it/" to byteArrayOf() }, files = 1).scanComplete)
    }
    @Test fun extractPrefixDoesNotClaimFullFile() {
        val (bytes, note) = ZipEvidenceInspector.extractEntryBytes(
            ByteArrayInputStream(zip(listOf("large" to ByteArray(100000)))), "large", 16)
        assertEquals(16, bytes.size)
        assertTrue(note.contains("فقط"))
    }
}
