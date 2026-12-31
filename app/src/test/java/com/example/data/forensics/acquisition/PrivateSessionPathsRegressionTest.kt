package com.example.data.forensics.acquisition

import android.content.Context
import android.content.ContextWrapper
import androidx.test.core.app.ApplicationProvider
import com.example.data.forensics.acquisition.logical.LogicalSessionLibrary
import com.example.data.forensics.acquisition.usb.UsbImageLibrary
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class PrivateSessionPathsRegressionTest {
    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256")
        .digest(bytes).joinToString("") { "%02x".format(it) }

    private fun fixture(block: (Context, File) -> Unit) {
        val temp = Files.createTempDirectory("netshield-alias").toFile().canonicalFile
        val actual = File(temp, "actual").apply { check(mkdir()) }
        val alias = File(temp, "framework-alias")
        Files.createSymbolicLink(alias.toPath(), actual.toPath())
        val app = ApplicationProvider.getApplicationContext<Context>()
        val context = object : ContextWrapper(app) {
            override fun getFilesDir(): File = alias
        }
        try { block(context, actual) }
        finally {
            Files.deleteIfExists(alias.toPath())
            temp.deleteRecursively()
        }
    }

    private fun logical(root: File): Pair<String, File> {
        val id = UUID.randomUUID().toString()
        val dir = File(File(root, "logical_v2"), id)
        val payload = File(dir, "files/file-000001.bin")
        check(payload.parentFile!!.mkdirs())
        val bytes = byteArrayOf(1, 2, 3)
        payload.writeBytes(bytes)
        File(dir, "manifest.json").writeText(JSONObject().put("schema", "netshield-logical-directory/2")
            .put("sessionId", id).put("fileCount", 1).put("totalBytes", 3).put("skippedCount", 0)
            .put("completeWithinSelection", true).put("files", JSONArray().put(JSONObject()
                .put("storedName", "files/file-000001.bin").put("size", 3).put("sha256", sha(bytes)))).toString())
        return id to payload
    }

    @Test fun logicalSessionListedAndVerifiedThroughFrameworkAlias() = fixture { context, actual ->
        val (id, _) = logical(actual)
        val library = LogicalSessionLibrary(context)
        assertEquals(id, library.list().single().id)
        assertTrue(library.list().single().eligible)
        assertEquals(3L, library.verify(id, {}, {}).size)
        assertEquals(3L, library.verifiedManifest(id, {}).payloadBytes)
    }

    @Test fun usbSessionListedAndVerifiedThroughFrameworkAlias() = fixture { context, actual ->
        val id = UUID.randomUUID().toString()
        val dir = File(File(actual, "usb_lab_images"), id)
        check(dir.mkdirs())
        val bytes = byteArrayOf(4, 5, 6)
        File(dir, "image.img").writeBytes(bytes)
        File(dir, "manifest.json").writeText(JSONObject().put("schema", "netshield-usb-lab/1")
            .put("sessionId", id).put("state", "COMPLETED_VERIFIED").put("imageFile", "image.img")
            .put("expectedBytes", 3).put("bytesWritten", 3).put("bytesVerified", 3)
            .put("writtenSha256", sha(bytes)).put("verifiedSha256", sha(bytes)).toString())
        val library = UsbImageLibrary(context)
        assertTrue(library.list().single().eligible)
        assertEquals(sha(bytes), library.verify(id, {}))
        assertEquals(sha(bytes), library.verifiedManifest(id, {}).imageSha256)
    }

    @Test fun missingManifestRemainsIneligibleWithReason() = fixture { context, actual ->
        val id = UUID.randomUUID().toString()
        check(File(File(actual, "logical_v2"), id).mkdirs())
        val result = LogicalSessionLibrary(context).list().single()
        assertFalse(result.eligible)
        assertEquals("MANIFEST_MISSING", result.reason)
        assertThrows(IllegalArgumentException::class.java) { LogicalSessionLibrary(context).verify(id, {}, {}) }
    }

    @Test fun aliasDoesNotAllowSymlinkPayload() = fixture { context, actual ->
        val (id, payload) = logical(actual)
        val target = File(actual, "outside.bin").apply { writeBytes(payload.readBytes()) }
        check(payload.delete())
        Files.createSymbolicLink(payload.toPath(), target.toPath())
        try {
            val result = LogicalSessionLibrary(context).list().single()
            assertFalse(result.eligible)
            assertEquals("PAYLOAD_LAYOUT_INVALID", result.reason)
            assertThrows(IllegalArgumentException::class.java) { LogicalSessionLibrary(context).verify(id, {}, {}) }
        } finally { Files.deleteIfExists(payload.toPath()) }
    }

    @Test fun redirectedSessionRootIsRefused() = fixture { context, actual ->
        val target = File(actual, "other").apply { check(mkdir()) }
        val link = File(actual, "logical_v2")
        Files.createSymbolicLink(link.toPath(), target.toPath())
        try {
            assertThrows(IllegalArgumentException::class.java) { PrivateSessionPaths.root(context.filesDir, "logical_v2") }
        } finally { Files.deleteIfExists(link.toPath()) }
    }
    @Test fun verifiedPrefixIsNeverRegisteredAsFullMedia() = fixture { context, actual ->
        val id = UUID.randomUUID().toString()
        val dir = File(File(actual, "usb_lab_images"), id)
        check(dir.mkdirs())
        val size = 64L * 1024 * 1024
        val mediaBlocks = 64_000_000_000L / 512
        val image = File(dir, "range.img")
        java.io.RandomAccessFile(image, "rw").use { it.setLength(size) }
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(65536)
        repeat((size / buf.size).toInt()) { digest.update(buf) }
        val hash = digest.digest().joinToString("") { "%02x".format(it) }
        val manifest = JSONObject().put("schema", "netshield-usb-lab/2")
            .put("sessionId", id).put("state", "COMPLETED_VERIFIED").put("imageFile", "range.img")
            .put("captureScope", "PREFIX").put("sourceCapacityBytes", mediaBlocks * 512)
            .put("blockCount", mediaBlocks).put("blockSize", 512).put("startLba", 0)
            .put("capturedBlockCount", size / 512)
            .put("expectedBytes", size).put("bytesWritten", size).put("bytesVerified", size)
            .put("writtenSha256", hash).put("verifiedSha256", hash)
        val file = File(dir, "manifest.json")
        file.writeText(manifest.toString())
        val library = UsbImageLibrary(context)
        assertTrue(library.list().single().eligible)
        assertFalse(library.list().single().full)
        val checked = library.verifiedManifest(id, {})
        assertFalse(checked.complete)
        assertTrue(checked.description().contains("captureScope=PREFIX"))
        file.writeText(manifest.put("captureScope", "FULL").toString())
        assertFalse(library.list().single().eligible)
        file.writeText(manifest.put("captureScope", "PREFIX").put("startLba", 1).toString())
        assertFalse(library.list().single().eligible)
    }
}
