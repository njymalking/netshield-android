package com.example.data.forensics

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

internal data class AcquisitionCopyResult(val sizeBytes: Long, val sha256: String)

/** Bounded copy; returns a digest only for a fully read, successfully written stream. */
internal object AcquisitionStreamIntegrity {
    fun copyBounded(
        input: InputStream,
        output: OutputStream,
        maxBytes: Long,
        expectedSize: Long? = null,
        checkActive: () -> Unit = {}
    ): AcquisitionCopyResult {
        require(maxBytes >= 0L)
        require(expectedSize == null || expectedSize >= 0L)
        if (expectedSize != null && expectedSize > maxBytes) throw IOException("Reported size exceeds acquisition limit")
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(32 * 1024)
        var copied = 0L
        while (true) {
            checkActive()
            val n = input.read(buffer)
            if (n == -1) break
            if (n <= 0) throw IOException("Source returned no bytes before EOF")
            if (n.toLong() > maxBytes - copied) throw IOException("Actual source size exceeds acquisition limit")
            output.write(buffer, 0, n)
            digest.update(buffer, 0, n)
            copied += n
        }
        if (expectedSize != null && copied != expectedSize) throw IOException("Source size differs from reported size")
        return AcquisitionCopyResult(copied, digest.digest().joinToString("") { "%02x".format(it) })
    }

    /** Verify each archived entry against the exact expected size and hash.
     * Reject duplicates, extra entries and missing entries. The caller separately
     * compares the complete ZIP byte stream digest (including ZIP directory).
     */
    fun verifyArchive(
        input: InputStream,
        expectedFiles: Map<String, AcquisitionCopyResult>,
        manifest: ByteArray,
        checkActive: () -> Unit = {}
    ) {
        require("manifest.json" !in expectedFiles)
        val manifestHash = MessageDigest.getInstance("SHA-256").digest(manifest)
            .joinToString("") { "%02x".format(it) }
        val pending = (expectedFiles + ("manifest.json" to AcquisitionCopyResult(manifest.size.toLong(), manifestHash))).toMutableMap()
        val discard = object : OutputStream() {
            override fun write(b: Int) = Unit
            override fun write(b: ByteArray, off: Int, len: Int) = Unit
        }
        java.util.zip.ZipInputStream(input).use { zip ->
            while (true) {
                checkActive()
                val entry = zip.nextEntry ?: break
                if (entry.isDirectory) throw IOException("Unexpected directory in acquisition archive")
                val expected = pending.remove(entry.name) ?: throw IOException("Unexpected or duplicate archive entry")
                val actual = copyBounded(zip, discard, expected.sizeBytes, expected.sizeBytes, checkActive)
                if (actual != expected) throw IOException("Archive entry integrity mismatch")
                zip.closeEntry()
            }
        }
        if (pending.isNotEmpty()) throw IOException("Missing expected archive entries")
    }
}
