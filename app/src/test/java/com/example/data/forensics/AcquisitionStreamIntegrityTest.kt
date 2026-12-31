package com.example.data.forensics

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.*
import org.junit.Test

class AcquisitionStreamIntegrityTest {
    @Test fun exactBytesAndHashWithUnknownSize() {
        val output = ByteArrayOutputStream()
        val result = AcquisitionStreamIntegrity.copyBounded(ByteArrayInputStream("abc".toByteArray()), output, 3)
        assertArrayEquals("abc".toByteArray(), output.toByteArray())
        assertEquals(3L, result.sizeBytes)
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result.sha256)
    }

    @Test fun emptyStreamAtZeroLimitIsValid() {
        val result = AcquisitionStreamIntegrity.copyBounded(ByteArrayInputStream(byteArrayOf()), ByteArrayOutputStream(), 0, 0)
        assertEquals(0L, result.sizeBytes)
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", result.sha256)
    }

    @Test fun unknownOversizedStreamFailsWithoutReturningHash() {
        val output = ByteArrayOutputStream()
        assertThrows(IOException::class.java) {
            AcquisitionStreamIntegrity.copyBounded(ByteArrayInputStream(ByteArray(40000)), output, 32768)
        }
        assertEquals(32768, output.size())
    }

    @Test fun reportedSizeMismatchFails() {
        assertThrows(IOException::class.java) {
            AcquisitionStreamIntegrity.copyBounded(ByteArrayInputStream(byteArrayOf(1, 2)), ByteArrayOutputStream(), 10, 3)
        }
    }

    @Test fun inputFailureAfterFirstChunkFails() {
        val input = object : InputStream() {
            var first = true
            override fun read(): Int = throw IOException("single-byte read not expected")
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (!first) throw IOException("source disconnected")
                first = false
                b[off] = 42
                return 1
            }
        }
        assertThrows(IOException::class.java) {
            AcquisitionStreamIntegrity.copyBounded(input, ByteArrayOutputStream(), 10)
        }
    }

    @Test fun outputFailureDoesNotReturnSuccessfulDigest() {
        val output = object : OutputStream() {
            override fun write(b: Int) { throw IOException("destination full") }
        }
        assertThrows(IOException::class.java) {
            AcquisitionStreamIntegrity.copyBounded(ByteArrayInputStream(byteArrayOf(1)), output, 10)
        }
    }

    @Test fun cancellationStopsCopy() {
        assertThrows(java.util.concurrent.CancellationException::class.java) {
            AcquisitionStreamIntegrity.copyBounded(ByteArrayInputStream(byteArrayOf(1)), ByteArrayOutputStream(), 1) {
                throw java.util.concurrent.CancellationException("cancelled")
            }
        }
    }

    private fun zip(vararg entries: Pair<String, ByteArray>): ByteArray {
        val output = ByteArrayOutputStream()
        ZipOutputStream(output).use { zip ->
            entries.forEach { (name, bytes) ->
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        return output.toByteArray()
    }

    @Test fun verifyArchiveRejectsMissingExtraAndChangedEntries() {
        val data = "abc".toByteArray()
        val manifest = "{}".toByteArray()
        val expected = mapOf("a" to AcquisitionStreamIntegrity.copyBounded(ByteArrayInputStream(data), ByteArrayOutputStream(), 3))
        fun verify(bytes: ByteArray) = AcquisitionStreamIntegrity.verifyArchive(ByteArrayInputStream(bytes), expected, manifest)
        verify(zip("a" to data, "manifest.json" to manifest))
        assertThrows(IOException::class.java) { verify(zip("manifest.json" to manifest)) }
        assertThrows(IOException::class.java) { verify(zip("a" to data, "manifest.json" to manifest, "extra" to data)) }
        assertThrows(IOException::class.java) { verify(zip("a" to "abd".toByteArray(), "manifest.json" to manifest)) }
        assertThrows(IOException::class.java) { verify(zip("a" to data, "manifest.json" to "[]".toByteArray())) }
    }
}
