package com.example.forensics.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import com.example.forensics.core.image.FileRandomAccessEvidence
import java.io.File

class EvidenceHasherTest {
    @Test fun hashesKnownInput() {
        val result = EvidenceHasher.calculate(ByteArrayInputStream("abc".toByteArray()), bufferSize = 4096)
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result.hex)
        assertEquals(3L, result.bytesRead)
    }

    @Test fun hashesRandomAccessEvidenceWithoutChangingSource() {
        val file = File.createTempFile("netshield-hash", ".bin")
        try {
            file.writeBytes("abc".toByteArray())
            val before = file.readBytes()
            FileRandomAccessEvidence(file).use { source ->
                val result = EvidenceHasher.calculate(source, bufferSize = 4096)
                assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result.hex)
                assertEquals(3L, result.bytesRead)
            }
            assertTrue(file.readBytes().contentEquals(before))
        } finally {
            file.delete()
        }
    }

    @Test fun reportsProgressForChunks() {
        val progress = mutableListOf<Long>()
        val data = ByteArray(9000) { 7 }
        val result = EvidenceHasher.calculate(ByteArrayInputStream(data), bufferSize = 4096) { progress += it }
        assertEquals(9000L, result.bytesRead)
        assertEquals(listOf(4096L, 8192L, 9000L), progress)
    }

    @Test fun detectsZipSignature() {
        val detected = FileSignature.detect(byteArrayOf(0x50, 0x4b, 0x03, 0x04))
        assertEquals("ZIP", detected.format)
        assertTrue(detected.confidence == "signature")
    }

    @Test fun doesNotAssumeRawImageIsKnownFromExtension() {
        assertEquals("RAW/Unknown", FileSignature.detect(byteArrayOf(1, 2, 3)).format)
    }
}
