package com.example.forensics.core

import com.example.forensics.core.image.NtfsMftAnalyzer
import com.example.forensics.core.image.RandomAccessEvidence
import org.junit.Assert.*
import org.junit.Test

class NtfsMftAnalyzerTest {
    private class MemoryEvidence(private val bytes: ByteArray) : RandomAccessEvidence {
        override val sizeBytes: Long get() = bytes.size.toLong()
        override fun readAt(offset: Long, length: Int): ByteArray {
            require(offset >= 0 && length >= 0 && offset <= sizeBytes)
            val end = minOf(bytes.size.toLong(), offset + length).toInt()
            return bytes.copyOfRange(offset.toInt(), end)
        }
        override fun close() = Unit
    }

    @Test fun parsesFirstMftRecordFixupsFileNameAndDataRuns() {
        val image = ntfsImage()
        val report = NtfsMftAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        assertEquals(0L, report.recordNumber)
        assertEquals(7, report.sequenceNumber)
        assertTrue(report.inUse)
        assertFalse(report.directory)
        assertEquals(2, report.attributes.size)
        val fileName = report.attributes.single { it.typeName == "FILE_NAME" }
        assertEquals("\$MFT", fileName.fileName)
        val data = report.attributes.single { it.typeName == "DATA" }
        assertTrue(data.nonResident)
        assertEquals(16384L, data.dataSizeBytes)
        assertEquals(1, data.dataRuns.size)
        assertEquals(4L, data.dataRuns.single().clusterCount)
        assertEquals(4L, data.dataRuns.single().startingLcn)
        assertTrue(report.warnings.isEmpty())
    }

    @Test fun rejectsUpdateSequenceMismatch() {
        val image = ntfsImage()
        image[MFT_OFFSET + 510] = 0x00
        image[MFT_OFFSET + 511] = 0x00
        expectFailure("Update Sequence Array mismatch") {
            NtfsMftAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        }
    }

    @Test fun rejectsAttributeLengthBeyondUsedRecordArea() {
        val image = ntfsImage()
        put32(image, MFT_OFFSET + 60, 0x7fffffffL)
        expectFailure("invalid or out-of-bounds length") {
            NtfsMftAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        }
    }

    @Test fun rejectsUnalignedAttributeLength() {
        val image = ntfsImage()
        put32(image, MFT_OFFSET + 60, 100)
        expectFailure("8-byte aligned") {
            NtfsMftAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        }
    }

    @Test fun rejectsMappingPairsThatExceedDeclaredVcnRange() {
        val image = ntfsImage()
        put64(image, MFT_OFFSET + 184, 2)
        expectFailure("exactly cover the attribute VCN range") {
            NtfsMftAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        }
    }

    @Test fun rejectsMappingPairsWithoutTerminator() {
        val image = ntfsImage()
        for (index in 224 until 240) image[MFT_OFFSET + index] = 0x11
        expectFailure("mapping-pairs") {
            NtfsMftAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        }
    }

    @Test fun rejectsDataRunOutsideDeclaredVolume() {
        val image = ntfsImage()
        // The first LCN delta is changed to a value far beyond this synthetic volume.
        image[MFT_OFFSET + 226] = 0x7f
        image[MFT_OFFSET + 227] = 0x7f
        expectFailure("beyond the declared volume boundary") {
            NtfsMftAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        }
    }

    @Test fun rejectsNonNtfsEvidence() {
        val image = ByteArray(4096)
        expectFailure("signature") {
            NtfsMftAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        }
    }

    @Test fun detectsSparseRunWithoutAssigningPhysicalLcn() {
        val image = ntfsImage()
        // Two runs: one physical (4 clusters at LCN 4), then a sparse run of 2 clusters.
        image[MFT_OFFSET + 224] = 0x21
        image[MFT_OFFSET + 225] = 4
        image[MFT_OFFSET + 226] = 4
        image[MFT_OFFSET + 227] = 0
        image[MFT_OFFSET + 228] = 0x01
        image[MFT_OFFSET + 229] = 2
        image[MFT_OFFSET + 230] = 0
        put64(image, MFT_OFFSET + 184, 5)
        val report = NtfsMftAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        val runs = report.attributes.single { it.typeName == "DATA" }.dataRuns
        assertEquals(2, runs.size)
        assertFalse(runs[0].sparse)
        assertTrue(runs[1].sparse)
        assertNull(runs[1].startingLcn)
    }

    private fun ntfsImage(): ByteArray {
        val image = ByteArray(1024 * 1024)
        image[510] = 0x55
        image[511] = 0xaa.toByte()
        "NTFS    ".toByteArray().copyInto(image, 3)
        put16(image, 11, 512)
        image[13] = 8
        put64(image, 40, 2048)
        put64(image, 48, 4)
        put64(image, 56, 8)
        image[64] = 0xf6.toByte()
        image[68] = 0xf6.toByte()
        put64(image, 72, 0x1234)

        val r = MFT_OFFSET
        "FILE".toByteArray().copyInto(image, r)
        put16(image, r + 4, 48)
        put16(image, r + 6, 3)
        put16(image, r + 16, 7)
        put16(image, r + 18, 1)
        put16(image, r + 20, 56)
        put16(image, r + 22, 1)
        put32(image, r + 24, 244)
        put32(image, r + 28, 1024)
        put32(image, r + 44, 0)
        put16(image, r + 48, 0xaaaa)
        put16(image, r + 50, 0x1234)
        put16(image, r + 52, 0x5678)

        // Resident FILE_NAME attribute, value = parent reference + metadata + UTF-16 name.
        put32(image, r + 56, 0x30)
        put32(image, r + 60, 104)
        image[r + 64] = 0
        put16(image, r + 70, 1)
        put32(image, r + 72, 74)
        put16(image, r + 76, 24)
        put32(image, r + 80 + 48, 16384)
        image[r + 80 + 64] = 4
        image[r + 80 + 65] = 1
        "\$MFT".toByteArray(Charsets.UTF_16LE).copyInto(image, r + 80 + 66)

        // Non-resident DATA attribute with one four-cluster run at LCN 4.
        val data = r + 160
        put32(image, data, 0x80)
        put32(image, data + 4, 80)
        image[data + 8] = 1
        put16(image, data + 14, 2)
        put64(image, data + 16, 0)
        put64(image, data + 24, 3)
        put16(image, data + 32, 64)
        put64(image, data + 40, 16384)
        put64(image, data + 48, 16384)
        put64(image, data + 56, 16384)
        image[data + 64] = 0x21
        image[data + 65] = 4
        image[data + 66] = 4
        image[data + 67] = 0
        put32(image, r + 240, 0xffffffffL)

        // The on-disk sector trailers contain the Update Sequence Number.
        put16(image, r + 510, 0xaaaa)
        put16(image, r + 1022, 0xaaaa)
        return image
    }

    private fun expectFailure(messagePart: String, action: () -> Unit) {
        try {
            action()
            fail("Expected failure containing: $messagePart")
        } catch (error: IllegalArgumentException) {
            assertTrue("Unexpected error: ${error.message}", error.message.orEmpty().contains(messagePart, ignoreCase = true))
        }
    }

    private fun put16(b: ByteArray, o: Int, v: Int) {
        b[o] = v.toByte()
        b[o + 1] = (v ushr 8).toByte()
    }
    private fun put32(b: ByteArray, o: Int, v: Long) {
        put16(b, o, v.toInt())
        put16(b, o + 2, (v ushr 16).toInt())
    }
    private fun put64(b: ByteArray, o: Int, v: Long) {
        put32(b, o, v and 0xffffffffL)
        put32(b, o + 4, v ushr 32)
    }

    companion object { private const val MFT_OFFSET = 4 * 4096 }
}
