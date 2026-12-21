package com.example.forensics.core

import com.example.forensics.core.image.DiskImageAnalyzer
import com.example.forensics.core.image.HexViewer
import com.example.forensics.core.image.FileRandomAccessEvidence
import com.example.forensics.core.image.RandomAccessEvidence
import com.example.forensics.core.image.SignatureScanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.zip.CRC32

class DiskImageAnalyzerTest {
    @Test fun parsesMbrPartitionWithByteAccurateOffsets() {
        val image = ByteArray(100 * 512)
        image[510] = 0x55
        image[511] = 0xaa.toByte()
        val entry = 446
        image[entry + 4] = 0x83.toByte()
        putU32(image, entry + 8, 1)
        putU32(image, entry + 12, 10)

        val result = DiskImageAnalyzer.analyze(ByteArrayEvidence(image), signatureScanLimitBytes = 0)
        assertEquals("MBR", result.partitionScheme)
        assertEquals(1, result.partitions.size)
        assertEquals(1L, result.partitions[0].startLba)
        assertEquals(512L, result.partitions[0].startOffsetBytes)
        assertEquals(5120L, result.partitions[0].lengthBytes)
        assertEquals("Linux filesystem", result.partitions[0].typeName)
        assertTrue(result.partitions[0].warnings.isEmpty())
    }

    @Test fun parsesGptAndChecksCrcs() {
        val image = ByteArray(100 * 512)
        image[510] = 0x55
        image[511] = 0xaa.toByte()
        image[450] = 0xee.toByte()
        putU32(image, 454, 1)
        putU32(image, 458, 99)

        val entries = ByteArray(4 * 128)
        // Linux filesystem type GUID in GPT mixed-endian on-disk representation.
        val typeGuid = byteArrayOf(
            0xaf.toByte(), 0x3d, 0xc6.toByte(), 0x0f, 0x83.toByte(), 0x84.toByte(), 0x72, 0x47,
            0x8e.toByte(), 0x79, 0x3d, 0x69, 0xd8.toByte(), 0x47, 0x7d, 0xe4.toByte()
        )
        System.arraycopy(typeGuid, 0, entries, 0, 16)
        for (i in 0 until 16) entries[16 + i] = (i + 1).toByte()
        putU64(entries, 32, 34)
        putU64(entries, 40, 90)
        val label = "Evidence".toByteArray(Charsets.UTF_16LE)
        System.arraycopy(label, 0, entries, 56, label.size)
        System.arraycopy(entries, 0, image, 2 * 512, entries.size)

        val entriesCrc = CRC32().apply { update(entries) }.value
        val header = ByteArray(512)
        System.arraycopy("EFI PART".toByteArray(Charsets.US_ASCII), 0, header, 0, 8)
        putU32(header, 8, 0x00010000L)
        putU32(header, 12, 92)
        putU64(header, 24, 1)
        putU64(header, 32, 99)
        putU64(header, 40, 34)
        putU64(header, 48, 90)
        putU64(header, 72, 2)
        putU32(header, 80, 4)
        putU32(header, 84, 128)
        putU32(header, 88, entriesCrc)
        putU32(header, 16, CRC32().apply { update(header.copyOfRange(0, 92)) }.value)
        System.arraycopy(header, 0, image, 512, header.size)

        val result = DiskImageAnalyzer.analyze(ByteArrayEvidence(image), signatureScanLimitBytes = 0)
        assertEquals("GPT", result.partitionScheme)
        assertEquals(1, result.partitions.size)
        assertEquals("Evidence", result.partitions[0].label)
        assertEquals(34L * 512, result.partitions[0].startOffsetBytes)
        assertEquals(57L * 512, result.partitions[0].lengthBytes)
        assertTrue(result.warnings.none { it.contains("CRC32 mismatch") })
    }

    @Test fun warnsWhenPartitionExtendsPastEndOfImage() {
        val image = ByteArray(100 * 512)
        image[510] = 0x55
        image[511] = 0xaa.toByte()
        image[450] = 0x83.toByte()
        putU32(image, 454, 90)
        putU32(image, 458, 20)

        val result = DiskImageAnalyzer.analyze(ByteArrayEvidence(image), signatureScanLimitBytes = 0)
        assertTrue(result.partitions.single().warnings.any { it.contains("beyond the image boundary") })
    }

    @Test fun scannerFindsSignatureAcrossChunkBoundary() {
        val image = ByteArray(8192)
        image[4095] = 0xff.toByte()
        image[4096] = 0xd8.toByte()
        image[4097] = 0xff.toByte()
        val hits = SignatureScanner.scan(ByteArrayEvidence(image), limitBytes = 8192, chunkSize = 4096)
        assertTrue(hits.any { it.format == "JPEG" && it.offsetBytes == 4095L })
    }

    @Test fun hexViewerShowsOffsetsAndPrintableBytes() {
        val source = ByteArrayEvidence("AB\u0000Z".toByteArray())
        val lines = HexViewer.render(source, offset = 0, length = 4, bytesPerLine = 8)
        assertEquals(1, lines.size)
        assertEquals(0L, lines[0].offset)
        assertEquals("41 42 00 5A", lines[0].hex)
        assertEquals("AB.Z", lines[0].ascii)
    }

    @Test fun fileReaderUsesReadOnlyRandomAccess() {
        val file = java.io.File.createTempFile("netshield-evidence", ".img")
        try {
            file.writeBytes(byteArrayOf(1, 2, 3, 4, 5))
            val before = file.readBytes()
            FileRandomAccessEvidence(file).use { source ->
                assertEquals(5L, source.sizeBytes)
                assertTrue(source.readAt(2, 2).contentEquals(byteArrayOf(3, 4)))
            }
            assertTrue(file.readBytes().contentEquals(before))
        } finally {
            file.delete()
        }
    }

    @Test fun rejectsOutOfRangeHexReads() {
        val source = ByteArrayEvidence(ByteArray(4))
        val failed = runCatching { HexViewer.render(source, 5, 1) }.isFailure
        assertTrue(failed)
    }

    @Test fun marksOverlappingMbrPartitions() {
        val image = ByteArray(100 * 512)
        image[510] = 0x55
        image[511] = 0xaa.toByte()
        image[450] = 0x83.toByte()
        putU32(image, 454, 10)
        putU32(image, 458, 20)
        image[466] = 0x07
        putU32(image, 470, 20)
        putU32(image, 474, 20)

        val result = DiskImageAnalyzer.analyze(ByteArrayEvidence(image), signatureScanLimitBytes = 0)
        assertEquals(2, result.partitions.size)
        assertTrue(result.partitions.all { partition -> partition.warnings.any { it.contains("overlaps another") } })
    }

    @Test fun identifiesE01ContainerWithoutClaimingToParseIt() {
        val image = ByteArray(4096)
        image[0] = 0x45
        image[1] = 0x56
        image[2] = 0x46
        val result = DiskImageAnalyzer.analyze(ByteArrayEvidence(image), signatureScanLimitBytes = 4096)
        assertTrue(result.warnings.any { it.contains("E01/EVF") && it.contains("not implemented") })
    }

    @Test fun nonPartitionImageIsNotMisidentifiedAsMbr() {
        val result = DiskImageAnalyzer.analyze(ByteArrayEvidence(ByteArray(4096) { 7 }), signatureScanLimitBytes = 0)
        assertEquals("UNRECOGNIZED", result.partitionScheme)
        assertFalse(result.warnings.isEmpty())
    }

    private class ByteArrayEvidence(private val data: ByteArray) : RandomAccessEvidence {
        override val sizeBytes: Long get() = data.size.toLong()
        override fun readAt(offset: Long, length: Int): ByteArray {
            require(offset >= 0 && length >= 0 && offset <= data.size)
            val end = minOf(data.size.toLong(), offset + length).toInt()
            return data.copyOfRange(offset.toInt(), end)
        }
        override fun close() = Unit
    }

    private fun putU32(target: ByteArray, offset: Int, value: Long) {
        for (i in 0 until 4) target[offset + i] = (value ushr (i * 8)).toByte()
    }

    private fun putU64(target: ByteArray, offset: Int, value: Long) {
        for (i in 0 until 8) target[offset + i] = (value ushr (i * 8)).toByte()
    }
}
