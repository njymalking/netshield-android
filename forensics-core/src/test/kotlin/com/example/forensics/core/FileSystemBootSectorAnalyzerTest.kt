package com.example.forensics.core

import com.example.forensics.core.image.FileSystemBootSectorAnalyzer
import com.example.forensics.core.image.Fat32DirectoryAnalyzer
import com.example.forensics.core.image.RandomAccessEvidence
import org.junit.Assert.*
import org.junit.Test

class FileSystemBootSectorAnalyzerTest {
    private class MemoryEvidence(private val bytes: ByteArray) : RandomAccessEvidence {
        override val sizeBytes get() = bytes.size.toLong()
        override fun readAt(offset: Long, length: Int): ByteArray {
            require(offset >= 0 && length >= 0 && offset <= sizeBytes)
            return bytes.copyOfRange(offset.toInt(), minOf(bytes.size, offset.toInt() + length))
        }
        override fun close() {}
    }

    @Test fun parsesFat32BootMetadata() {
        val image = ByteArray(2 * 1024 * 1024)
        image[510] = 0x55; image[511] = 0xaa.toByte()
        put16(image, 11, 512); image[13] = 8; put16(image, 14, 32); image[16] = 2
        put32(image, 32, 2048); put32(image, 36, 16); put32(image, 44, 2)
        "FAT32   ".toByteArray().copyInto(image, 82)
        "EVIDENCE   ".toByteArray().copyInto(image, 71)
        val report = FileSystemBootSectorAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        assertEquals("FAT32", report.filesystem)
        assertEquals(512, report.bytesPerSector)
        assertEquals(8, report.sectorsPerCluster)
        val fat = report.fat32!!
        assertEquals(2L, fat.rootDirectoryCluster)
        assertEquals("EVIDENCE", fat.volumeLabel)
    }

    @Test fun parsesNtfsBootMetadataAndMftMarker() {
        val image = ByteArray(1024 * 1024)
        image[510] = 0x55; image[511] = 0xaa.toByte()
        "NTFS    ".toByteArray().copyInto(image, 3)
        put16(image, 11, 512); image[13] = 8
        put64(image, 40, 2048); put64(image, 48, 4); put64(image, 56, 8)
        image[64] = 0xf6.toByte(); image[68] = 0xf6.toByte()
        put64(image, 72, 0x1234)
        "FILE".toByteArray().copyInto(image, 4 * 4096)
        val report = FileSystemBootSectorAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        assertEquals("NTFS", report.filesystem)
        val ntfs = report.ntfs!!
        assertEquals(1024, ntfs.fileRecordSizeBytes)
        assertEquals(16384L, ntfs.mftRecordOffsetBytes)
        assertTrue(report.warnings.isEmpty())
    }

    @Test fun rejectsVolumeRangeOutsideImage() {
        val image = ByteArray(512)
        try {
            FileSystemBootSectorAnalyzer.analyze(MemoryEvidence(image), 256, 512)
            fail("Expected range validation failure")
        } catch (expected: IllegalArgumentException) { }
    }

    @Test fun rejectsInvalidFat32Geometry() {
        val image = ByteArray(4096)
        image[510] = 0x55; image[511] = 0xaa.toByte()
        put16(image, 11, 512); image[13] = 3
        try {
            FileSystemBootSectorAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
            fail("Expected invalid cluster geometry")
        } catch (expected: IllegalArgumentException) { }
    }


    @Test fun listsFat32RootDirectoryEntriesReadOnly() {
        val image = fat32Image()
        val rootOffset = 64 * 512
        "REPORT  TXT".toByteArray().copyInto(image, rootOffset)
        image[rootOffset + 11] = 0x20
        put16(image, rootOffset + 26, 3)
        put32(image, rootOffset + 28, 123)
        image[rootOffset + 32] = 0
        put32(image, 32 * 512 + 2 * 4, 0x0fffffff)
        val report = Fat32DirectoryAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong())
        assertEquals(1, report.entries.size)
        assertEquals("REPORT.TXT", report.entries.single().name)
        assertEquals(3L, report.entries.single().firstCluster)
        assertEquals(123L, report.entries.single().sizeBytes)
        assertEquals(rootOffset.toLong(), report.entries.single().entryOffsetBytes)
    }

    @Test fun stopsFat32ClusterChainCycle() {
        val image = fat32Image()
        image.fill(0xe5.toByte(), 64 * 512, 72 * 512)
        image.fill(0xe5.toByte(), 72 * 512, 80 * 512)
        put32(image, 32 * 512 + 2 * 4, 3)
        put32(image, 32 * 512 + 3 * 4, 2)
        val report = Fat32DirectoryAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), maxClusters = 8)
        assertTrue(report.warnings.any { it.contains("cycle", ignoreCase = true) })
        assertEquals(2, report.clustersVisited)
    }

    @Test fun enforcesFat32DirectoryEntryLimit() {
        val image = fat32Image()
        val rootOffset = 64 * 512
        repeat(3) { index ->
            val offset = rootOffset + index * 32
            "FILE$index  TXT".toByteArray().copyInto(image, offset)
            image[offset + 11] = 0x20
        }
        image[rootOffset + 96] = 0
        put32(image, 32 * 512 + 2 * 4, 0x0fffffff)
        val report = Fat32DirectoryAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), maxEntries = 2)
        assertEquals(2, report.entries.size)
        assertTrue(report.truncatedByLimit)
    }

    private fun fat32Image(): ByteArray {
        val image = ByteArray(2 * 1024 * 1024)
        image[510] = 0x55; image[511] = 0xaa.toByte()
        put16(image, 11, 512); image[13] = 8; put16(image, 14, 32); image[16] = 2
        put32(image, 32, 2048); put32(image, 36, 16); put32(image, 44, 2)
        "FAT32   ".toByteArray().copyInto(image, 82)
        return image
    }

    private fun put16(b: ByteArray, o: Int, v: Int) { b[o] = v.toByte(); b[o + 1] = (v ushr 8).toByte() }
    private fun put32(b: ByteArray, o: Int, v: Long) { put16(b, o, v.toInt()); put16(b, o + 2, (v ushr 16).toInt()) }
    private fun put64(b: ByteArray, o: Int, v: Long) { put32(b, o, v and 0xffffffffL); put32(b, o + 4, v ushr 32) }
}
