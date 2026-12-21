package com.example.forensics.core

import com.example.forensics.core.image.NtfsDirectoryIndexAnalyzer
import com.example.forensics.core.image.RandomAccessEvidence
import org.junit.Assert.*
import org.junit.Test

class NtfsDirectoryIndexAnalyzerTest {
    private class MemoryEvidence(private val bytes: ByteArray) : RandomAccessEvidence {
        override val sizeBytes: Long get() = bytes.size.toLong()
        override fun readAt(offset: Long, length: Int): ByteArray {
            require(offset >= 0 && length >= 0 && offset <= sizeBytes)
            val end = minOf(bytes.size.toLong(), offset + length).toInt()
            return bytes.copyOfRange(offset.toInt(), end)
        }
        override fun close() = Unit
    }

    @Test fun parsesResidentIndexRootAndBuildsVerifiedRootedTree() {
        val image = directoryImage(includeAllocation = false)
        val report = NtfsDirectoryIndexAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 16)

        assertTrue(report.mftStreamComplete)
        assertEquals(1, report.directoryRecordsExamined)
        assertEquals(1, report.directoriesWithIndex)
        assertEquals(1, report.rootIndexEntries)
        assertEquals(0, report.allocationBuffersVisited)
        assertEquals(1, report.verifiedLinks)
        assertEquals(0, report.unresolvedLinks)
        assertEquals("VERIFIED", report.entries.single().status)
        assertEquals("hello.txt", report.entries.single().name)
        assertEquals("/", report.tree.first().path)
        assertEquals("/hello.txt", report.tree.single { it.path != "/" }.path)
        assertEquals(6L, report.tree.single { it.path == "/hello.txt" }.recordNumber)
    }

    @Test fun doesNotVerifyDirectoryIndexEntryWithWrongMftSequence() {
        val image = directoryImage(includeAllocation = false, indexSequence = 9)
        val report = NtfsDirectoryIndexAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 16)

        assertEquals("SEQUENCE_MISMATCH", report.entries.single().status)
        assertEquals(0, report.verifiedLinks)
        assertEquals(1, report.unresolvedLinks)
        assertFalse(report.tree.any { it.path == "/hello.txt" })
        assertTrue(report.tree.any { it.path == "/" })
    }

    @Test fun marksReferencesOutsideConfiguredMftEnumerationAsUnresolved() {
        val image = directoryImage(includeAllocation = false)
        val report = NtfsDirectoryIndexAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 6)

        assertEquals("MFT_RECORD_NOT_ENUMERATED", report.entries.single().status)
        assertEquals(0, report.verifiedLinks)
        assertEquals(1, report.unresolvedLinks)
        assertTrue(report.warnings.any { it.contains("configured limit") })
    }

    @Test fun followsAllocatedIndexAllocationBufferAndVerifiesItsEntry() {
        val image = directoryImage(includeAllocation = true, nonResidentBitmap = true)
        val report = NtfsDirectoryIndexAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 16)

        assertEquals(1, report.allocationBuffersVisited)
        assertEquals(1, report.allocationIndexEntries)
        assertEquals(1, report.verifiedLinks)
        assertEquals("INDEX_ALLOCATION", report.entries.single().source)
        assertEquals(0L, report.entries.single().indexBufferVcn)
        assertEquals("/hello.txt", report.tree.single { it.path != "/" }.path)
        assertTrue(report.directorySummaries.single().warnings.isEmpty())
    }

    @Test fun refusesIndexBufferNotMarkedAllocatedInBitmap() {
        val image = directoryImage(includeAllocation = true, bitmapAllocated = false)
        val report = NtfsDirectoryIndexAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 16)

        assertEquals(0, report.allocationBuffersVisited)
        assertEquals(0, report.verifiedLinks)
        assertTrue(report.directorySummaries.single().warnings.any { it.contains("not marked allocated") })
    }


    @Test fun rejectsIndexKeyWhoseParentReferenceDoesNotMatchCurrentDirectory() {
        val image = directoryImage(includeAllocation = false, indexParentRecordNumber = 4)
        val report = NtfsDirectoryIndexAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 16)

        assertEquals("INDEX_PARENT_MISMATCH", report.entries.single().status)
        assertEquals(0, report.verifiedLinks)
        assertFalse(report.tree.any { it.path == "/hello.txt" })
    }

    @Test fun rejectsMftSlotWhoseHeaderRecordNumberDoesNotMatchIndexReference() {
        val image = directoryImage(includeAllocation = false, fileHeaderRecordNumber = 7)
        val report = NtfsDirectoryIndexAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 16)

        assertEquals("MFT_RECORD_NUMBER_MISMATCH", report.entries.single().status)
        assertEquals(0, report.verifiedLinks)
        assertFalse(report.tree.any { it.path == "/hello.txt" })
    }


    @Test fun doesNotTraverseDirectoryWhoseHeaderRecordNumberDoesNotMatchItsMftSlot() {
        val image = directoryImage(includeAllocation = false, rootHeaderRecordNumber = 9)
        val report = NtfsDirectoryIndexAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 16)

        assertEquals(0, report.directoryRecordsExamined)
        assertEquals(0, report.verifiedLinks)
        assertTrue(report.tree.isEmpty())
        assertTrue(report.warnings.any { it.contains("Directory MFT slot 5 reports record number 9") })
    }

    @Test fun containsCorruptIndexBufferFailureWithoutDiscardingDirectorySummary() {
        val image = directoryImage(includeAllocation = true, nonResidentBitmap = true)
        image[10 * 4096 + 510] = 0
        image[10 * 4096 + 511] = 0
        val report = NtfsDirectoryIndexAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 16)

        assertEquals(1, report.directorySummaries.size)
        assertEquals(1, report.allocationBuffersVisited)
        assertEquals(0, report.allocationIndexEntries)
        assertEquals(0, report.verifiedLinks)
        assertTrue(report.directorySummaries.single().warnings.any { it.contains("Update Sequence Array mismatch") })
    }

    @Test fun reportsRootIndexTypeThatDoesNotIndexFileNames() {
        val image = directoryImage(includeAllocation = false)
        val rootValueOffset = ROOT_RECORD_OFFSET + ROOT_INDEX_ATTRIBUTE_VALUE_OFFSET
        put32(image, rootValueOffset, 0x80)
        val report = NtfsDirectoryIndexAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 16)

        assertEquals(0, report.rootIndexEntries)
        assertEquals(0, report.verifiedLinks)
        assertTrue(report.directorySummaries.single().warnings.any { it.contains("does not index FILE_NAME") })
    }

    @Test fun buildsBoundedTimelineWithoutInventingMissingTimestamps() {
        val image = directoryImage(includeAllocation = false)
        val report = com.example.forensics.core.image.NtfsMetadataTimelineAnalyzer.analyze(
            MemoryEvidence(image), 0, image.size.toLong(), 16
        )

        assertTrue(report.mftStreamComplete)
        assertTrue(report.recordsExamined > 0)
        assertEquals(0, report.events.size)
        assertEquals(0, report.sourceDisagreements)
        assertTrue(report.warnings.any { it.contains("not proof of user activity") })
    }

    private fun directoryImage(
        includeAllocation: Boolean,
        nonResidentBitmap: Boolean = false,
        bitmapAllocated: Boolean = true,
        indexSequence: Int = 6,
        fileHeaderRecordNumber: Int = 6,
        indexParentRecordNumber: Int = 5,
        indexParentSequence: Int = 5,
        rootHeaderRecordNumber: Int = 5
    ): ByteArray {
        val image = ByteArray(1024 * 1024)
        // NTFS boot sector: 512-byte sectors, 8 sectors/cluster, MFT at LCN 4.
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

        // MFT record 0 with a single contiguous four-cluster $MFT::$DATA stream.
        buildFileHeader(image, MFT_OFFSET, 0, 7, inUse = true, directory = false, used = 140)
        val data = MFT_OFFSET + 56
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
        put32(image, MFT_OFFSET + 136, 0xffffffffL)

        // Root directory is MFT record 5. Its FILE_NAME parent reference points to itself.
        var cursor = ROOT_RECORD_OFFSET + 56
        cursor = writeResidentFileName(image, cursor, 5, 5, "root", 0)
        val rootValue = if (includeAllocation) rootIndexWithChildVcnZero() else
            rootIndexWithFileEntry(6, indexSequence, indexParentRecordNumber, indexParentSequence)
        cursor = writeResidentNamedAttribute(image, cursor, 0x90, 3, "\$I30", rootValue)
        if (includeAllocation) {
            cursor = writeNonResidentNamedAttribute(
                image, cursor, 0xa0, 4, "\$I30", 0, 0,
                allocated = 4096, dataSize = 4096, initialized = 4096, lcn = 10
            )
            if (nonResidentBitmap) {
                cursor = writeNonResidentNamedAttribute(
                    image, cursor, 0xb0, 5, "\$I30", 0, 0,
                    allocated = 4096, dataSize = 1, initialized = 1, lcn = 11
                )
                image[11 * 4096] = if (bitmapAllocated) 1 else 0
            } else {
                cursor = writeResidentNamedAttribute(
                    image, cursor, 0xb0, 5, "\$I30", byteArrayOf(if (bitmapAllocated) 1 else 0)
                )
            }
            buildIndxBuffer(image, 10 * 4096, 6, 6)
        }
        put32(image, cursor, 0xffffffffL)
        buildFileHeader(
            image, ROOT_RECORD_OFFSET, 5, 5, inUse = true, directory = true,
            used = cursor + 4 - ROOT_RECORD_OFFSET, reportedRecordNumber = rootHeaderRecordNumber
        )

        // File record 6, referenced from the directory index.
        var fileCursor = FILE_RECORD_OFFSET + 56
        fileCursor = writeResidentFileName(image, fileCursor, 5, 5, "hello.txt", 1234)
        put32(image, fileCursor, 0xffffffffL)
        put32(image, FILE_RECORD_OFFSET + 24, (fileCursor + 4 - FILE_RECORD_OFFSET).toLong())
        buildFileHeader(image, FILE_RECORD_OFFSET, 6, 6, inUse = true, directory = false,
            used = (fileCursor + 4 - FILE_RECORD_OFFSET), reportedRecordNumber = fileHeaderRecordNumber)
        // The header helper overwrites only the fixed header and USA, not attributes.
        put16(image, FILE_RECORD_OFFSET + 20, 56)
        put32(image, FILE_RECORD_OFFSET + 24, (fileCursor + 4 - FILE_RECORD_OFFSET).toLong())
        return image
    }

    private fun rootIndexWithFileEntry(
        fileRecord: Int, fileSequence: Int, parentRecord: Int = 5, parentSequence: Int = 5
    ): ByteArray {
        val key = fileNameKey(parentRecord, parentSequence, "hello.txt", 1234)
        val entryLength = 104
        val endEntryLength = 16
        val used = 16 + entryLength + endEntryLength
        val value = ByteArray(16 + used)
        put32(value, 0, 0x30)
        put32(value, 4, 1)
        put32(value, 8, 4096)
        value[12] = 1
        put32(value, 16, 16)
        put32(value, 20, used.toLong())
        put32(value, 24, used.toLong())
        value[28] = 0
        val entry = 32
        put64(value, entry, (fileSequence.toLong() shl 48) or fileRecord.toLong())
        put16(value, entry + 8, entryLength)
        put16(value, entry + 10, key.size)
        put16(value, entry + 12, 0)
        key.copyInto(value, entry + 16)
        val end = entry + entryLength
        put16(value, end + 8, endEntryLength)
        put16(value, end + 10, 0)
        put16(value, end + 12, 2)
        return value
    }

    private fun rootIndexWithChildVcnZero(): ByteArray {
        val value = ByteArray(56)
        put32(value, 0, 0x30)
        put32(value, 4, 1)
        put32(value, 8, 4096)
        value[12] = 1
        put32(value, 16, 16)
        put32(value, 20, 40)
        put32(value, 24, 40)
        value[28] = 1
        val end = 32
        put16(value, end + 8, 24)
        put16(value, end + 10, 0)
        put16(value, end + 12, 3)
        put64(value, end + 16, 0)
        return value
    }

    private fun buildIndxBuffer(image: ByteArray, offset: Int, fileRecord: Int, sequence: Int) {
        "INDX".toByteArray().copyInto(image, offset)
        put16(image, offset + 4, 40)
        put16(image, offset + 6, 9)
        put64(image, offset + 16, 0)
        put16(image, offset + 40, 0xaaaa)
        for (i in 1..8) {
            put16(image, offset + 40 + i * 2, 0x1100 + i)
            put16(image, offset + i * 512 - 2, 0xaaaa)
        }
        put32(image, offset + 24, 40)
        val key = fileNameKey(5, 5, "hello.txt", 1234)
        val entry = offset + 24 + 40
        put64(image, entry, (sequence.toLong() shl 48) or fileRecord.toLong())
        put16(image, entry + 8, 104)
        put16(image, entry + 10, key.size)
        put16(image, entry + 12, 0)
        key.copyInto(image, entry + 16)
        val end = entry + 104
        put16(image, end + 8, 16)
        put16(image, end + 10, 0)
        put16(image, end + 12, 2)
        put32(image, offset + 28, 160)
        put32(image, offset + 32, 160)
        image[offset + 36] = 0
    }

    private fun fileNameKey(parentRecord: Int, parentSequence: Int, name: String, size: Long): ByteArray {
        val key = ByteArray(66 + name.length * 2)
        put64(key, 0, (parentSequence.toLong() shl 48) or parentRecord.toLong())
        put64(key, 40, size)
        put64(key, 48, size)
        key[64] = name.length.toByte()
        key[65] = 1
        name.toByteArray(Charsets.UTF_16LE).copyInto(key, 66)
        return key
    }

    private fun writeResidentFileName(
        image: ByteArray, offset: Int, parentRecord: Int, parentSequence: Int, name: String, size: Long
    ): Int {
        val value = fileNameKey(parentRecord, parentSequence, name, size)
        val length = align8(24 + value.size)
        put32(image, offset, 0x30)
        put32(image, offset + 4, length.toLong())
        image[offset + 8] = 0
        put16(image, offset + 14, 1)
        put32(image, offset + 16, value.size.toLong())
        put16(image, offset + 20, 24)
        value.copyInto(image, offset + 24)
        return offset + length
    }

    private fun writeResidentNamedAttribute(
        image: ByteArray, offset: Int, type: Int, id: Int, name: String, value: ByteArray
    ): Int {
        val nameBytes = name.toByteArray(Charsets.UTF_16LE)
        val valueOffset = 24 + nameBytes.size
        val length = align8(valueOffset + value.size)
        put32(image, offset, type.toLong())
        put32(image, offset + 4, length.toLong())
        image[offset + 8] = 0
        image[offset + 9] = name.length.toByte()
        put16(image, offset + 10, 24)
        put16(image, offset + 14, id)
        put32(image, offset + 16, value.size.toLong())
        put16(image, offset + 20, valueOffset)
        nameBytes.copyInto(image, offset + 24)
        value.copyInto(image, offset + valueOffset)
        return offset + length
    }

    private fun writeNonResidentNamedAttribute(
        image: ByteArray, offset: Int, type: Int, id: Int, name: String,
        firstVcn: Long, lastVcn: Long, allocated: Long, dataSize: Long, initialized: Long, lcn: Int
    ): Int {
        val nameBytes = name.toByteArray(Charsets.UTF_16LE)
        val mappingOffset = 64 + nameBytes.size
        val length = align8(mappingOffset + 4)
        put32(image, offset, type.toLong())
        put32(image, offset + 4, length.toLong())
        image[offset + 8] = 1
        image[offset + 9] = name.length.toByte()
        put16(image, offset + 10, 64)
        put16(image, offset + 14, id)
        put64(image, offset + 16, firstVcn)
        put64(image, offset + 24, lastVcn)
        put16(image, offset + 32, mappingOffset)
        nameBytes.copyInto(image, offset + 64)
        put64(image, offset + 40, allocated)
        put64(image, offset + 48, dataSize)
        put64(image, offset + 56, initialized)
        image[offset + mappingOffset] = 0x21
        image[offset + mappingOffset + 1] = (lastVcn - firstVcn + 1).toByte()
        image[offset + mappingOffset + 2] = lcn.toByte()
        image[offset + mappingOffset + 3] = 0
        return offset + length
    }

    private fun buildFileHeader(
        image: ByteArray, offset: Int, number: Int, sequence: Int,
        inUse: Boolean, directory: Boolean, used: Int, reportedRecordNumber: Int = number
    ) {
        "FILE".toByteArray().copyInto(image, offset)
        put16(image, offset + 4, 48)
        put16(image, offset + 6, 3)
        put16(image, offset + 16, sequence)
        put16(image, offset + 18, 1)
        put16(image, offset + 20, 56)
        put16(image, offset + 22, (if (inUse) 1 else 0) or (if (directory) 2 else 0))
        put32(image, offset + 24, used.toLong())
        put32(image, offset + 28, RECORD_SIZE.toLong())
        put32(image, offset + 44, reportedRecordNumber.toLong())
        put16(image, offset + 48, 0xaaaa)
        put16(image, offset + 50, 0x1234)
        put16(image, offset + 52, 0x5678)
        put16(image, offset + 510, 0xaaaa)
        put16(image, offset + 1022, 0xaaaa)
    }

    private fun align8(value: Int): Int = (value + 7) and 7.inv()
    private fun put16(b: ByteArray, o: Int, v: Int) { b[o] = v.toByte(); b[o + 1] = (v ushr 8).toByte() }
    private fun put32(b: ByteArray, o: Int, v: Long) { put16(b, o, v.toInt()); put16(b, o + 2, (v ushr 16).toInt()) }
    private fun put64(b: ByteArray, o: Int, v: Long) { put32(b, o, v and 0xffffffffL); put32(b, o + 4, v ushr 32) }

    companion object {
        private const val MFT_OFFSET = 4 * 4096
        private const val RECORD_SIZE = 1024
        private const val ROOT_RECORD_OFFSET = MFT_OFFSET + 5 * RECORD_SIZE
        private const val FILE_RECORD_OFFSET = MFT_OFFSET + 6 * RECORD_SIZE
        private const val ROOT_INDEX_ATTRIBUTE_VALUE_OFFSET = 56 + 104 + 32
    }
}
