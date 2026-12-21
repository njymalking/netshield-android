package com.example.forensics.core

import com.example.forensics.core.image.NtfsMftStreamAnalyzer
import com.example.forensics.core.image.RandomAccessEvidence
import org.junit.Assert.*
import org.junit.Test

class NtfsMftStreamAnalyzerTest {
    private class MemoryEvidence(private val bytes: ByteArray) : RandomAccessEvidence {
        override val sizeBytes: Long get() = bytes.size.toLong()
        override fun readAt(offset: Long, length: Int): ByteArray {
            require(offset >= 0 && length >= 0 && offset <= sizeBytes)
            val end = minOf(bytes.size.toLong(), offset + length).toInt()
            return bytes.copyOfRange(offset.toInt(), end)
        }
        override fun close() = Unit
    }

    @Test fun enumeratesMappedRecordsAndDecodesFileNameMetadata() {
        val image = ntfsImage()
        buildFileRecord(image, MFT_OFFSET + RECORD_SIZE, 1, "alpha.txt", 1234)
        val report = NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 16)
        assertEquals(16, report.recordsExamined)
        assertEquals(2, report.recordsParsed)
        assertEquals(14, report.recordsSkipped)
        val entry = report.records.single { it.slotNumber == 1L }
        assertEquals("alpha.txt", entry.fileName)
        assertEquals(5L, entry.parentRecordNumber)
        assertEquals(1234L, entry.realSizeBytes)
        assertTrue(entry.inUse)
        assertFalse(entry.directory)
        assertFalse(report.mftStreamComplete)
        assertEquals(1, report.extensionReferencesSeen)
        assertEquals(0, report.extensionReferencesResolved)
        assertEquals(1, report.unresolvedExtensionReferences)
        assertTrue(report.warnings.any { it.contains("could not be resolved") })
        assertEquals(1, report.attributeListReferences.size)
        assertEquals(1L, report.attributeListReferences.single().referencedRecordNumber)
        assertEquals(4L, report.attributeListReferences.single().lowestVcn)
    }

    @Test fun readsMftRecordsAcrossNonContiguousPhysicalRuns() {
        val image = ntfsImage()
        // VCN 0..1 => LCN 4..5, then VCN 2..3 => LCN 10..11.
        val mapping = MFT_OFFSET + BASE_DATA_ATTRIBUTE_OFFSET + 64
        image[mapping] = 0x21
        image[mapping + 1] = 2
        image[mapping + 2] = 4
        image[mapping + 3] = 0
        image[mapping + 4] = 0x21
        image[mapping + 5] = 2
        image[mapping + 6] = 6
        image[mapping + 7] = 0
        image[mapping + 8] = 0
        buildFileRecord(image, 10 * 4096, 8, "fragmented.txt", 4096)

        val report = NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 16)
        assertEquals(2, report.dataRuns.size)
        assertEquals(2L, report.dataRuns[0].clusterCount)
        assertEquals(4L, report.dataRuns[0].startingLcn)
        assertEquals(10L, report.dataRuns[1].startingLcn)
        assertEquals("fragmented.txt", report.records.single { it.slotNumber == 8L }.fileName)
    }

    @Test fun resolvesMftDataExtensionAndEnumeratesRecordsBeyondBaseExtent() {
        val image = ntfsImage()
        val baseData = MFT_OFFSET + BASE_DATA_ATTRIBUTE_OFFSET
        put64(image, baseData + 40, 32768)
        put64(image, baseData + 48, 32768)
        put64(image, baseData + 56, 32768)
        buildMftExtensionRecord(image, MFT_OFFSET + RECORD_SIZE)
        // The extension contributes VCN 4..7 at physical LCN 10..13.
        buildFileRecord(image, 10 * 4096, 16, "beyond-base-extent.bin", 8192)

        val report = NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 32)
        assertTrue(report.mftStreamComplete)
        assertEquals(32768L, report.mappedStreamBytes)
        assertEquals(32L, report.recordsAvailableInMappedRange)
        assertEquals(1, report.extensionReferencesSeen)
        assertEquals(1, report.extensionReferencesResolved)
        assertEquals(0, report.unresolvedExtensionReferences)
        assertEquals("RESOLVED", report.extensionResolutions.single().status)
        assertEquals(2, report.dataRuns.size)
        assertEquals(4L, report.dataRuns[1].startingVcn)
        assertEquals(10L, report.dataRuns[1].startingLcn)
        assertEquals("beyond-base-extent.bin", report.records.single { it.slotNumber == 16L }.fileName)
    }

    @Test fun resolvesChainedMftExtentsWhenEachExtensionRecordBecomesAddressable() {
        val image = ntfsImageWithTwoExtensions()
        buildMftExtensionRecord(image, MFT_OFFSET + RECORD_SIZE, recordNumber = 1, sequence = 1, firstVcn = 4, lastVcn = 7, lcn = 10)
        buildMftExtensionRecord(image, 10 * 4096, recordNumber = 16, sequence = 2, firstVcn = 8, lastVcn = 11, lcn = 20)
        buildFileRecord(image, 20 * 4096, 32, "second-extension-record.bin", 16384)

        val report = NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 48)
        assertTrue(report.mftStreamComplete)
        assertEquals(2, report.extensionReferencesSeen)
        assertEquals(2, report.extensionReferencesResolved)
        assertEquals(0, report.unresolvedExtensionReferences)
        assertEquals(3, report.dataRuns.size)
        assertEquals(8L, report.dataRuns[2].startingVcn)
        assertEquals(20L, report.dataRuns[2].startingLcn)
        assertEquals("second-extension-record.bin", report.records.single { it.slotNumber == 32L }.fileName)
    }

    @Test fun rejectsMisalignedAttributeListEntryLength() {
        val image = ntfsImage()
        put16(image, MFT_OFFSET + 56 + 24 + 4, 26)
        expectFailure("not 8-byte aligned") {
            NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 8)
        }
    }

    @Test fun rejectsExtensionReferenceOutsideDeclaredMftStreamSize() {
        val image = ntfsImage()
        val baseData = MFT_OFFSET + BASE_DATA_ATTRIBUTE_OFFSET
        put64(image, baseData + 48, 1024)
        put64(image, baseData + 56, 1024)
        // Slot 2 is inside the base physical mapping but outside the declared logical MFT data size.
        put64(image, MFT_OFFSET + 56 + 40, (1L shl 48) or 2L)
        val report = NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 8)
        assertEquals(0, report.extensionReferencesResolved)
        assertFalse(report.mftStreamComplete)
        assertTrue(report.extensionResolutions.single().detail.contains("outside the declared MFT DATA size"))
    }

    @Test fun refusesExtensionWhosePhysicalClustersOverlapBaseExtent() {
        val image = ntfsImage()
        val baseData = MFT_OFFSET + BASE_DATA_ATTRIBUTE_OFFSET
        put64(image, baseData + 48, 32768)
        put64(image, baseData + 56, 32768)
        buildMftExtensionRecord(image, MFT_OFFSET + RECORD_SIZE, lcn = 6)
        val report = NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 32)
        assertFalse(report.mftStreamComplete)
        assertEquals(0, report.extensionReferencesResolved)
        assertTrue(report.extensionResolutions.single().detail.contains("physical mapping pairs overlap"))
        assertEquals(16384L, report.mappedStreamBytes)
    }

    @Test fun refusesExtensionWithWrongBaseRecordReference() {
        val image = ntfsImage()
        val baseData = MFT_OFFSET + BASE_DATA_ATTRIBUTE_OFFSET
        put64(image, baseData + 48, 32768)
        put64(image, baseData + 56, 32768)
        buildMftExtensionRecord(image, MFT_OFFSET + RECORD_SIZE, baseSequence = 8)
        val report = NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 32)
        assertFalse(report.mftStreamComplete)
        assertEquals(0, report.extensionReferencesResolved)
        assertTrue(report.extensionResolutions.single().detail.contains("does not reference base record 0"))
        assertEquals(16384L, report.mappedStreamBytes)
    }

    @Test fun unresolvedExtensionRecordCannotExpandMftMapping() {
        val image = ntfsImage()
        put64(image, MFT_OFFSET + BASE_DATA_ATTRIBUTE_OFFSET + 48, 32768)
        put64(image, MFT_OFFSET + BASE_DATA_ATTRIBUTE_OFFSET + 56, 32768)
        // The referenced extension record is outside the base extent and therefore cannot be located yet.
        put64(image, MFT_OFFSET + 56 + 40, (1L shl 48) or 20L)
        val report = NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 32)
        assertFalse(report.mftStreamComplete)
        assertEquals(0, report.extensionReferencesResolved)
        assertEquals(16384L, report.mappedStreamBytes)
    }

    @Test fun respectsRequestedRecordLimitAndMarksTruncation() {
        val image = ntfsImage()
        val report = NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 2)
        assertEquals(2, report.recordsExamined)
        assertTrue(report.truncatedByLimit)
        assertTrue(report.warnings.any { it.contains("limited to 2 records") })
    }

    @Test fun skipsSlotsWithoutFileSignature() {
        val image = ntfsImage()
        "BAAD".toByteArray().copyInto(image, MFT_OFFSET + RECORD_SIZE)
        val report = NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 2)
        assertEquals(1, report.recordsParsed)
        assertEquals(1, report.recordsSkipped)
    }

    @Test fun skipsRecordWithInvalidUpdateSequenceFixupAndReportsWhy() {
        val image = ntfsImage()
        buildFileRecord(image, MFT_OFFSET + RECORD_SIZE, 1, "broken.txt", 8)
        image[MFT_OFFSET + RECORD_SIZE + 510] = 0
        image[MFT_OFFSET + RECORD_SIZE + 511] = 0
        val report = NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 2)
        assertEquals(1, report.recordsParsed)
        assertEquals(1, report.recordsSkipped)
        assertTrue(report.warnings.any { it.contains("Update Sequence Array mismatch") })
    }

    @Test fun rejectsSparseMftDataStream() {
        val image = ntfsImage()
        // Turn the one physical mapping pair into a sparse pair (offset width zero).
        image[MFT_OFFSET + BASE_DATA_ATTRIBUTE_OFFSET + 64] = 0x01
        image[MFT_OFFSET + BASE_DATA_ATTRIBUTE_OFFSET + 66] = 0
        expectFailure("boot-sector MFT cluster") {
            NtfsMftStreamAnalyzer.analyze(MemoryEvidence(image), 0, image.size.toLong(), 8)
        }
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
        put32(image, r + 24, 300)
        put32(image, r + 28, RECORD_SIZE.toLong())
        put32(image, r + 44, 0)
        put16(image, r + 48, 0xaaaa)
        put16(image, r + 50, 0x1234)
        put16(image, r + 52, 0x5678)

        // Resident ATTRIBUTE_LIST with one extension reference (record 1, sequence 1, VCN 4).
        val list = r + 56
        put32(image, list, 0x20)
        put32(image, list + 4, 56)
        put16(image, list + 14, 1)
        put32(image, list + 16, 32)
        put16(image, list + 20, 24)
        put32(image, list + 24, 0x80)
        put16(image, list + 28, 32)
        image[list + 30] = 0
        image[list + 31] = 0
        put64(image, list + 32, 4)
        put64(image, list + 40, (1L shl 48) or 1L)
        put16(image, list + 48, 2)

        // Resident FILE_NAME for the $MFT system file.
        val fileName = r + 112
        put32(image, fileName, 0x30)
        put32(image, fileName + 4, 104)
        image[fileName + 8] = 0
        put16(image, fileName + 14, 1)
        put32(image, fileName + 16, 74)
        put16(image, fileName + 20, 24)
        put64(image, fileName + 24 + 48, 16384)
        image[fileName + 24 + 64] = 4
        image[fileName + 24 + 65] = 1
        "\$MFT".toByteArray(Charsets.UTF_16LE).copyInto(image, fileName + 24 + 66)

        // Non-resident unnamed DATA attribute: four clusters beginning at LCN 4.
        val data = r + BASE_DATA_ATTRIBUTE_OFFSET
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
        put32(image, r + 296, 0xffffffffL)
        put16(image, r + 510, 0xaaaa)
        put16(image, r + 1022, 0xaaaa)
        return image
    }

    private fun buildMftExtensionRecord(
        image: ByteArray,
        offset: Int,
        baseSequence: Int = 7,
        recordNumber: Int = 1,
        sequence: Int = 1,
        firstVcn: Long = 4,
        lastVcn: Long = 7,
        lcn: Int = 10
    ) {
        "FILE".toByteArray().copyInto(image, offset)
        put16(image, offset + 4, 48)
        put16(image, offset + 6, 3)
        put16(image, offset + 16, sequence)
        put16(image, offset + 18, 1)
        put64(image, offset + 32, baseSequence.toLong() shl 48)
        put16(image, offset + 20, 56)
        put16(image, offset + 22, 1)
        put32(image, offset + 24, 140)
        put32(image, offset + 28, RECORD_SIZE.toLong())
        put32(image, offset + 44, recordNumber.toLong())

        val attr = offset + 56
        put32(image, attr, 0x80)
        put32(image, attr + 4, 80)
        image[attr + 8] = 1
        put16(image, attr + 14, 2)
        put64(image, attr + 16, firstVcn)
        put64(image, attr + 24, lastVcn)
        put16(image, attr + 32, 64)
        val extentBytes = (lastVcn - firstVcn + 1) * 4096L
        put64(image, attr + 40, extentBytes)
        put64(image, attr + 48, 49152)
        put64(image, attr + 56, 49152)
        image[attr + 64] = 0x21
        image[attr + 65] = (lastVcn - firstVcn + 1).toByte()
        image[attr + 66] = lcn.toByte()
        image[attr + 67] = 0
        put32(image, offset + 136, 0xffffffffL)
        put16(image, offset + 48, 0xaaaa)
        put16(image, offset + 50, 0x1357)
        put16(image, offset + 52, 0x2468)
        put16(image, offset + 510, 0xaaaa)
        put16(image, offset + 1022, 0xaaaa)
    }

    private fun ntfsImageWithTwoExtensions(): ByteArray {
        val image = ntfsImage()
        val r = MFT_OFFSET
        val list = r + 56
        // Each ATTRIBUTE_LIST entry is 8-byte aligned: 32 bytes including padding.
        val fileName = image.copyOfRange(r + 112, r + 216)
        val data = image.copyOfRange(r + BASE_DATA_ATTRIBUTE_OFFSET, r + BASE_DATA_ATTRIBUTE_OFFSET + 84)
        fileName.copyInto(image, r + 144)
        data.copyInto(image, r + 248)
        image.fill(0, r + 112, r + 144)
        image.fill(0, r + 216, r + 248)
        put32(image, list + 4, 88)
        put32(image, list + 16, 64)
        // First extension: record 1, sequence 1, lowest VCN 4, DATA attribute ID 2.
        val firstEntry = list + 24
        put32(image, firstEntry, 0x80)
        put16(image, firstEntry + 4, 32)
        image[firstEntry + 6] = 0
        image[firstEntry + 7] = 0
        put64(image, firstEntry + 8, 4)
        put64(image, firstEntry + 16, (1L shl 48) or 1L)
        put16(image, firstEntry + 24, 2)
        // Second extension: record 16, sequence 2, lowest VCN 8, same DATA attribute ID.
        val secondEntry = firstEntry + 32
        put32(image, secondEntry, 0x80)
        put16(image, secondEntry + 4, 32)
        image[secondEntry + 6] = 0
        image[secondEntry + 7] = 0
        put64(image, secondEntry + 8, 8)
        put64(image, secondEntry + 16, (2L shl 48) or 16L)
        put16(image, secondEntry + 24, 2)
        // The MFT DATA attribute now occupies a later position and declares three extents.
        val dataAttr = r + 248
        put64(image, dataAttr + 40, 49152)
        put64(image, dataAttr + 48, 49152)
        put64(image, dataAttr + 56, 49152)
        put32(image, r + 328, 0xffffffffL)
        put32(image, r + 24, 332)
        return image
    }

    private fun buildFileRecord(image: ByteArray, offset: Int, number: Int, name: String, size: Long) {
        "FILE".toByteArray().copyInto(image, offset)
        put16(image, offset + 4, 48)
        put16(image, offset + 6, 3)
        put16(image, offset + 16, 9)
        put16(image, offset + 18, 1)
        put16(image, offset + 20, 56)
        put16(image, offset + 22, 1)
        val nameValueLength = 66 + name.length * 2
        val attributeLength = ((24 + nameValueLength + 7) / 8) * 8
        val end = 56 + attributeLength + 4
        put32(image, offset + 24, end.toLong())
        put32(image, offset + 28, RECORD_SIZE.toLong())
        put32(image, offset + 44, number.toLong())
        val attr = offset + 56
        put32(image, attr, 0x30)
        put32(image, attr + 4, attributeLength.toLong())
        image[attr + 8] = 0
        put16(image, attr + 14, 1)
        put32(image, attr + 16, nameValueLength.toLong())
        put16(image, attr + 20, 24)
        val value = attr + 24
        put64(image, value, 5L)
        put64(image, value + 48, size)
        image[value + 64] = name.length.toByte()
        image[value + 65] = 1
        name.toByteArray(Charsets.UTF_16LE).copyInto(image, value + 66)
        put32(image, offset + 56 + attributeLength, 0xffffffffL)
        put16(image, offset + 48, 0xaaaa)
        put16(image, offset + 50, 0x1357)
        put16(image, offset + 52, 0x2468)
        put16(image, offset + 510, 0xaaaa)
        put16(image, offset + 1022, 0xaaaa)
    }

    private fun expectFailure(messagePart: String, action: () -> Unit) {
        try { action(); fail("Expected failure containing: $messagePart") }
        catch (error: IllegalArgumentException) {
            assertTrue("Unexpected error: ${error.message}", error.message.orEmpty().contains(messagePart, ignoreCase = true))
        }
    }

    private fun put16(b: ByteArray, o: Int, v: Int) { b[o] = v.toByte(); b[o + 1] = (v ushr 8).toByte() }
    private fun put32(b: ByteArray, o: Int, v: Long) { put16(b, o, v.toInt()); put16(b, o + 2, (v ushr 16).toInt()) }
    private fun put64(b: ByteArray, o: Int, v: Long) { put32(b, o, v and 0xffffffffL); put32(b, o + 4, v ushr 32) }

    companion object {
        private const val MFT_OFFSET = 4 * 4096
        private const val RECORD_SIZE = 1024
        private const val BASE_DATA_ATTRIBUTE_OFFSET = 216
    }
}
