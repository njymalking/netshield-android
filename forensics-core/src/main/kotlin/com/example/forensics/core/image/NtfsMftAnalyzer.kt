package com.example.forensics.core.image

import java.nio.charset.Charset
import java.nio.charset.StandardCharsets

/** A decoded NTFS mapping-pair run. A null LCN denotes a sparse run. */
data class NtfsDataRun(
    val startingVcn: Long,
    val clusterCount: Long,
    val startingLcn: Long?,
    val sparse: Boolean
)

/** A bounded summary of one attribute in an MFT record. Raw attribute bytes are never exposed. */
data class NtfsMftAttribute(
    val typeCode: Long,
    val typeName: String,
    val attributeId: Int,
    val name: String?,
    val nonResident: Boolean,
    val valueLengthBytes: Long?,
    val allocatedSizeBytes: Long?,
    val dataSizeBytes: Long?,
    val initializedSizeBytes: Long?,
    val fileName: String?,
    val dataRuns: List<NtfsDataRun>,
    val warnings: List<String>
)

data class NtfsMftReport(
    val volumeOffsetBytes: Long,
    val recordOffsetBytes: Long,
    val recordSizeBytes: Int,
    val recordNumber: Long,
    val sequenceNumber: Int,
    val hardLinkCount: Int,
    val flags: Int,
    val inUse: Boolean,
    val directory: Boolean,
    val bytesInUse: Long,
    val bytesAllocated: Long,
    val attributes: List<NtfsMftAttribute>,
    val warnings: List<String>
)

/**
 * Read-only parser for the first MFT record located from the NTFS boot-sector MFT LCN.
 * It validates update-sequence fixups and parses bounded attribute headers and mapping pairs.
 * It does not enumerate the MFT, follow $MFT extents, read file contents, or recover deleted files.
 */
object NtfsMftAnalyzer {
    private const val FILE_RECORD_SIGNATURE = "FILE"
    private const val ATTRIBUTE_END = 0xffffffffL
    private const val MAX_ATTRIBUTES = 256
    private const val MAX_MAPPING_PAIRS = 4096
    private const val MAX_ATTRIBUTE_NAME_CHARS = 255

    private val utf16Le: Charset = StandardCharsets.UTF_16LE

    fun analyze(
        source: RandomAccessEvidence,
        volumeOffsetBytes: Long,
        partitionLengthBytes: Long
    ): NtfsMftReport {
        val boot = FileSystemBootSectorAnalyzer.analyze(source, volumeOffsetBytes, partitionLengthBytes)
        require(boot.filesystem == "NTFS") { "Only NTFS MFT analysis is supported" }
        val ntfs = boot.ntfs ?: error("NTFS boot metadata is unavailable")
        val recordOffset = ntfs.mftRecordOffsetBytes
            ?: throw IllegalArgumentException("The first MFT record location is outside the NTFS volume")
        val recordSize = ntfs.fileRecordSizeBytes
        require(recordSize in 512..(16 * 1024 * 1024)) { "Unsupported MFT record size" }
        require(recordOffset >= volumeOffsetBytes && recordOffset <= source.sizeBytes && recordSize.toLong() <= source.sizeBytes - recordOffset) {
            "The first MFT record extends beyond the evidence image"
        }
        val rawRecord = source.readAt(recordOffset, recordSize)
        require(rawRecord.size == recordSize) { "The first MFT record is truncated" }
        require(String(rawRecord, 0, 4, StandardCharsets.US_ASCII) == FILE_RECORD_SIGNATURE) {
            "The first MFT record does not have the FILE signature"
        }

        val record = rawRecord.copyOf()
        val warnings = mutableListOf<String>()
        applyUpdateSequenceFixups(record, boot.bytesPerSector)

        val usaOffset = u16(record, 4)
        val usaCount = u16(record, 6)
        val sequenceNumber = u16(record, 16)
        val hardLinkCount = u16(record, 18)
        val firstAttributeOffset = u16(record, 20)
        val flags = u16(record, 22)
        val bytesInUse = u32(record, 24)
        val bytesAllocated = u32(record, 28)
        val recordNumber = u32(record, 44)

        require(bytesAllocated in 48L..recordSize.toLong()) {
            "MFT record allocated-size field is inconsistent with the record size"
        }
        require(bytesInUse in 48L..bytesAllocated) { "MFT record bytes-in-use value is invalid" }
        require(firstAttributeOffset >= 48 && firstAttributeOffset % 8 == 0 && firstAttributeOffset + 4 <= bytesInUse) {
            "First MFT attribute offset is outside the used record area"
        }
        require(usaOffset >= 48 && usaOffset.toLong() + usaCount.toLong() * 2 <= firstAttributeOffset.toLong()) {
            "Update Sequence Array overlaps the first MFT attribute or is outside the record header area"
        }
        if (recordNumber != 0L) warnings += "The located first MFT record reports record number $recordNumber rather than the conventional record 0."

        val clusterBytes = Math.multiplyExact(boot.bytesPerSector.toLong(), boot.sectorsPerCluster.toLong())
        val volumeClusterCount = boot.volumeSizeBytes / clusterBytes
        val attributes = parseAttributes(record, firstAttributeOffset, bytesInUse.toInt(), volumeClusterCount)
        if (attributes.none { it.typeCode == 0x30L }) warnings += "No $FILE_NAME_LABEL attribute was found in the first MFT record."
        if (attributes.none { it.typeCode == 0x80L }) warnings += "No $DATA_LABEL attribute was found in the first MFT record."
        attributes.flatMap { it.warnings }.forEach(warnings::add)

        return NtfsMftReport(
            volumeOffsetBytes = volumeOffsetBytes,
            recordOffsetBytes = recordOffset,
            recordSizeBytes = recordSize,
            recordNumber = recordNumber,
            sequenceNumber = sequenceNumber,
            hardLinkCount = hardLinkCount,
            flags = flags,
            inUse = (flags and 0x0001) != 0,
            directory = (flags and 0x0002) != 0,
            bytesInUse = bytesInUse,
            bytesAllocated = bytesAllocated,
            attributes = attributes,
            warnings = warnings
        )
    }

    private fun applyUpdateSequenceFixups(record: ByteArray, bytesPerSector: Int) {
        require(bytesPerSector >= 256 && record.size % bytesPerSector == 0) {
            "MFT record size is not a whole number of sectors"
        }
        val usaOffset = u16(record, 4)
        val usaCount = u16(record, 6)
        val expectedCount = record.size / bytesPerSector + 1
        require(usaCount == expectedCount) { "Update Sequence Array count does not match the MFT record sector count" }
        require(usaOffset >= 48 && usaOffset.toLong() + usaCount.toLong() * 2 <= record.size) {
            "Update Sequence Array is outside the MFT record"
        }
        val updateSequenceNumber = u16(record, usaOffset)
        for (sectorIndex in 1 until usaCount) {
            val trailerOffset = sectorIndex * bytesPerSector - 2
            require(u16(record, trailerOffset) == updateSequenceNumber) {
                "Update Sequence Array mismatch at sector ${sectorIndex - 1}; the MFT record may be torn or corrupt"
            }
            putU16(record, trailerOffset, u16(record, usaOffset + sectorIndex * 2))
        }
    }

    private fun parseAttributes(record: ByteArray, start: Int, usedEnd: Int, volumeClusterCount: Long): List<NtfsMftAttribute> {
        val result = mutableListOf<NtfsMftAttribute>()
        var cursor = start
        var foundTerminator = false
        while (cursor + 4 <= usedEnd) {
            val type = u32(record, cursor)
            if (type == ATTRIBUTE_END) {
                foundTerminator = true
                break
            }
            require(result.size < MAX_ATTRIBUTES) { "MFT record contains more than $MAX_ATTRIBUTES attributes" }
            require(cursor + 16 <= usedEnd) { "MFT attribute header is truncated" }
            val length = u32(record, cursor + 4)
            require(length >= 16 && length <= Int.MAX_VALUE && length <= (usedEnd - cursor).toLong()) {
                "MFT attribute has an invalid or out-of-bounds length at record offset $cursor"
            }
            require(length % 8L == 0L) { "MFT attribute length is not 8-byte aligned" }
            val attrEnd = cursor + length.toInt()
            val nonResidentFlag = u8(record, cursor + 8)
            require(nonResidentFlag == 0 || nonResidentFlag == 1) { "MFT attribute has an invalid resident/non-resident flag" }
            val nameLength = u8(record, cursor + 9)
            val nameOffset = u16(record, cursor + 10)
            require(nameLength <= MAX_ATTRIBUTE_NAME_CHARS) { "MFT attribute name is too long" }
            val attributeHeaderSize = if (nonResidentFlag == 0) 24 else 64
            val nameEnd = nameOffset.toLong() + nameLength.toLong() * 2
            val name = if (nameLength == 0) null else {
                require(nameOffset >= attributeHeaderSize && nameEnd <= length) {
                    "MFT attribute name exceeds its attribute boundary or overlaps its header"
                }
                String(record, cursor + nameOffset, nameLength * 2, utf16Le)
            }
            val id = u16(record, cursor + 14)
            val typeName = attributeName(type)
            val attrWarnings = mutableListOf<String>()
            val parsed = if (nonResidentFlag == 0) {
                require(length >= 24) { "Resident MFT attribute header is truncated" }
                val valueLength = u32(record, cursor + 16)
                val valueOffset = u16(record, cursor + 20)
                val valueEnd = valueOffset.toLong() + valueLength
                require(valueOffset >= 24 && valueEnd <= length) {
                    "Resident MFT attribute value exceeds its attribute boundary"
                }
                if (nameLength > 0) require(valueEnd <= nameOffset || valueOffset.toLong() >= nameEnd) {
                    "Resident MFT attribute name overlaps its value"
                }
                val valueStart = cursor + valueOffset
                val fileName = if (type == 0x30L) parseFileNameValue(record, valueStart, valueLength.toInt()) else null
                NtfsMftAttribute(type, typeName, id, name, false, valueLength, null, null, null, fileName, emptyList(), attrWarnings)
            } else {
                require(length >= 64) { "Non-resident MFT attribute header is truncated" }
                val startVcn = u64(record, cursor + 16)
                val lastVcn = u64(record, cursor + 24)
                val mappingPairsOffset = u16(record, cursor + 32)
                val allocatedSize = u64(record, cursor + 40)
                val dataSize = u64(record, cursor + 48)
                val initializedSize = u64(record, cursor + 56)
                require(mappingPairsOffset >= 64 && mappingPairsOffset < length) {
                    "Non-resident MFT mapping-pairs offset is outside its attribute"
                }
                if (nameLength > 0) require(nameEnd <= mappingPairsOffset.toLong()) {
                    "Non-resident MFT attribute name overlaps its mapping pairs"
                }
                require(initializedSize <= dataSize || dataSize == 0L) {
                    "Non-resident MFT initialized size exceeds data size"
                }
                val runs = parseMappingPairs(record, cursor + mappingPairsOffset, attrEnd, startVcn, lastVcn, volumeClusterCount)
                NtfsMftAttribute(type, typeName, id, name, true, null, allocatedSize, dataSize, initializedSize, null, runs, attrWarnings)
            }
            result += parsed
            cursor = attrEnd
        }
        require(foundTerminator) { "MFT attribute terminator 0xFFFFFFFF was not found within the used record area" }
        return result
    }

    private fun parseFileNameValue(record: ByteArray, start: Int, valueLength: Int): String? {
        require(valueLength >= 66) { "FILE_NAME attribute value is too short" }
        val nameLength = u8(record, start + 64)
        require(start.toLong() + 66L + nameLength.toLong() * 2 <= start.toLong() + valueLength) {
            "FILE_NAME attribute name exceeds its value boundary"
        }
        return String(record, start + 66, nameLength * 2, utf16Le)
    }

    private fun parseMappingPairs(
        record: ByteArray,
        start: Int,
        end: Int,
        startVcn: Long,
        lastVcn: Long,
        volumeClusterCount: Long
    ): List<NtfsDataRun> {
        val runs = mutableListOf<NtfsDataRun>()
        var cursor = start
        var currentVcn = startVcn
        var currentLcn = 0L
        var terminated = false
        while (cursor < end) {
            val header = u8(record, cursor++)
            if (header == 0) {
                terminated = true
                break
            }
            require(runs.size < MAX_MAPPING_PAIRS) { "NTFS mapping-pairs list exceeds the supported run limit" }
            val lengthBytes = header and 0x0f
            val offsetBytes = (header ushr 4) and 0x0f
            require(lengthBytes in 1..8 && offsetBytes in 0..8) { "NTFS mapping-pairs header contains invalid field widths" }
            require(cursor.toLong() + lengthBytes + offsetBytes <= end.toLong()) { "NTFS mapping-pairs entry is truncated" }
            val clusterCount = readUnsignedLittleEndian(record, cursor, lengthBytes)
            require(clusterCount > 0) { "NTFS mapping-pairs entry has a zero-length run" }
            cursor += lengthBytes
            val sparse = offsetBytes == 0
            val lcn = if (sparse) null else {
                val delta = readSignedLittleEndian(record, cursor, offsetBytes)
                val next = Math.addExact(currentLcn, delta)
                require(next >= 0) { "NTFS mapping-pairs entry resolves to a negative LCN" }
                require(next < volumeClusterCount && clusterCount <= volumeClusterCount - next) {
                    "NTFS mapping-pairs run points beyond the declared volume boundary"
                }
                currentLcn = next
                currentLcn
            }
            cursor += offsetBytes
            val nextVcn = Math.addExact(currentVcn, clusterCount)
            runs += NtfsDataRun(currentVcn, clusterCount, lcn, sparse)
            currentVcn = nextVcn
        }
        require(terminated) { "NTFS mapping-pairs list has no terminator within its attribute" }
        if (runs.isNotEmpty()) {
            require(lastVcn >= startVcn && currentVcn - 1 == lastVcn) {
                "NTFS mapping-pairs runs do not exactly cover the attribute VCN range"
            }
        }
        return runs
    }

    private fun readUnsignedLittleEndian(b: ByteArray, offset: Int, width: Int): Long {
        require(width in 1..8)
        if (width == 8) require((b[offset + 7].toInt() and 0x80) == 0) { "Unsigned NTFS run value exceeds supported signed range" }
        var value = 0L
        for (i in 0 until width) value = value or ((b[offset + i].toLong() and 0xffL) shl (8 * i))
        return value
    }

    private fun readSignedLittleEndian(b: ByteArray, offset: Int, width: Int): Long {
        require(width in 1..8)
        var value = readUnsignedLittleEndianAllowSign(b, offset, width)
        if (width < 8 && (b[offset + width - 1].toInt() and 0x80) != 0) {
            value = value or (-1L shl (width * 8))
        }
        return value
    }

    private fun readUnsignedLittleEndianAllowSign(b: ByteArray, offset: Int, width: Int): Long {
        var value = 0L
        for (i in 0 until width) value = value or ((b[offset + i].toLong() and 0xffL) shl (8 * i))
        return value
    }

    private fun attributeName(type: Long): String = when (type) {
        0x10L -> "STANDARD_INFORMATION"
        0x20L -> "ATTRIBUTE_LIST"
        0x30L -> "FILE_NAME"
        0x40L -> "OBJECT_ID"
        0x50L -> "SECURITY_DESCRIPTOR"
        0x60L -> "VOLUME_NAME"
        0x70L -> "VOLUME_INFORMATION"
        0x80L -> "DATA"
        0x90L -> "INDEX_ROOT"
        0xa0L -> "INDEX_ALLOCATION"
        0xb0L -> "BITMAP"
        0xc0L -> "REPARSE_POINT"
        0xd0L -> "EA_INFORMATION"
        0xe0L -> "EA"
        0x100L -> "LOGGED_UTILITY_STREAM"
        else -> "UNKNOWN(0x${type.toString(16).uppercase()})"
    }

    private fun u8(b: ByteArray, o: Int) = b[o].toInt() and 0xff
    private fun u16(b: ByteArray, o: Int): Int = u8(b, o) or (u8(b, o + 1) shl 8)
    private fun u32(b: ByteArray, o: Int): Long = u16(b, o).toLong() or (u16(b, o + 2).toLong() shl 16)
    private fun u64(b: ByteArray, o: Int): Long {
        val low = u32(b, o)
        val high = u32(b, o + 4)
        require(high <= 0x7fffffffL) { "64-bit NTFS value exceeds supported signed range" }
        return (high shl 32) or low
    }
    private fun putU16(b: ByteArray, o: Int, value: Int) {
        b[o] = value.toByte()
        b[o + 1] = (value ushr 8).toByte()
    }

    private const val FILE_NAME_LABEL = "FILE_NAME"
    private const val DATA_LABEL = "DATA"
}
