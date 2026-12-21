package com.example.forensics.core.image

import java.nio.charset.StandardCharsets

/** Bounded metadata summary for one MFT file-record slot. No file content is read. */
data class NtfsMftRecordEntry(
    val slotNumber: Long,
    val recordNumberInHeader: Long,
    val sequenceNumber: Int,
    val inUse: Boolean,
    val directory: Boolean,
    val fileName: String?,
    val nameNamespace: Int?,
    val parentRecordNumber: Long?,
    val realSizeBytes: Long?,
    val recordOffsetInMftBytes: Long,
    val warnings: List<String>
)

/** A reference advertised by a resident ATTRIBUTE_LIST in MFT record 0. */
data class NtfsAttributeListReference(
    val attributeType: Long,
    val lowestVcn: Long,
    val referencedRecordNumber: Long,
    val referencedSequenceNumber: Int,
    val attributeId: Int,
    val name: String?
)

data class NtfsMftExtensionResolution(
    val recordNumber: Long,
    val sequenceNumber: Int,
    val lowestVcn: Long,
    val status: String,
    val detail: String,
    val runsMerged: Int
)

data class NtfsMftStreamReport(
    val volumeOffsetBytes: Long,
    val mftDataSizeBytes: Long,
    val recordSizeBytes: Int,
    val mappedStreamBytes: Long,
    val mftStreamComplete: Boolean,
    val extensionReferencesSeen: Int,
    val extensionReferencesResolved: Int,
    val unresolvedExtensionReferences: Int,
    val extensionResolutions: List<NtfsMftExtensionResolution>,
    val recordsAvailableInMappedRange: Long,
    val recordsExamined: Int,
    val recordsParsed: Int,
    val recordsSkipped: Int,
    val truncatedByLimit: Boolean,
    val dataRuns: List<NtfsDataRun>,
    val records: List<NtfsMftRecordEntry>,
    val attributeListReferences: List<NtfsAttributeListReference>,
    val warnings: List<String>
)

/**
 * Read-only, bounded enumeration of MFT records addressable through the unnamed \$MFT::$DATA
 * mapping pairs present in record 0. It inventories resident ATTRIBUTE_LIST references but does
 * not yet resolve extension records or merge additional \$MFT extents from them.
 */
object NtfsMftStreamAnalyzer {
    const val DEFAULT_MAX_RECORDS = 512
    const val MAX_RECORDS = 4096
    private const val MAX_SCAN_BYTES = 64L * 1024L * 1024L
    private const val MAX_ATTRIBUTES_PER_RECORD = 256
    private const val MAX_ATTRIBUTE_LIST_ENTRIES = 4096
    private const val MAX_MFT_EXTENSION_REFERENCES = 256
    private const val MAX_TOTAL_MFT_RUNS = 4096
    private const val MAX_NAME_CHARS = 255
    private const val ATTRIBUTE_END = 0xffffffffL
    private const val ATTRIBUTE_LIST = 0x20L
    private const val FILE_NAME = 0x30L
    private val utf16Le = StandardCharsets.UTF_16LE

    fun analyze(
        source: RandomAccessEvidence,
        volumeOffsetBytes: Long,
        partitionLengthBytes: Long,
        maxRecords: Int = DEFAULT_MAX_RECORDS
    ): NtfsMftStreamReport {
        require(maxRecords in 1..MAX_RECORDS) { "maxRecords must be between 1 and $MAX_RECORDS" }

        val boot = FileSystemBootSectorAnalyzer.analyze(source, volumeOffsetBytes, partitionLengthBytes)
        require(boot.filesystem == "NTFS") { "Only NTFS MFT stream analysis is supported" }
        val ntfs = boot.ntfs ?: error("NTFS boot metadata is unavailable")
        val firstReport = NtfsMftAnalyzer.analyze(source, volumeOffsetBytes, partitionLengthBytes)
        require(firstReport.recordNumber == 0L) { "The boot-sector MFT location did not identify record 0" }

        val dataAttribute = firstReport.attributes.firstOrNull {
            it.typeCode == 0x80L && it.name == null
        } ?: throw IllegalArgumentException("The unnamed \$MFT DATA attribute was not found in record 0")
        require(dataAttribute.nonResident) { "\$MFT DATA attribute must be non-resident" }
        val mftDataSize = dataAttribute.dataSizeBytes
            ?: throw IllegalArgumentException("The \$MFT DATA attribute has no valid data size")
        require(mftDataSize > 0) { "\$MFT DATA stream has an empty data size" }
        val runs = dataAttribute.dataRuns
        require(runs.isNotEmpty() && runs.first().startingVcn == 0L) {
            "\$MFT DATA mapping pairs do not begin at VCN 0"
        }
        require(runs.first().startingLcn == ntfs.mftCluster && !runs.first().sparse) {
            "The first \$MFT DATA run does not agree with the boot-sector MFT cluster"
        }

        val clusterBytes = Math.multiplyExact(boot.bytesPerSector.toLong(), boot.sectorsPerCluster.toLong())
        val baseMappedBytes = calculateMappedBytes(runs, clusterBytes)
        val warnings = mutableListOf<String>()
        if (mftDataSize % firstReport.recordSizeBytes != 0L) {
            warnings += "The declared MFT data size is not an exact multiple of the MFT record size; the trailing partial record is ignored."
        }
        val fixedRecord0 = readAndFixRecord(
            source, volumeOffsetBytes, partitionLengthBytes, runs, clusterBytes,
            0L, firstReport.recordSizeBytes, boot.bytesPerSector
        )
        val attributeListResult = readResidentAttributeList(fixedRecord0)
        warnings += attributeListResult.second
        val attrListRefs = attributeListResult.first
        val baseDataAttributeId = dataAttribute.attributeId
        val mftDataReferences = attrListRefs.filter {
            it.attributeType == 0x80L && it.attributeId == baseDataAttributeId && it.name == null &&
                it.referencedRecordNumber != 0L
        }.sortedBy { it.lowestVcn }
        val resolutionResults = mutableListOf<NtfsMftExtensionResolution>()
        val extensionRuns = mutableListOf<NtfsDataRun>()
        val activeRuns = runs.toMutableList()
        var expectedNextVcn = runs.last().let { Math.addExact(it.startingVcn, it.clusterCount) }
        val processedReferences = mftDataReferences.take(MAX_MFT_EXTENSION_REFERENCES)
        if (mftDataReferences.size > MAX_MFT_EXTENSION_REFERENCES) {
            warnings += "MFT ATTRIBUTE_LIST extension references exceed the safety limit ($MAX_MFT_EXTENSION_REFERENCES); remaining references are not processed."
        }
        val seenReferences = mutableSetOf<Pair<Long, Int>>()
        for (reference in processedReferences) {
            val key = reference.referencedRecordNumber to reference.referencedSequenceNumber
            if (!seenReferences.add(key)) {
                resolutionResults += NtfsMftExtensionResolution(
                    reference.referencedRecordNumber, reference.referencedSequenceNumber,
                    reference.lowestVcn, "DUPLICATE", "Repeated extension-record reference; duplicate was not processed.", 0
                )
                continue
            }
            val resolution = runCatching {
                resolveMftDataExtension(
                    source = source,
                    volumeOffsetBytes = volumeOffsetBytes,
                    partitionLengthBytes = partitionLengthBytes,
                    baseRuns = activeRuns,
                    clusterBytes = clusterBytes,
                    recordSizeBytes = firstReport.recordSizeBytes,
                    bytesPerSector = boot.bytesPerSector,
                    baseRecordSequence = firstReport.sequenceNumber,
                    reference = reference,
                    expectedAttributeId = baseDataAttributeId,
                    mftDataSizeBytes = mftDataSize,
                    expectedNextVcn = expectedNextVcn,
                    volumeClusterCount = boot.volumeSizeBytes / clusterBytes
                )
            }
            resolution.fold(
                onSuccess = { resolved ->
                    if (runs.size + extensionRuns.size + resolved.runs.size > MAX_TOTAL_MFT_RUNS) {
                        resolutionResults += NtfsMftExtensionResolution(
                            reference.referencedRecordNumber, reference.referencedSequenceNumber,
                            reference.lowestVcn, "UNRESOLVED", "MFT extension would exceed the total run-list safety limit ($MAX_TOTAL_MFT_RUNS).", 0
                        )
                    } else {
                        extensionRuns += resolved.runs
                        activeRuns += resolved.runs
                        expectedNextVcn = resolved.nextVcn
                        resolutionResults += NtfsMftExtensionResolution(
                            reference.referencedRecordNumber, reference.referencedSequenceNumber,
                            reference.lowestVcn, "RESOLVED", resolved.detail, resolved.runs.size
                        )
                    }
                },
                onFailure = { error ->
                    resolutionResults += NtfsMftExtensionResolution(
                        reference.referencedRecordNumber, reference.referencedSequenceNumber,
                        reference.lowestVcn, "UNRESOLVED", error.message ?: "Extension record could not be resolved.", 0
                    )
                }
            )
        }
        val mergedRuns = runs + extensionRuns
        require(mergedRuns.size <= MAX_TOTAL_MFT_RUNS) { "Merged MFT mapping pairs exceed the safety limit" }
        val mergedMappedBytes = calculateMappedBytes(mergedRuns, clusterBytes)
        val unresolvedExtensionCount = resolutionResults.count { it.status != "RESOLVED" } +
            (mftDataReferences.size - processedReferences.size)
        val streamComplete = mergedMappedBytes >= mftDataSize && unresolvedExtensionCount == 0
        if (resolutionResults.any { it.status != "RESOLVED" }) {
            warnings += "One or more MFT DATA extension references could not be resolved; enumeration uses only the contiguous, verified mapping pairs."
        }
        if (streamComplete) {
            warnings += "All declared MFT DATA bytes are covered by the verified mapping pairs available through record 0 and its resolved extension references."
        } else if (mergedMappedBytes < mftDataSize) {
            warnings += "The verified mapping pairs cover $mergedMappedBytes bytes of the declared $mftDataSize-byte MFT stream. Remaining extents are not available or not verified."
        }
        if (baseMappedBytes < mergedMappedBytes) {
            warnings += "Resolved ATTRIBUTE_LIST references expanded the verified MFT mapping from $baseMappedBytes to $mergedMappedBytes bytes."
        }
        val usableStreamBytes = minOf(mftDataSize, mergedMappedBytes)
        val recordsAvailable = usableStreamBytes / firstReport.recordSizeBytes
        val scanByteLimitRecords = (MAX_SCAN_BYTES / firstReport.recordSizeBytes).coerceAtLeast(1).toInt()
        val effectiveLimit = minOf(maxRecords, scanByteLimitRecords)
        val recordsToExamine = minOf(recordsAvailable, effectiveLimit.toLong()).toInt()
        if (recordsAvailable > recordsToExamine) {
            warnings += "Enumeration was limited to $recordsToExamine records by the caller or the $MAX_SCAN_BYTES-byte safety cap."
        }

        val records = mutableListOf<NtfsMftRecordEntry>()
        var examined = 0
        var skipped = 0
        for (slot in 0 until recordsToExamine) {
            examined++
            val logicalOffset = Math.multiplyExact(slot.toLong(), firstReport.recordSizeBytes.toLong())
            val parsedResult = runCatching {
                val recordBytes = if (slot == 0) fixedRecord0 else {
                    val raw = readVirtual(
                        source, volumeOffsetBytes, partitionLengthBytes, mergedRuns, clusterBytes,
                        logicalOffset, firstReport.recordSizeBytes
                    )
                    when {
                        raw.all { it == 0.toByte() } -> null
                        String(raw, 0, 4, StandardCharsets.US_ASCII) != "FILE" -> {
                            warnings += "MFT slot $slot was skipped because its signature is not FILE."
                            null
                        }
                        else -> raw.copyOf().also { applyUsaFixups(it, boot.bytesPerSector) }
                    }
                }
                if (recordBytes == null) null else parseRecordSlot(recordBytes, slot.toLong(), logicalOffset)
            }
            parsedResult.fold(
                onSuccess = { parsed ->
                    if (parsed == null) skipped++
                    else { records += parsed; warnings += parsed.warnings }
                },
                onFailure = { error ->
                    skipped++
                    warnings += "MFT slot $slot was skipped: ${error.message ?: "invalid record"}"
                }
            )
        }

        return NtfsMftStreamReport(
            volumeOffsetBytes = volumeOffsetBytes,
            mftDataSizeBytes = mftDataSize,
            recordSizeBytes = firstReport.recordSizeBytes,
            mappedStreamBytes = mergedMappedBytes,
            mftStreamComplete = streamComplete,
            extensionReferencesSeen = mftDataReferences.size,
            extensionReferencesResolved = resolutionResults.count { it.status == "RESOLVED" },
            unresolvedExtensionReferences = unresolvedExtensionCount,
            extensionResolutions = resolutionResults,
            recordsAvailableInMappedRange = recordsAvailable,
            recordsExamined = examined,
            recordsParsed = records.size,
            recordsSkipped = skipped,
            truncatedByLimit = recordsAvailable > recordsToExamine,
            dataRuns = mergedRuns,
            records = records,
            attributeListReferences = attrListRefs,
            warnings = warnings.distinct()
        )
    }

    private data class ResolvedMftExtension(val runs: List<NtfsDataRun>, val nextVcn: Long, val detail: String)

    private fun resolveMftDataExtension(
        source: RandomAccessEvidence,
        volumeOffsetBytes: Long,
        partitionLengthBytes: Long,
        baseRuns: List<NtfsDataRun>,
        clusterBytes: Long,
        recordSizeBytes: Int,
        bytesPerSector: Int,
        baseRecordSequence: Int,
        reference: NtfsAttributeListReference,
        expectedAttributeId: Int,
        mftDataSizeBytes: Long,
        expectedNextVcn: Long,
        volumeClusterCount: Long
    ): ResolvedMftExtension {
        require(reference.lowestVcn == expectedNextVcn) {
            "ATTRIBUTE_LIST reference for record ${reference.referencedRecordNumber} starts at VCN ${reference.lowestVcn}; expected $expectedNextVcn. A gap or overlap was not merged."
        }
        val logicalOffset = Math.multiplyExact(reference.referencedRecordNumber, recordSizeBytes.toLong())
        require(logicalOffset <= mftDataSizeBytes && recordSizeBytes.toLong() <= mftDataSizeBytes - logicalOffset) {
            "Referenced MFT extension record ${reference.referencedRecordNumber} lies outside the declared MFT DATA size."
        }
        val raw = readVirtual(
            source, volumeOffsetBytes, partitionLengthBytes, baseRuns, clusterBytes,
            logicalOffset, recordSizeBytes
        )
        require(ascii(raw, 0, 4) == "FILE") {
            "Referenced MFT extension record ${reference.referencedRecordNumber} is not addressable through currently verified base MFT runs."
        }
        val record = raw.copyOf()
        applyUsaFixups(record, bytesPerSector)
        val recordSequence = u16(record, 16)
        require(recordSequence == reference.referencedSequenceNumber) {
            "Extension record ${reference.referencedRecordNumber} sequence mismatch: ATTRIBUTE_LIST=${reference.referencedSequenceNumber}, record=$recordSequence."
        }
        val recordNumber = u32(record, 44)
        require(recordNumber == reference.referencedRecordNumber) {
            "Extension record slot ${reference.referencedRecordNumber} contains header record number $recordNumber."
        }
        val flags = u16(record, 22)
        require((flags and 0x0001) != 0) { "Referenced MFT extension record ${reference.referencedRecordNumber} is not marked in-use." }
        val baseReference = u64Raw(record, 32)
        val baseRecordNumber = baseReference and 0x0000FFFFFFFFFFFFL
        val baseSequence = ((baseReference ushr 48) and 0xffffL).toInt()
        require(baseRecordNumber == 0L && baseSequence == baseRecordSequence) {
            "MFT extension record ${reference.referencedRecordNumber} does not reference base record 0 with the expected sequence."
        }

        val firstAttribute = u16(record, 20)
        val bytesInUse = u32(record, 24)
        val bytesAllocated = u32(record, 28)
        require(bytesAllocated in 48L..recordSizeBytes.toLong() && bytesInUse in 48L..bytesAllocated) {
            "MFT extension record ${reference.referencedRecordNumber} has invalid record-size fields."
        }
        require(firstAttribute >= 48 && firstAttribute % 8 == 0 && firstAttribute + 4 <= bytesInUse) {
            "MFT extension record ${reference.referencedRecordNumber} has an invalid first-attribute offset."
        }
        val matching = findExtensionDataAttribute(
            record, firstAttribute, bytesInUse.toInt(), expectedAttributeId,
            reference, volumeClusterCount
        ) ?: throw IllegalArgumentException(
            "MFT extension record ${reference.referencedRecordNumber} does not contain the referenced unnamed DATA attribute ID $expectedAttributeId."
        )
        require(matching.firstVcn == reference.lowestVcn) {
            "MFT extension DATA attribute LowestVCN ${matching.firstVcn} does not match ATTRIBUTE_LIST value ${reference.lowestVcn}."
        }
        require(matching.firstVcn == expectedNextVcn) {
            "MFT extension DATA extent begins at VCN ${matching.firstVcn}; expected $expectedNextVcn."
        }
        val nextVcn = Math.addExact(matching.lastVcn, 1L)
        validateNoPhysicalOverlap(baseRuns + matching.runs)
        return ResolvedMftExtension(
            runs = matching.runs,
            nextVcn = nextVcn,
            detail = "Validated extension record ${reference.referencedRecordNumber}, sequence $recordSequence, base reference 0/$baseSequence; merged ${matching.runs.size} run(s) covering VCN ${matching.firstVcn}..${matching.lastVcn}."
        )
    }

    private data class ExtensionDataAttribute(val firstVcn: Long, val lastVcn: Long, val runs: List<NtfsDataRun>)

    private fun findExtensionDataAttribute(
        record: ByteArray,
        start: Int,
        usedEnd: Int,
        expectedAttributeId: Int,
        reference: NtfsAttributeListReference,
        volumeClusterCount: Long
    ): ExtensionDataAttribute? {
        var cursor = start
        var count = 0
        while (cursor + 4 <= usedEnd) {
            val type = u32(record, cursor)
            if (type == ATTRIBUTE_END) return null
            require(count++ < MAX_ATTRIBUTES_PER_RECORD) { "MFT extension record contains too many attributes" }
            require(cursor + 16 <= usedEnd) { "MFT extension attribute header is truncated" }
            val length = u32(record, cursor + 4)
            require(length >= 16 && length <= (usedEnd - cursor).toLong() && length <= Int.MAX_VALUE && length % 8L == 0L) {
                "MFT extension attribute length is invalid or unaligned."
            }
            val nonResident = u8(record, cursor + 8)
            val nameLength = u8(record, cursor + 9)
            val attrId = u16(record, cursor + 14)
            if (type == 0x80L && attrId == expectedAttributeId) {
                require(nonResident == 1) { "Referenced MFT DATA extent is resident; expected a non-resident extent." }
                require(nameLength == 0 && reference.name == null) { "Referenced MFT DATA extent name does not match the unnamed base DATA attribute." }
                require(length >= 64) { "Non-resident MFT DATA extension header is truncated." }
                val firstVcn = u64(record, cursor + 16)
                val lastVcn = u64(record, cursor + 24)
                val mappingOffset = u16(record, cursor + 32)
                require(mappingOffset >= 64 && mappingOffset < length) { "MFT extension mapping-pairs offset is invalid." }
                val runs = decodeExtensionMappingPairs(
                    record, cursor + mappingOffset, cursor + length.toInt(), firstVcn, lastVcn,
                    volumeClusterCount
                )
                return ExtensionDataAttribute(firstVcn, lastVcn, runs)
            }
            cursor += length.toInt()
        }
        return null
    }

    private fun decodeExtensionMappingPairs(
        record: ByteArray,
        start: Int,
        end: Int,
        firstVcn: Long,
        lastVcn: Long,
        volumeClusterCount: Long
    ): List<NtfsDataRun> {
        require(firstVcn >= 0 && lastVcn >= firstVcn) { "MFT extension VCN range is invalid." }
        val runs = mutableListOf<NtfsDataRun>()
        var cursor = start
        var currentVcn = firstVcn
        var currentLcn = 0L
        var terminated = false
        while (cursor < end) {
            val header = u8(record, cursor++)
            if (header == 0) { terminated = true; break }
            require(runs.size < MAX_TOTAL_MFT_RUNS) { "MFT extension mapping-pairs list exceeds the run limit." }
            val lengthWidth = header and 0x0f
            val offsetWidth = (header ushr 4) and 0x0f
            require(lengthWidth in 1..8 && offsetWidth in 1..8) { "MFT extension mapping-pairs header has invalid field widths." }
            require(cursor.toLong() + lengthWidth + offsetWidth <= end.toLong()) { "MFT extension mapping-pairs entry is truncated." }
            val clusterCount = readUnsignedLittleEndian(record, cursor, lengthWidth)
            require(clusterCount > 0) { "MFT extension mapping-pairs entry has zero clusters." }
            cursor += lengthWidth
            val delta = readSignedLittleEndian(record, cursor, offsetWidth)
            cursor += offsetWidth
            currentLcn = Math.addExact(currentLcn, delta)
            require(currentLcn >= 0 && currentLcn < volumeClusterCount && clusterCount <= volumeClusterCount - currentLcn) {
                "MFT extension mapping-pairs run points outside the declared NTFS volume."
            }
            runs += NtfsDataRun(currentVcn, clusterCount, currentLcn, false)
            currentVcn = Math.addExact(currentVcn, clusterCount)
        }
        require(terminated) { "MFT extension mapping-pairs list has no terminator." }
        require(runs.isNotEmpty() && currentVcn - 1 == lastVcn) {
            "MFT extension mapping-pairs do not exactly cover VCN $firstVcn..$lastVcn."
        }
        return runs
    }

    private fun readUnsignedLittleEndian(record: ByteArray, offset: Int, width: Int): Long {
        require(width in 1..8)
        if (width == 8) require((record[offset + 7].toInt() and 0x80) == 0) { "MFT run length exceeds signed 64-bit range." }
        var value = 0L
        for (index in 0 until width) value = value or ((record[offset + index].toLong() and 0xffL) shl (8 * index))
        return value
    }

    private fun readSignedLittleEndian(record: ByteArray, offset: Int, width: Int): Long {
        var value = 0L
        for (index in 0 until width) value = value or ((record[offset + index].toLong() and 0xffL) shl (8 * index))
        if (width < 8 && (record[offset + width - 1].toInt() and 0x80) != 0) {
            value = value or (-1L shl (width * 8))
        }
        return value
    }

    private fun calculateMappedBytes(runs: List<NtfsDataRun>, clusterBytes: Long): Long {
        validateNoPhysicalOverlap(runs)
        var expectedVcn = 0L
        for (run in runs) {
            require(run.startingVcn == expectedVcn) {
                "MFT DATA mapping pairs contain a VCN gap or overlap at VCN $expectedVcn"
            }
            require(!run.sparse && run.startingLcn != null) {
                "Sparse runs are not accepted in the \$MFT DATA stream"
            }
            expectedVcn = Math.addExact(expectedVcn, run.clusterCount)
        }
        return Math.multiplyExact(expectedVcn, clusterBytes)
    }

    private fun validateNoPhysicalOverlap(runs: List<NtfsDataRun>) {
        val physicalRuns = runs.filter { !it.sparse && it.startingLcn != null }
            .sortedBy { it.startingLcn }
        var previousEnd = -1L
        for (run in physicalRuns) {
            val start = run.startingLcn ?: continue
            val endExclusive = Math.addExact(start, run.clusterCount)
            require(start >= previousEnd) {
                "MFT physical mapping pairs overlap at LCN $start; conflicting extents were not merged."
            }
            previousEnd = endExclusive
        }
    }

    private fun readAndFixRecord(
        source: RandomAccessEvidence,
        volumeOffset: Long,
        partitionLength: Long,
        runs: List<NtfsDataRun>,
        clusterBytes: Long,
        recordNumber: Long,
        recordSize: Int,
        bytesPerSector: Int
    ): ByteArray {
        val logicalOffset = Math.multiplyExact(recordNumber, recordSize.toLong())
        val raw = readVirtual(source, volumeOffset, partitionLength, runs, clusterBytes, logicalOffset, recordSize)
        require(ascii(raw, 0, 4) == "FILE") { "MFT record $recordNumber does not have the FILE signature" }
        val fixed = raw.copyOf()
        applyUsaFixups(fixed, bytesPerSector)
        return fixed
    }

    private fun readVirtual(
        source: RandomAccessEvidence,
        volumeOffset: Long,
        partitionLength: Long,
        runs: List<NtfsDataRun>,
        clusterBytes: Long,
        logicalOffset: Long,
        length: Int
    ): ByteArray {
        require(logicalOffset >= 0 && length >= 0) { "MFT virtual-stream read range is invalid" }
        val logicalEnd = Math.addExact(logicalOffset, length.toLong())
        val result = ByteArray(length)
        var copied = 0
        while (copied < length) {
            val virtualPosition = Math.addExact(logicalOffset, copied.toLong())
            val vcn = virtualPosition / clusterBytes
            val withinCluster = virtualPosition % clusterBytes
            val run = runs.firstOrNull { vcn >= it.startingVcn && vcn - it.startingVcn < it.clusterCount }
                ?: throw IllegalArgumentException("MFT virtual offset $virtualPosition is not covered by the available mapping pairs")
            require(!run.sparse && run.startingLcn != null) { "Sparse run encountered while reading an MFT record" }
            val clustersRemaining = run.clusterCount - (vcn - run.startingVcn)
            val bytesInRun = Math.subtractExact(Math.multiplyExact(clustersRemaining, clusterBytes), withinCluster)
            val count = minOf((length - copied).toLong(), bytesInRun).toInt()
            val lcn = Math.addExact(run.startingLcn, vcn - run.startingVcn)
            val physicalRelative = Math.addExact(Math.multiplyExact(lcn, clusterBytes), withinCluster)
            val physicalAbsolute = Math.addExact(volumeOffset, physicalRelative)
            require(physicalRelative <= partitionLength && count.toLong() <= partitionLength - physicalRelative) {
                "MFT physical read exceeds the supplied partition boundary"
            }
            require(physicalAbsolute <= source.sizeBytes && count.toLong() <= source.sizeBytes - physicalAbsolute) {
                "MFT physical read exceeds the evidence image boundary"
            }
            val chunk = source.readAt(physicalAbsolute, count)
            require(chunk.size == count) { "MFT record data is truncated at virtual offset $virtualPosition" }
            chunk.copyInto(result, copied)
            copied += count
        }
        require(logicalEnd >= logicalOffset) { "MFT virtual-stream read overflow" }
        return result
    }

    private fun parseRecordSlot(record: ByteArray, slot: Long, logicalOffset: Long): NtfsMftRecordEntry? {
        if (record.all { it == 0.toByte() }) return null
        if (ascii(record, 0, 4) != "FILE") return null
        val warnings = mutableListOf<String>()
        val recordNumber = u32(record, 44)
        val sequence = u16(record, 16)
        val flags = u16(record, 22)
        val bytesInUse = u32(record, 24)
        val bytesAllocated = u32(record, 28)
        val firstAttribute = u16(record, 20)
        require(bytesAllocated in 48L..record.size.toLong()) { "MFT slot $slot has an invalid allocated-size field" }
        require(bytesInUse in 48L..bytesAllocated) { "MFT slot $slot has an invalid bytes-in-use field" }
        require(firstAttribute >= 48 && firstAttribute % 8 == 0 && firstAttribute + 4 <= bytesInUse) {
            "MFT slot $slot has an invalid first-attribute offset"
        }
        if (recordNumber != slot) warnings += "MFT slot $slot reports record number $recordNumber in its header."

        var cursor = firstAttribute
        var terminated = false
        var chosenName: String? = null
        var chosenNamespace: Int? = null
        var parentRecord: Long? = null
        var realSize: Long? = null
        var attributes = 0
        while (cursor + 4 <= bytesInUse.toInt()) {
            val type = u32(record, cursor)
            if (type == ATTRIBUTE_END) {
                terminated = true
                break
            }
            require(attributes++ < MAX_ATTRIBUTES_PER_RECORD) { "MFT slot $slot has too many attributes" }
            require(cursor + 16 <= bytesInUse.toInt()) { "MFT slot $slot has a truncated attribute header" }
            val attributeLength = u32(record, cursor + 4)
            require(attributeLength >= 16 && attributeLength <= (bytesInUse - cursor).toLong() && attributeLength <= Int.MAX_VALUE) {
                "MFT slot $slot has an out-of-bounds attribute length"
            }
            require(attributeLength % 8L == 0L) { "MFT slot $slot has an unaligned attribute" }
            val end = cursor + attributeLength.toInt()
            val nonResident = u8(record, cursor + 8)
            require(nonResident in 0..1) { "MFT slot $slot has an invalid attribute residency flag" }
            val nameLength = u8(record, cursor + 9)
            val nameOffset = u16(record, cursor + 10)
            require(nameLength <= MAX_NAME_CHARS) { "MFT slot $slot has an oversized attribute name" }
            val headerSize = if (nonResident == 0) 24 else 64
            require(attributeLength >= headerSize) { "MFT slot $slot attribute header is truncated" }
            if (nameLength > 0) {
                require(nameOffset >= headerSize && nameOffset.toLong() + nameLength.toLong() * 2 <= attributeLength) {
                    "MFT slot $slot attribute name exceeds its boundary"
                }
            }
            if (nonResident == 0) {
                val valueLength = u32(record, cursor + 16)
                val valueOffset = u16(record, cursor + 20)
                require(valueOffset >= 24 && valueOffset.toLong() + valueLength <= attributeLength) {
                    "MFT slot $slot resident attribute value exceeds its boundary"
                }
                if (nameLength > 0) {
                    val nameEnd = nameOffset.toLong() + nameLength.toLong() * 2
                    val valueEnd = valueOffset.toLong() + valueLength
                    require(valueEnd <= nameOffset || valueOffset.toLong() >= nameEnd) {
                        "MFT slot $slot attribute name overlaps its value"
                    }
                }
            } else {
                val mappingPairsOffset = u16(record, cursor + 32)
                require(mappingPairsOffset >= 64 && mappingPairsOffset < attributeLength) {
                    "MFT slot $slot non-resident mapping-pairs offset is invalid"
                }
                if (nameLength > 0) require(nameOffset.toLong() + nameLength.toLong() * 2 <= mappingPairsOffset.toLong()) {
                    "MFT slot $slot attribute name overlaps mapping pairs"
                }
            }
            if (type == FILE_NAME && nonResident == 0) {
                val valueLength = u32(record, cursor + 16)
                val valueOffset = u16(record, cursor + 20)
                require(valueLength >= 66) {
                    "MFT slot $slot FILE_NAME value is too short"
                }
                val value = cursor + valueOffset
                val nameLengthChars = u8(record, value + 64)
                val namespace = u8(record, value + 65)
                require(66L + nameLengthChars.toLong() * 2 <= valueLength) {
                    "MFT slot $slot FILE_NAME text exceeds its value boundary"
                }
                val decodedName = String(record, value + 66, nameLengthChars * 2, utf16Le)
                // Prefer Win32/Win32+DOS names, then POSIX, then DOS aliases.
                fun namespaceRank(value: Int?): Int = when (value) { 1, 3 -> 3; 0 -> 2; 2 -> 1; else -> 0 }
                if (chosenName == null || namespaceRank(namespace) > namespaceRank(chosenNamespace)) {
                    chosenName = decodedName
                    chosenNamespace = namespace
                    parentRecord = readFileReferenceNumber(record, value)
                    realSize = u64(record, value + 48)
                }
            }
            cursor = end
        }
        require(terminated) { "MFT slot $slot has no attribute terminator" }
        return NtfsMftRecordEntry(
            slotNumber = slot,
            recordNumberInHeader = recordNumber,
            sequenceNumber = sequence,
            inUse = (flags and 0x0001) != 0,
            directory = (flags and 0x0002) != 0,
            fileName = chosenName,
            nameNamespace = chosenNamespace,
            parentRecordNumber = parentRecord,
            realSizeBytes = realSize,
            recordOffsetInMftBytes = logicalOffset,
            warnings = warnings
        )
    }

    private fun readResidentAttributeList(record: ByteArray): Pair<List<NtfsAttributeListReference>, List<String>> {
        val references = mutableListOf<NtfsAttributeListReference>()
        val warnings = mutableListOf<String>()
        val bytesInUse = u32(record, 24).toInt()
        val firstAttribute = u16(record, 20)
        var cursor = firstAttribute
        var foundTerminator = false
        var attributeCount = 0
        while (cursor + 4 <= bytesInUse) {
            val type = u32(record, cursor)
            if (type == ATTRIBUTE_END) { foundTerminator = true; break }
            require(attributeCount++ < MAX_ATTRIBUTES_PER_RECORD) { "MFT record 0 contains too many attributes" }
            val length = u32(record, cursor + 4).toInt()
            require(length >= 16 && cursor + length <= bytesInUse) { "MFT record 0 contains an invalid attribute while reading ATTRIBUTE_LIST" }
            if (type == ATTRIBUTE_LIST) {
                val nonResident = u8(record, cursor + 8)
                if (nonResident != 0) {
                    warnings += "ATTRIBUTE_LIST is non-resident; parsing its external value is deferred."
                } else {
                    require(length >= 24) { "Resident ATTRIBUTE_LIST header is truncated" }
                    val valueLength = u32(record, cursor + 16).toInt()
                    val valueOffset = u16(record, cursor + 20)
                    require(valueOffset >= 24 && valueLength >= 0 && valueOffset.toLong() + valueLength <= length) {
                        "Resident ATTRIBUTE_LIST value exceeds its attribute boundary"
                    }
                    parseAttributeListEntries(record, cursor + valueOffset, valueLength, references)
                }
            }
            cursor += length
        }
        require(foundTerminator) { "MFT record 0 attribute terminator was not found while reading ATTRIBUTE_LIST" }
        return references to warnings
    }

    private fun parseAttributeListEntries(
        record: ByteArray,
        start: Int,
        valueLength: Int,
        output: MutableList<NtfsAttributeListReference>
    ) {
        var cursor = 0
        while (cursor < valueLength) {
            require(output.size < MAX_ATTRIBUTE_LIST_ENTRIES) { "ATTRIBUTE_LIST exceeds the supported entry limit" }
            require(valueLength - cursor >= 26) { "ATTRIBUTE_LIST entry header is truncated" }
            val entryStart = start + cursor
            val type = u32(record, entryStart)
            val entryLength = u16(record, entryStart + 4)
            val nameLength = u8(record, entryStart + 6)
            val nameOffset = u8(record, entryStart + 7)
            require(entryLength >= 26 && entryLength % 8 == 0 && entryLength <= valueLength - cursor) {
                "ATTRIBUTE_LIST entry length is invalid or not 8-byte aligned"
            }
            val lowestVcn = u64(record, entryStart + 8)
            val fileReference = u64Raw(record, entryStart + 16)
            val attributeId = u16(record, entryStart + 24)
            val name = if (nameLength == 0) null else {
                require(nameOffset >= 26 && nameOffset.toLong() + nameLength.toLong() * 2 <= entryLength) {
                    "ATTRIBUTE_LIST entry name exceeds its boundary"
                }
                String(record, entryStart + nameOffset, nameLength * 2, utf16Le)
            }
            output += NtfsAttributeListReference(
                attributeType = type,
                lowestVcn = lowestVcn,
                referencedRecordNumber = fileReference and 0x0000FFFFFFFFFFFFL,
                referencedSequenceNumber = ((fileReference ushr 48) and 0xffffL).toInt(),
                attributeId = attributeId,
                name = name
            )
            cursor += entryLength
        }
    }

    private fun applyUsaFixups(record: ByteArray, bytesPerSector: Int) {
        require(bytesPerSector >= 256 && record.size % bytesPerSector == 0) { "MFT record size is not a whole number of sectors" }
        val usaOffset = u16(record, 4)
        val usaCount = u16(record, 6)
        val expected = record.size / bytesPerSector + 1
        require(usaCount == expected) { "MFT slot has an invalid Update Sequence Array count" }
        require(usaOffset >= 48 && usaOffset.toLong() + usaCount.toLong() * 2 <= record.size) {
            "MFT slot Update Sequence Array exceeds the record boundary"
        }
        val usn = u16(record, usaOffset)
        for (sector in 1 until usaCount) {
            val trailer = sector * bytesPerSector - 2
            require(u16(record, trailer) == usn) { "MFT slot Update Sequence Array mismatch at sector ${sector - 1}" }
            putU16(record, trailer, u16(record, usaOffset + sector * 2))
        }
    }

    private fun readFileReferenceNumber(b: ByteArray, o: Int): Long = u64Raw(b, o) and 0x0000FFFFFFFFFFFFL
    private fun u64Raw(b: ByteArray, o: Int): Long {
        var value = 0L
        for (i in 0 until 8) value = value or ((b[o + i].toLong() and 0xffL) shl (8 * i))
        return value
    }
    private fun u64(b: ByteArray, o: Int): Long {
        val value = u64Raw(b, o)
        require(value >= 0) { "NTFS value exceeds the supported signed 64-bit range" }
        return value
    }
    private fun u32(b: ByteArray, o: Int): Long = u16(b, o).toLong() or (u16(b, o + 2).toLong() shl 16)
    private fun u16(b: ByteArray, o: Int): Int = u8(b, o) or (u8(b, o + 1) shl 8)
    private fun u8(b: ByteArray, o: Int): Int = b[o].toInt() and 0xff
    private fun ascii(b: ByteArray, offset: Int, length: Int): String = String(b, offset, length, StandardCharsets.US_ASCII)
    private fun putU16(b: ByteArray, o: Int, value: Int) { b[o] = value.toByte(); b[o + 1] = (value ushr 8).toByte() }
}
