package com.example.forensics.core.image

import java.nio.charset.StandardCharsets
import java.util.ArrayDeque

/** A FILE_NAME key recovered from an NTFS directory index, not file content. */
data class NtfsDirectoryIndexEntry(
    val directoryRecordNumber: Long,
    val directorySequenceNumber: Int,
    val fileRecordNumber: Long,
    val fileSequenceNumber: Int,
    val name: String,
    val nameNamespace: Int,
    val source: String,
    val indexBufferVcn: Long?,
    val status: String,
    val detail: String
)

data class NtfsDirectoryIndexSummary(
    val directoryRecordNumber: Long,
    val directorySequenceNumber: Int,
    val directoryName: String?,
    val indexRootPresent: Boolean,
    val rootIndexEntries: Int,
    val allocationBuffersVisited: Int,
    val allocationIndexEntries: Int,
    val indexBufferSizeBytes: Int?,
    val warnings: List<String>
)

data class NtfsDirectoryTreeItem(
    val path: String,
    val recordNumber: Long,
    val sequenceNumber: Int,
    val directory: Boolean,
    val inUse: Boolean,
    val sizeBytes: Long?
)

data class NtfsDirectoryIndexReport(
    val mftRecordsExamined: Int,
    val directoryRecordsExamined: Int,
    val directoriesWithIndex: Int,
    val rootIndexEntries: Int,
    val allocationBuffersVisited: Int,
    val allocationIndexEntries: Int,
    val verifiedLinks: Int,
    val unresolvedLinks: Int,
    val mftStreamComplete: Boolean,
    val entries: List<NtfsDirectoryIndexEntry>,
    val directorySummaries: List<NtfsDirectoryIndexSummary>,
    val tree: List<NtfsDirectoryTreeItem>,
    val warnings: List<String>
)

/**
 * Read-only, bounded NTFS $I30 directory-index parser. It follows B-tree child VCNs from
 * $INDEX_ROOT, checks $BITMAP allocation bits, applies INDX update-sequence fixups, and
 * verifies each index reference against the enumerated MFT record and its $FILE_NAME metadata.
 * It never opens file data streams and never writes to the evidence source.
 */
object NtfsDirectoryIndexAnalyzer {
    const val DEFAULT_MAX_MFT_RECORDS = NtfsMftStreamAnalyzer.DEFAULT_MAX_RECORDS
    const val MAX_MFT_RECORDS = NtfsMftStreamAnalyzer.MAX_RECORDS
    private const val MAX_ATTRIBUTES_PER_RECORD = 256
    private const val MAX_INDEX_ENTRIES_PER_NODE = 8192
    private const val MAX_INDEX_BUFFERS_PER_DIRECTORY = 512
    private const val MAX_TOTAL_INDEX_BUFFERS = 4096
    private const val MAX_TOTAL_INDEX_BYTES = 64L * 1024L * 1024L
    private const val MAX_BITMAP_BYTES = 1024 * 1024
    private const val MAX_TREE_ITEMS = 10000
    private const val MAX_TREE_DEPTH = 64
    private const val MAX_NAME_CHARS = 255
    private const val ATTR_END = 0xffffffffL
    private const val ATTR_FILE_NAME = 0x30L
    private const val ATTR_INDEX_ROOT = 0x90L
    private const val ATTR_INDEX_ALLOCATION = 0xa0L
    private const val ATTR_BITMAP = 0xb0L
    private const val INDEX_ENTRY_NODE = 0x0001
    private const val INDEX_ENTRY_END = 0x0002
    private const val INDEX_HEADER_HAS_SUBNODES = 0x01
    private val utf16Le = StandardCharsets.UTF_16LE

    private data class FileNameValue(
        val name: String,
        val namespace: Int,
        val parentRecordNumber: Long,
        val parentSequenceNumber: Int,
        val realSizeBytes: Long
    )

    private data class AttributeValue(
        val type: Long,
        val name: String?,
        val residentValue: ByteArray?,
        val runs: List<NtfsDataRun>,
        val dataSizeBytes: Long
    )

    private data class ParsedFileRecord(
        val slot: Long,
        val recordNumberInHeader: Long,
        val sequence: Int,
        val inUse: Boolean,
        val directory: Boolean,
        val names: List<FileNameValue>,
        val indexRoot: ByteArray?,
        val indexAllocation: AttributeValue?,
        val bitmap: AttributeValue?,
        val warnings: List<String>
    )

    private data class ParsedIndexRoot(
        val indexBufferSizeBytes: Int,
        val entries: List<ParsedIndexEntry>,
        val hasSubnodes: Boolean
    )

    private data class ParsedIndexEntry(
        val fileRecordNumber: Long?,
        val fileSequenceNumber: Int?,
        val name: String?,
        val namespace: Int?,
        val parentRecordNumber: Long?,
        val parentSequenceNumber: Int?,
        val childVcn: Long?,
        val isLast: Boolean
    )

    private data class DirectoryParseAccumulator(
        val entries: MutableList<NtfsDirectoryIndexEntry> = mutableListOf(),
        var rootEntries: Int = 0,
        var buffersVisited: Int = 0,
        var allocationEntries: Int = 0,
        val warnings: MutableList<String> = mutableListOf()
    )

    fun analyze(
        source: RandomAccessEvidence,
        volumeOffsetBytes: Long,
        partitionLengthBytes: Long,
        maxRecords: Int = DEFAULT_MAX_MFT_RECORDS
    ): NtfsDirectoryIndexReport {
        require(maxRecords in 1..MAX_MFT_RECORDS) { "maxRecords must be between 1 and $MAX_MFT_RECORDS" }
        val boot = FileSystemBootSectorAnalyzer.analyze(source, volumeOffsetBytes, partitionLengthBytes)
        require(boot.filesystem == "NTFS") { "Only NTFS directory-index analysis is supported" }
        val mftReport = NtfsMftStreamAnalyzer.analyze(source, volumeOffsetBytes, partitionLengthBytes, maxRecords)
        val clusterBytes = Math.multiplyExact(boot.bytesPerSector.toLong(), boot.sectorsPerCluster.toLong())
        val volumeClusterCount = boot.volumeSizeBytes / clusterBytes

        val parsedRecords = linkedMapOf<Long, ParsedFileRecord>()
        val globalWarnings = mutableListOf<String>()
        for (entry in mftReport.records) {
            val parseResult = runCatching {
                val logicalOffset = Math.multiplyExact(entry.slotNumber, mftReport.recordSizeBytes.toLong())
                val raw = readVirtual(
                    source, volumeOffsetBytes, partitionLengthBytes, mftReport.dataRuns,
                    clusterBytes, mftReport.mftDataSizeBytes, logicalOffset, mftReport.recordSizeBytes
                )
                require(raw.size == mftReport.recordSizeBytes && ascii(raw, 0, 4) == "FILE") {
                    "MFT slot does not contain a complete FILE record"
                }
                val fixed = raw.copyOf()
                applyUsaFixups(fixed, boot.bytesPerSector, "MFT record ${entry.slotNumber}")
                parseFileRecord(fixed, entry.slotNumber, volumeClusterCount)
            }
            parseResult.onSuccess { parsed ->
                if (parsed.slot == entry.slotNumber) parsedRecords[entry.slotNumber] = parsed
            }.onFailure { error ->
                globalWarnings += "MFT record ${entry.slotNumber} could not be revalidated for directory analysis: ${error.message ?: "invalid record"}"
            }
        }

        if (!mftReport.mftStreamComplete) {
            globalWarnings += "The verified MFT stream is partial; the directory tree can contain only records and indexes reached in the currently mapped MFT range."
        }
        if (mftReport.truncatedByLimit) {
            globalWarnings += "MFT record enumeration reached its configured limit ($maxRecords); references to unenumerated records remain unverified."
        }
        val directoryCandidates = parsedRecords.values.filter { it.inUse && it.directory }.sortedBy { it.slot }
        val directoryRecords = directoryCandidates.filter { candidate ->
            if (candidate.recordNumberInHeader == candidate.slot) true
            else {
                globalWarnings += "Directory MFT slot ${candidate.slot} reports record number ${candidate.recordNumberInHeader} in its FILE header; its index was not traversed."
                false
            }
        }
        val allEntries = mutableListOf<NtfsDirectoryIndexEntry>()
        val summaries = mutableListOf<NtfsDirectoryIndexSummary>()
        var totalBuffers = 0
        var totalIndexBytes = 0L

        for (directory in directoryRecords) {
            val accumulator = DirectoryParseAccumulator()
            val rootValue = directory.indexRoot
            if (rootValue == null) {
                accumulator.warnings += "No resident \$INDEX_ROOT named \$I30 was found in this base MFT record. Directory attribute extensions are not resolved in this stage."
            } else {
                val root = runCatching { parseIndexRoot(rootValue) }.getOrElse {
                    accumulator.warnings += "\$INDEX_ROOT parsing failed: ${it.message ?: "invalid index root"}"
                    null
                }
                if (root != null) {
                    val rootEntries = root.entries.filterNot { it.isLast && it.name == null }
                    accumulator.rootEntries = rootEntries.size
                    rootEntries.forEach { indexEntry ->
                        addValidatedEntry(
                            accumulator, directory, indexEntry, "INDEX_ROOT", null, parsedRecords
                        )
                    }
                    val rootHasChildPointers = root.entries.any { it.childVcn != null }
                    if (root.hasSubnodes && !rootHasChildPointers) {
                        accumulator.warnings += "INDEX_ROOT flags declare subnodes, but no child VCN pointer was found."
                    }
                    if (!root.hasSubnodes && rootHasChildPointers) {
                        accumulator.warnings += "INDEX_ROOT contains child VCN pointers but its header does not declare subnodes; child nodes were not followed."
                    }
                    if (root.hasSubnodes && rootHasChildPointers) {
                        val allocation = directory.indexAllocation
                        val bitmap = directory.bitmap
                        if (allocation == null) {
                            accumulator.warnings += "The root index declares child nodes, but \$INDEX_ALLOCATION named \$I30 is unavailable."
                        } else if (bitmap == null) {
                            accumulator.warnings += "The root index declares child nodes, but \$BITMAP named \$I30 is unavailable; allocation blocks were not followed."
                        } else {
                            val queue = ArrayDeque<Long>()
                            root.entries.mapNotNull { it.childVcn }.forEach(queue::addLast)
                            val visitedVcns = mutableSetOf<Long>()
                            val allocationSize = allocation.dataSizeBytes
                            while (queue.isNotEmpty()) {
                                val childVcn = queue.removeFirst()
                                if (!visitedVcns.add(childVcn)) {
                                    accumulator.warnings += "Repeated/cyclic index child VCN $childVcn was ignored."
                                    continue
                                }
                                if (accumulator.buffersVisited >= MAX_INDEX_BUFFERS_PER_DIRECTORY ||
                                    totalBuffers >= MAX_TOTAL_INDEX_BUFFERS ||
                                    totalIndexBytes + root.indexBufferSizeBytes.toLong() > MAX_TOTAL_INDEX_BYTES
                                ) {
                                    accumulator.warnings += "Index-buffer traversal reached a global or per-directory safety limit; remaining child nodes were not read."
                                    break
                                }
                                val blockOffsetResult = runCatching {
                                    indexBufferStreamOffset(childVcn, root.indexBufferSizeBytes, clusterBytes)
                                }
                                if (blockOffsetResult.isFailure) {
                                    accumulator.warnings += "Child VCN $childVcn is invalid: ${blockOffsetResult.exceptionOrNull()?.message}"
                                    continue
                                }
                                val blockOffset = blockOffsetResult.getOrThrow()
                                if (blockOffset % root.indexBufferSizeBytes != 0L ||
                                    blockOffset > allocationSize || root.indexBufferSizeBytes.toLong() > allocationSize - blockOffset
                                ) {
                                    accumulator.warnings += "Child VCN $childVcn points outside the declared \$INDEX_ALLOCATION size."
                                    continue
                                }
                                val blockOrdinal = blockOffset / root.indexBufferSizeBytes
                                val bitmapBytesNeeded = (blockOrdinal / 8L + 1L).coerceAtMost(MAX_BITMAP_BYTES.toLong()).toInt()
                                if (blockOrdinal / 8L >= MAX_BITMAP_BYTES) {
                                    accumulator.warnings += "Child VCN $childVcn exceeds the bitmap-read safety limit."
                                    continue
                                }
                                val bitmapResult = runCatching {
                                    readAttributeValue(
                                        source, volumeOffsetBytes, partitionLengthBytes, bitmap,
                                        clusterBytes, boot.volumeSizeBytes, bitmapBytesNeeded
                                    )
                                }
                                if (bitmapResult.isFailure) {
                                    accumulator.warnings += "Could not read the \$I30 bitmap for child VCN $childVcn: ${bitmapResult.exceptionOrNull()?.message}"
                                    continue
                                }
                                val bitmapBytes = bitmapResult.getOrThrow()
                                val bitIsSet = (bitmapBytes[(blockOrdinal / 8L).toInt()].toInt() ushr (blockOrdinal.toInt() and 7) and 1) != 0
                                if (!bitIsSet) {
                                    accumulator.warnings += "Child VCN $childVcn is not marked allocated in the \$I30 bitmap; it was not followed."
                                    continue
                                }
                                val blockResult = runCatching {
                                    readAttributeValue(
                                        source, volumeOffsetBytes, partitionLengthBytes, allocation,
                                        clusterBytes, boot.volumeSizeBytes, root.indexBufferSizeBytes,
                                        blockOffset
                                    )
                                }
                                if (blockResult.isFailure) {
                                    accumulator.warnings += "Could not read index buffer VCN $childVcn: ${blockResult.exceptionOrNull()?.message}"
                                    continue
                                }
                                val block = blockResult.getOrThrow()
                                accumulator.buffersVisited++
                                totalBuffers++
                                totalIndexBytes = Math.addExact(totalIndexBytes, root.indexBufferSizeBytes.toLong())
                                val nodeResult = runCatching {
                                    require(ascii(block, 0, 4) == "INDX") {
                                        "Index allocation block at logical offset $blockOffset does not have the INDX signature"
                                    }
                                    applyUsaFixups(block, boot.bytesPerSector, "INDX buffer VCN $childVcn")
                                    val actualVcn = u64(block, 16)
                                    require(actualVcn == childVcn) {
                                        "INDX header VCN $actualVcn does not match requested child VCN $childVcn"
                                    }
                                    parseIndexNode(block, 24, root.indexBufferSizeBytes)
                                }
                                if (nodeResult.isFailure) {
                                    accumulator.warnings += "Index buffer VCN $childVcn was read but rejected: ${nodeResult.exceptionOrNull()?.message}"
                                    continue
                                }
                                val node = nodeResult.getOrThrow()
                                accumulator.allocationEntries += node.entries.count { !it.isLast && it.name != null }
                                val nodeHasPointers = node.entries.any { it.childVcn != null }
                                if (node.hasSubnodes != nodeHasPointers) {
                                    accumulator.warnings += "INDX buffer VCN $childVcn has inconsistent subnode flags and child pointers."
                                }
                                node.entries.forEach { indexEntry ->
                                    addValidatedEntry(
                                        accumulator, directory, indexEntry, "INDEX_ALLOCATION", childVcn, parsedRecords
                                    )
                                    if (node.hasSubnodes) indexEntry.childVcn?.let(queue::addLast)
                                }
                            }
                        }
                    }
                }
            }
            allEntries += accumulator.entries
            summaries += NtfsDirectoryIndexSummary(
                directoryRecordNumber = directory.slot,
                directorySequenceNumber = directory.sequence,
                directoryName = directory.names.firstOrNull { it.namespace == 1 || it.namespace == 3 }?.name
                    ?: directory.names.firstOrNull()?.name,
                indexRootPresent = rootValue != null,
                rootIndexEntries = accumulator.rootEntries,
                allocationBuffersVisited = accumulator.buffersVisited,
                allocationIndexEntries = accumulator.allocationEntries,
                indexBufferSizeBytes = rootValue?.let { runCatching { parseIndexRoot(it).indexBufferSizeBytes }.getOrNull() },
                warnings = accumulator.warnings.toList()
            )
        }

        val verifiedEntries = allEntries.filter { it.status == "VERIFIED" }
        val tree = buildTree(parsedRecords, verifiedEntries, globalWarnings)
        val totalRoot = summaries.sumOf { it.rootIndexEntries }
        val totalAllocationEntries = summaries.sumOf { it.allocationIndexEntries }
        val allWarnings = globalWarnings + summaries.flatMap { summary ->
            summary.warnings.map { "Directory #${summary.directoryRecordNumber}: $it" }
        }
        return NtfsDirectoryIndexReport(
            mftRecordsExamined = mftReport.recordsExamined,
            directoryRecordsExamined = directoryRecords.size,
            directoriesWithIndex = summaries.count { it.indexRootPresent },
            rootIndexEntries = totalRoot,
            allocationBuffersVisited = totalBuffers,
            allocationIndexEntries = totalAllocationEntries,
            verifiedLinks = verifiedEntries.size,
            unresolvedLinks = allEntries.size - verifiedEntries.size,
            mftStreamComplete = mftReport.mftStreamComplete,
            entries = allEntries.toList(),
            directorySummaries = summaries,
            tree = tree,
            warnings = allWarnings
        )
    }

    private fun parseFileRecord(record: ByteArray, expectedSlot: Long, volumeClusterCount: Long): ParsedFileRecord {
        val recordNumberInHeader = u32(record, 44)
        val sequence = u16(record, 16)
        val flags = u16(record, 22)
        val bytesInUse = u32(record, 24)
        val allocated = u32(record, 28)
        val firstAttribute = u16(record, 20)
        require(allocated in 48L..record.size.toLong() && bytesInUse in 48L..allocated) {
            "MFT record $expectedSlot has invalid used/allocated size fields"
        }
        require(firstAttribute >= 48 && firstAttribute % 8 == 0 && firstAttribute + 4 <= bytesInUse) {
            "MFT record $expectedSlot has an invalid first-attribute offset"
        }
        val names = mutableListOf<FileNameValue>()
        var indexRoot: ByteArray? = null
        var indexAllocation: AttributeValue? = null
        var bitmap: AttributeValue? = null
        val warnings = mutableListOf<String>()
        var cursor = firstAttribute
        var count = 0
        var terminated = false
        while (cursor + 4 <= bytesInUse.toInt()) {
            val type = u32(record, cursor)
            if (type == ATTR_END) { terminated = true; break }
            require(count++ < MAX_ATTRIBUTES_PER_RECORD) { "MFT record $expectedSlot has too many attributes" }
            require(cursor + 16 <= bytesInUse.toInt()) { "MFT record $expectedSlot has a truncated attribute header" }
            val length = u32(record, cursor + 4)
            require(length >= 16 && length % 8L == 0L && length <= (bytesInUse - cursor).toLong()) {
                "MFT record $expectedSlot has an invalid attribute length"
            }
            val end = cursor + length.toInt()
            val nonResident = u8(record, cursor + 8)
            require(nonResident in 0..1) { "MFT record $expectedSlot has an invalid attribute residency flag" }
            val nameLength = u8(record, cursor + 9)
            val nameOffset = u16(record, cursor + 10)
            val attributeName = if (nameLength == 0) null else {
                val minHeader = if (nonResident == 0) 24 else 64
                require(nameLength <= MAX_NAME_CHARS && nameOffset >= minHeader &&
                    nameOffset.toLong() + nameLength.toLong() * 2 <= length) {
                    "MFT record $expectedSlot has an invalid attribute name boundary"
                }
                String(record, cursor + nameOffset, nameLength * 2, utf16Le)
            }
            if (nonResident == 0) {
                require(length >= 24) { "Resident attribute header is truncated" }
                val valueLength = u32(record, cursor + 16)
                val valueOffset = u16(record, cursor + 20)
                require(valueLength <= Int.MAX_VALUE && valueOffset >= 24 && valueOffset.toLong() + valueLength <= length) {
                    "Resident attribute value exceeds its record boundary"
                }
                if (nameLength > 0) {
                    val nameEnd = nameOffset.toLong() + nameLength.toLong() * 2L
                    val valueEnd = valueOffset.toLong() + valueLength
                    require(valueEnd <= nameOffset.toLong() || valueOffset.toLong() >= nameEnd) {
                        "Resident attribute name overlaps its value"
                    }
                }
                when {
                    type == ATTR_FILE_NAME -> {
                        val value = record.copyOfRange(cursor + valueOffset, cursor + valueOffset + valueLength.toInt())
                        names += parseFileNameValue(value)
                    }
                    type == ATTR_INDEX_ROOT && attributeName == "\$I30" -> {
                        require(indexRoot == null) { "MFT record $expectedSlot contains duplicate \$I30 INDEX_ROOT attributes" }
                        indexRoot = record.copyOfRange(cursor + valueOffset, cursor + valueOffset + valueLength.toInt())
                    }
                    type == ATTR_INDEX_ALLOCATION && attributeName == "\$I30" -> {
                        warnings += "\$INDEX_ALLOCATION is resident although NTFS directory index allocation is expected to be non-resident."
                    }
                    type == ATTR_BITMAP && attributeName == "\$I30" -> {
                        val value = record.copyOfRange(cursor + valueOffset, cursor + valueOffset + valueLength.toInt())
                        bitmap = AttributeValue(type, attributeName, value, emptyList(), value.size.toLong())
                    }
                }
            } else {
                require(length >= 64) { "Non-resident attribute header is truncated" }
                if ((type == ATTR_INDEX_ALLOCATION || type == ATTR_BITMAP) && attributeName == "\$I30") {
                    val firstVcn = u64(record, cursor + 16)
                    val lastVcn = u64(record, cursor + 24)
                    val mappingOffset = u16(record, cursor + 32)
                    require(mappingOffset >= 64 && mappingOffset < length) { "Non-resident mapping-pairs offset is invalid" }
                    val dataSize = u64(record, cursor + 48)
                    val runs = decodeMappingPairs(
                        record, cursor + mappingOffset, end, firstVcn, lastVcn, volumeClusterCount
                    )
                    val value = AttributeValue(type, attributeName, null, runs, dataSize)
                    if (type == ATTR_INDEX_ALLOCATION) {
                        require(indexAllocation == null) { "MFT record $expectedSlot contains duplicate \$I30 INDEX_ALLOCATION attributes" }
                        indexAllocation = value
                    } else {
                        require(bitmap == null) { "MFT record $expectedSlot contains duplicate \$I30 BITMAP attributes" }
                        bitmap = value
                    }
                }
            }
            cursor = end
        }
        require(terminated) { "MFT record $expectedSlot has no attribute terminator" }
        return ParsedFileRecord(
            expectedSlot, recordNumberInHeader, sequence, (flags and 1) != 0, (flags and 2) != 0,
            names, indexRoot, indexAllocation, bitmap, warnings
        )
    }

    private fun parseFileNameValue(value: ByteArray): FileNameValue {
        require(value.size >= 66) { "FILE_NAME value is shorter than its fixed header" }
        val nameLength = u8(value, 64)
        val namespace = u8(value, 65)
        require(nameLength <= MAX_NAME_CHARS && 66L + nameLength.toLong() * 2 <= value.size.toLong()) {
            "FILE_NAME string exceeds its attribute value boundary"
        }
        val parentReference = u64Raw(value, 0)
        return FileNameValue(
            name = String(value, 66, nameLength * 2, utf16Le),
            namespace = namespace,
            parentRecordNumber = parentReference and 0x0000FFFFFFFFFFFFL,
            parentSequenceNumber = ((parentReference ushr 48) and 0xffffL).toInt(),
            realSizeBytes = u64(value, 48)
        )
    }

    private fun parseIndexRoot(value: ByteArray): ParsedIndexRoot {
        require(value.size >= 32) { "INDEX_ROOT value is shorter than its fixed header" }
        require(u32(value, 0) == ATTR_FILE_NAME) { "INDEX_ROOT does not index FILE_NAME attributes" }
        require(u32(value, 4) == 1L) { "INDEX_ROOT does not use the filename collation rule" }
        val indexBufferSize = u32(value, 8)
        require(indexBufferSize in 512L..(1024L * 1024L) && indexBufferSize <= Int.MAX_VALUE) {
            "INDEX_ROOT declares an unsupported index-buffer size"
        }
        val node = parseIndexNode(value, 16, indexBufferSize.toInt())
        return ParsedIndexRoot(indexBufferSize.toInt(), node.entries, node.hasSubnodes)
    }

    private data class ParsedIndexNode(val entries: List<ParsedIndexEntry>, val hasSubnodes: Boolean)

    private fun parseIndexNode(buffer: ByteArray, headerOffset: Int, expectedSize: Int): ParsedIndexNode {
        require(headerOffset >= 0 && headerOffset + 16 <= buffer.size) { "INDEX_HEADER is truncated" }
        val entriesOffsetRaw = u32(buffer, headerOffset)
        val usedSizeRaw = u32(buffer, headerOffset + 4)
        val allocatedSizeRaw = u32(buffer, headerOffset + 8)
        require(entriesOffsetRaw <= Int.MAX_VALUE && usedSizeRaw <= Int.MAX_VALUE && allocatedSizeRaw <= Int.MAX_VALUE) {
            "INDEX_HEADER size field exceeds supported integer range"
        }
        val entriesOffset = entriesOffsetRaw.toInt()
        val usedSize = usedSizeRaw.toInt()
        val allocatedSize = allocatedSizeRaw.toInt()
        val flags = u8(buffer, headerOffset + 12)
        require(entriesOffset >= 16 && entriesOffset <= usedSize && usedSize <= allocatedSize) {
            "INDEX_HEADER entry offsets/sizes are inconsistent"
        }
        require(headerOffset.toLong() + allocatedSize <= buffer.size.toLong() &&
            headerOffset.toLong() + usedSize <= expectedSize.toLong()) {
            "INDEX_HEADER extends beyond its root/buffer boundary"
        }
        val start = headerOffset + entriesOffset
        val end = headerOffset + usedSize
        val entries = mutableListOf<ParsedIndexEntry>()
        var cursor = start
        var foundLast = false
        while (cursor < end) {
            require(entries.size < MAX_INDEX_ENTRIES_PER_NODE) { "Index node exceeds the entry-count safety limit" }
            require(cursor + 16 <= end) { "Index entry header is truncated" }
            val fileReference = u64Raw(buffer, cursor)
            val entryLength = u16(buffer, cursor + 8)
            val keyLength = u16(buffer, cursor + 10)
            val entryFlags = u16(buffer, cursor + 12)
            require(entryLength >= 16 && entryLength % 8 == 0 && entryLength <= end - cursor) {
                "Index entry length is invalid or unaligned"
            }
            require(keyLength <= entryLength - 16) { "Index entry key length exceeds the entry boundary" }
            val isLast = (entryFlags and INDEX_ENTRY_END) != 0
            val hasNode = (entryFlags and INDEX_ENTRY_NODE) != 0
            var name: String? = null
            var namespace: Int? = null
            var parentRecordNumber: Long? = null
            var parentSequenceNumber: Int? = null
            var recordNumber: Long? = null
            var sequence: Int? = null
            if (!isLast) {
                require(keyLength >= 66) { "Directory index FILE_NAME key is shorter than 66 bytes" }
                val keyOffset = cursor + 16
                require(keyOffset.toLong() + keyLength <= (cursor + entryLength).toLong()) {
                    "Directory index key exceeds its entry boundary"
                }
                val key = buffer.copyOfRange(keyOffset, keyOffset + keyLength)
                val fileName = parseFileNameValue(key)
                name = fileName.name
                namespace = fileName.namespace
                parentRecordNumber = fileName.parentRecordNumber
                parentSequenceNumber = fileName.parentSequenceNumber
                recordNumber = fileReference and 0x0000FFFFFFFFFFFFL
                sequence = ((fileReference ushr 48) and 0xffffL).toInt()
            } else {
                require(keyLength == 0) { "Last index entry unexpectedly contains a key" }
            }
            val childVcn = if (hasNode) {
                require(entryLength >= 24) { "Index entry has a subnode flag but no trailing VCN" }
                u64(buffer, cursor + entryLength - 8)
            } else null
            entries += ParsedIndexEntry(
                recordNumber, sequence, name, namespace,
                parentRecordNumber, parentSequenceNumber, childVcn, isLast
            )
            cursor += entryLength
            if (isLast) { foundLast = true; break }
        }
        require(foundLast) { "Index node has no terminating last entry" }
        return ParsedIndexNode(entries, (flags and INDEX_HEADER_HAS_SUBNODES) != 0)
    }

    private fun addValidatedEntry(
        accumulator: DirectoryParseAccumulator,
        directory: ParsedFileRecord,
        entry: ParsedIndexEntry,
        source: String,
        indexBufferVcn: Long?,
        records: Map<Long, ParsedFileRecord>
    ) {
        if (entry.isLast || entry.fileRecordNumber == null || entry.fileSequenceNumber == null || entry.name == null || entry.namespace == null) return
        val target = records[entry.fileRecordNumber]
        val (status, detail) = when {
            entry.parentRecordNumber != directory.slot || entry.parentSequenceNumber != directory.sequence ->
                "INDEX_PARENT_MISMATCH" to "The index key parent reference ${entry.parentRecordNumber}/${entry.parentSequenceNumber} does not match this directory ${directory.slot}/${directory.sequence}."
            target == null -> "MFT_RECORD_NOT_ENUMERATED" to "Index reference points to MFT record ${entry.fileRecordNumber}, which is outside the parsed MFT record set."
            target.recordNumberInHeader != entry.fileRecordNumber -> "MFT_RECORD_NUMBER_MISMATCH" to "MFT slot ${entry.fileRecordNumber} reports record number ${target.recordNumberInHeader} in its header."
            target.sequence != entry.fileSequenceNumber -> "SEQUENCE_MISMATCH" to "Index sequence ${entry.fileSequenceNumber} does not match MFT sequence ${target.sequence}."
            !target.inUse -> "MFT_RECORD_NOT_IN_USE" to "The referenced MFT slot is not marked in-use; this is metadata only, not file recovery."
            target.names.none {
                it.name == entry.name && it.namespace == entry.namespace &&
                    it.parentRecordNumber == directory.slot && it.parentSequenceNumber == directory.sequence
            } -> "FILE_NAME_MISMATCH" to "The referenced MFT record does not contain a matching FILE_NAME value with this parent record and sequence."
            else -> "VERIFIED" to "MFT record sequence and matching FILE_NAME parent reference were validated."
        }
        accumulator.entries += NtfsDirectoryIndexEntry(
            directory.slot, directory.sequence,
            entry.fileRecordNumber, entry.fileSequenceNumber,
            entry.name, entry.namespace, source, indexBufferVcn, status, detail
        )
    }

    private fun buildTree(
        records: Map<Long, ParsedFileRecord>,
        verifiedEntries: List<NtfsDirectoryIndexEntry>,
        warnings: MutableList<String>
    ): List<NtfsDirectoryTreeItem> {
        val root = records[5L]
        if (root == null || !root.inUse || !root.directory || root.recordNumberInHeader != root.slot) {
            warnings += "Conventional NTFS root directory MFT record #5 was not available as a matching in-use directory in the enumerated MFT range; a complete root-based path tree was not built."
            return emptyList()
        }
        val linksByParent = verifiedEntries.groupBy { it.directoryRecordNumber }
        val output = mutableListOf<NtfsDirectoryTreeItem>()
        val ancestors = mutableSetOf<Pair<Long, Int>>()
        fun visit(record: ParsedFileRecord, path: String, depth: Int) {
            if (output.size >= MAX_TREE_ITEMS) {
                if (output.size == MAX_TREE_ITEMS) warnings += "Directory tree output reached the $MAX_TREE_ITEMS item safety limit."
                return
            }
            output += NtfsDirectoryTreeItem(path, record.slot, record.sequence, record.directory, record.inUse,
                record.names.firstOrNull { it.namespace == 1 || it.namespace == 3 }?.realSizeBytes
                    ?: record.names.firstOrNull()?.realSizeBytes)
            if (!record.directory) return
            if (depth >= MAX_TREE_DEPTH) {
                warnings += "Directory traversal reached the maximum depth $MAX_TREE_DEPTH at $path."
                return
            }
            val identity = record.slot to record.sequence
            if (!ancestors.add(identity)) {
                warnings += "Directory cycle detected at $path; recursion was stopped."
                return
            }
            val children = linksByParent[record.slot].orEmpty().distinctBy {
                Triple(it.fileRecordNumber, it.fileSequenceNumber, it.name)
            }.sortedWith(compareBy<NtfsDirectoryIndexEntry>({ it.name.lowercase() }, { it.fileRecordNumber }))
            for (link in children) {
                val child = records[link.fileRecordNumber] ?: continue
                if (child.sequence != link.fileSequenceNumber || !child.inUse) continue
                val safeName = link.name.ifBlank { "<empty-name>" }
                val childPath = if (path == "/") "/$safeName" else "$path/$safeName"
                if (child.directory) visit(child, childPath, depth + 1)
                else if (output.size < MAX_TREE_ITEMS) {
                    output += NtfsDirectoryTreeItem(childPath, child.slot, child.sequence, false, child.inUse,
                        child.names.firstOrNull { it.name == link.name }?.realSizeBytes)
                }
            }
            ancestors.remove(identity)
        }
        visit(root, "/", 0)
        return output
    }

    private fun readAttributeValue(
        source: RandomAccessEvidence,
        volumeOffset: Long,
        partitionLength: Long,
        attribute: AttributeValue,
        clusterBytes: Long,
        volumeSizeBytes: Long,
        length: Int,
        logicalOffset: Long = 0L
    ): ByteArray {
        require(length >= 0 && logicalOffset >= 0) { "Attribute read range is invalid" }
        require(logicalOffset <= attribute.dataSizeBytes && length.toLong() <= attribute.dataSizeBytes - logicalOffset) {
            "Attribute read exceeds its declared data size"
        }
        attribute.residentValue?.let { bytes ->
            require(logicalOffset <= bytes.size && length.toLong() <= bytes.size - logicalOffset) {
                "Resident attribute read exceeds its value boundary"
            }
            return bytes.copyOfRange(logicalOffset.toInt(), logicalOffset.toInt() + length)
        }
        return readVirtual(
            source, volumeOffset, partitionLength, attribute.runs,
            clusterBytes, attribute.dataSizeBytes, logicalOffset, length, volumeSizeBytes
        )
    }

    private fun readVirtual(
        source: RandomAccessEvidence,
        volumeOffset: Long,
        partitionLength: Long,
        runs: List<NtfsDataRun>,
        clusterBytes: Long,
        dataSizeBytes: Long,
        logicalOffset: Long,
        length: Int,
        volumeSizeBytes: Long? = null
    ): ByteArray {
        require(logicalOffset >= 0 && length >= 0 && logicalOffset <= dataSizeBytes &&
            length.toLong() <= dataSizeBytes - logicalOffset) { "Virtual-stream read is outside its declared size" }
        val output = ByteArray(length)
        var copied = 0
        while (copied < length) {
            val position = Math.addExact(logicalOffset, copied.toLong())
            val vcn = position / clusterBytes
            val withinCluster = position % clusterBytes
            val run = runs.firstOrNull { vcn >= it.startingVcn && vcn - it.startingVcn < it.clusterCount }
                ?: throw IllegalArgumentException("Virtual-stream VCN $vcn is not covered by the mapping pairs")
            val remainingClusters = run.clusterCount - (vcn - run.startingVcn)
            val available = Math.subtractExact(Math.multiplyExact(remainingClusters, clusterBytes), withinCluster)
            val count = minOf((length - copied).toLong(), available).toInt()
            if (!run.sparse) {
                val lcn = run.startingLcn ?: throw IllegalArgumentException("Physical mapping pair has no LCN")
                val physicalRelative = Math.addExact(Math.multiplyExact(Math.addExact(lcn, vcn - run.startingVcn), clusterBytes), withinCluster)
                val volumeLimit = volumeSizeBytes ?: partitionLength
                require(physicalRelative <= volumeLimit && count.toLong() <= volumeLimit - physicalRelative) {
                    "Mapped stream read points outside the NTFS volume/partition boundary"
                }
                val absolute = Math.addExact(volumeOffset, physicalRelative)
                require(absolute >= 0 && absolute <= source.sizeBytes && count.toLong() <= source.sizeBytes - absolute) {
                    "Mapped stream read points outside the evidence image"
                }
                val part = source.readAt(absolute, count)
                require(part.size == count) { "Short mapped-stream read" }
                part.copyInto(output, copied)
            }
            // Sparse bytes remain zero-filled; callers can reject or interpret them as appropriate.
            copied += count
        }
        return output
    }

    private fun decodeMappingPairs(
        record: ByteArray,
        start: Int,
        end: Int,
        firstVcn: Long,
        lastVcn: Long,
        volumeClusterCount: Long
    ): List<NtfsDataRun> {
        require(firstVcn >= 0 && lastVcn >= firstVcn) { "Attribute VCN range is invalid" }
        val runs = mutableListOf<NtfsDataRun>()
        var cursor = start
        var vcn = firstVcn
        var lcn = 0L
        var terminated = false
        while (cursor < end) {
            val header = u8(record, cursor++)
            if (header == 0) { terminated = true; break }
            require(runs.size < 4096) { "Attribute mapping-pairs list exceeds the safety limit" }
            val lengthWidth = header and 0x0f
            val offsetWidth = (header ushr 4) and 0x0f
            require(lengthWidth in 1..8 && offsetWidth in 0..8) { "Mapping-pairs entry has invalid field widths" }
            require(cursor.toLong() + lengthWidth + offsetWidth <= end.toLong()) { "Mapping-pairs entry is truncated" }
            val count = readUnsignedLittleEndian(record, cursor, lengthWidth)
            require(count > 0) { "Mapping-pairs entry has zero clusters" }
            cursor += lengthWidth
            if (offsetWidth == 0) {
                runs += NtfsDataRun(vcn, count, null, true)
            } else {
                val delta = readSignedLittleEndian(record, cursor, offsetWidth)
                lcn = Math.addExact(lcn, delta)
                require(lcn >= 0 && lcn < volumeClusterCount && count <= volumeClusterCount - lcn) {
                    "Mapping-pairs run points outside the NTFS volume"
                }
                runs += NtfsDataRun(vcn, count, lcn, false)
            }
            cursor += offsetWidth
            vcn = Math.addExact(vcn, count)
        }
        require(terminated && runs.isNotEmpty() && vcn - 1 == lastVcn) {
            "Mapping pairs do not exactly cover the declared VCN range"
        }
        val physicalRuns = runs.filter { !it.sparse && it.startingLcn != null }.sortedBy { it.startingLcn }
        var previousPhysicalEnd = -1L
        for (run in physicalRuns) {
            val physicalStart = run.startingLcn ?: continue
            require(physicalStart >= previousPhysicalEnd) { "Mapping-pairs physical clusters overlap" }
            previousPhysicalEnd = Math.addExact(physicalStart, run.clusterCount)
        }
        return runs
    }

    private fun indexBufferStreamOffset(vcn: Long, indexBufferSize: Int, clusterBytes: Long): Long {
        require(vcn >= 0 && indexBufferSize >= 512) { "Index VCN or buffer size is invalid" }
        val unit = if (indexBufferSize.toLong() >= clusterBytes) {
            require(indexBufferSize.toLong() % clusterBytes == 0L) { "Index buffer size is not cluster-aligned" }
            clusterBytes
        } else {
            require(clusterBytes % indexBufferSize.toLong() == 0L) { "Index buffer size does not divide the cluster size" }
            indexBufferSize.toLong()
        }
        return Math.multiplyExact(vcn, unit)
    }

    private fun applyUsaFixups(record: ByteArray, bytesPerSector: Int, label: String) {
        require(record.size >= 512 && record.size % bytesPerSector == 0) { "$label size is not sector-aligned" }
        val usaOffset = u16(record, 4)
        val usaCount = u16(record, 6)
        val expectedCount = record.size / bytesPerSector + 1
        require(usaCount == expectedCount && usaOffset >= 8 && usaOffset.toLong() + usaCount.toLong() * 2 <= record.size) {
            "$label has an invalid Update Sequence Array"
        }
        val usn = u16(record, usaOffset)
        for (sector in 1 until usaCount) {
            val trailer = sector * bytesPerSector - 2
            require(u16(record, trailer) == usn) { "$label Update Sequence Array mismatch at sector ${sector - 1}" }
            putU16(record, trailer, u16(record, usaOffset + sector * 2))
        }
    }

    private fun readUnsignedLittleEndian(b: ByteArray, offset: Int, width: Int): Long {
        require(width in 1..8)
        if (width == 8) require((b[offset + 7].toInt() and 0x80) == 0) { "Unsigned value exceeds signed 64-bit range" }
        var value = 0L
        for (index in 0 until width) value = value or ((b[offset + index].toLong() and 0xffL) shl (index * 8))
        return value
    }

    private fun readSignedLittleEndian(b: ByteArray, offset: Int, width: Int): Long {
        var value = 0L
        for (index in 0 until width) value = value or ((b[offset + index].toLong() and 0xffL) shl (index * 8))
        if (width < 8 && (b[offset + width - 1].toInt() and 0x80) != 0) value = value or (-1L shl (width * 8))
        return value
    }

    private fun u64Raw(b: ByteArray, offset: Int): Long {
        var value = 0L
        for (index in 0 until 8) value = value or ((b[offset + index].toLong() and 0xffL) shl (index * 8))
        return value
    }
    private fun u64(b: ByteArray, offset: Int): Long {
        val value = u64Raw(b, offset)
        require(value >= 0) { "NTFS value exceeds supported signed 64-bit range" }
        return value
    }
    private fun u32(b: ByteArray, offset: Int): Long = u16(b, offset).toLong() or (u16(b, offset + 2).toLong() shl 16)
    private fun u16(b: ByteArray, offset: Int): Int = u8(b, offset) or (u8(b, offset + 1) shl 8)
    private fun u8(b: ByteArray, offset: Int): Int = b[offset].toInt() and 0xff
    private fun ascii(b: ByteArray, offset: Int, length: Int): String = String(b, offset, length, StandardCharsets.US_ASCII)
    private fun putU16(b: ByteArray, offset: Int, value: Int) {
        b[offset] = value.toByte()
        b[offset + 1] = (value ushr 8).toByte()
    }
}
