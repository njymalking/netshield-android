package com.example.forensics.core.image

import java.time.Instant
import java.nio.charset.StandardCharsets

/** Provenance-preserving timestamp observation extracted from NTFS metadata. */
data class NtfsTimelineEvent(
    val timestamp: Instant,
    val recordNumber: Long,
    val sequenceNumber: Int,
    val fileName: String?,
    val parentRecordNumber: Long?,
    val eventType: String,
    val sourceAttribute: String,
    val confidence: String,
    val inUse: Boolean,
    val detail: String
)

data class NtfsMetadataTimelineReport(
    val recordsExamined: Int,
    val recordsWithStandardInformation: Int,
    val recordsWithFileNameTimestamps: Int,
    val events: List<NtfsTimelineEvent>,
    val sourceDisagreements: Int,
    val mftStreamComplete: Boolean,
    val truncatedByLimit: Boolean,
    val warnings: List<String>
)

/**
 * Read-only NTFS timestamp correlation. Parses resident $STANDARD_INFORMATION and $FILE_NAME
 * timestamps from bounded MFT records. It reports observations independently (never silently
 * chooses one timestamp), preserving attribute provenance and flagging pairwise disagreements.
 */
object NtfsMetadataTimelineAnalyzer {
    private const val ATTR_STANDARD_INFORMATION = 0x10L
    private const val ATTR_FILE_NAME = 0x30L
    private const val ATTR_END = 0xffffffffL
    private const val MAX_EVENTS = 32_768
    private const val FILETIME_EPOCH_SECONDS = 11_644_473_600L
    private val utf16 = StandardCharsets.UTF_16LE

    fun analyze(
        source: RandomAccessEvidence,
        volumeOffsetBytes: Long,
        partitionLengthBytes: Long,
        maxRecords: Int = NtfsMftStreamAnalyzer.DEFAULT_MAX_RECORDS
    ): NtfsMetadataTimelineReport {
        require(maxRecords in 1..NtfsMftStreamAnalyzer.MAX_RECORDS)
        val boot = FileSystemBootSectorAnalyzer.analyze(source, volumeOffsetBytes, partitionLengthBytes)
        require(boot.filesystem == "NTFS") { "Only NTFS metadata timeline analysis is supported" }
        val mft = NtfsMftStreamAnalyzer.analyze(source, volumeOffsetBytes, partitionLengthBytes, maxRecords)
        val clusterBytes = Math.multiplyExact(boot.bytesPerSector.toLong(), boot.sectorsPerCluster.toLong())
        val warnings = mutableListOf<String>()
        val events = mutableListOf<NtfsTimelineEvent>()
        var standardCount = 0
        var fileNameCount = 0
        var disagreements = 0

        for (record in mft.records) {
            if (events.size >= MAX_EVENTS) {
                warnings += "Timeline event safety limit ($MAX_EVENTS) reached; later observations were omitted."
                break
            }
            val rawResult = runCatching {
                val offset = Math.multiplyExact(record.slotNumber, mft.recordSizeBytes.toLong())
                readMftVirtual(source, volumeOffsetBytes, partitionLengthBytes, mft.dataRuns,
                    clusterBytes, offset, mft.recordSizeBytes)
            }
            if (rawResult.isFailure) {
                warnings += "MFT record ${record.slotNumber}: timestamp metadata could not be read: ${rawResult.exceptionOrNull()?.message}"
                continue
            }
            val raw = rawResult.getOrThrow()
            if (raw.size != mft.recordSizeBytes || ascii(raw, 0, 4) != "FILE") continue
            val fixed = raw.copyOf()
            if (!applyFixups(fixed, boot.bytesPerSector)) {
                warnings += "MFT record ${record.slotNumber}: invalid USA fixups; timestamp values were skipped."
                continue
            }
            val parsedResult = runCatching { parseRecord(fixed) }
            if (parsedResult.isFailure) {
                warnings += "MFT record ${record.slotNumber}: malformed attributes; ${parsedResult.exceptionOrNull()?.message}"
                continue
            }
            val parsed = parsedResult.getOrThrow()
            val si = parsed.first
            val fn = parsed.second
            if (si != null) standardCount++
            if (fn.isNotEmpty()) fileNameCount++
            val recordName = record.fileName ?: fn.firstOrNull()?.name
            val parent = record.parentRecordNumber ?: fn.firstOrNull()?.parent
            val names = listOf("Created", "Modified", "MFT Changed", "Accessed")
            si?.let { times ->
                times.forEachIndexed { i, time ->
                    if (time != null && events.size < MAX_EVENTS) events += NtfsTimelineEvent(
                        time, record.slotNumber, record.sequenceNumber, recordName, parent, names[i],
                        "\$STANDARD_INFORMATION", "HIGH", record.inUse,
                        "Resident attribute; timestamp source is the base MFT record."
                    )
                }
            }
            fn.forEach { value ->
                value.times.forEachIndexed { i, time ->
                    if (time != null && events.size < MAX_EVENTS) events += NtfsTimelineEvent(
                        time, record.slotNumber, record.sequenceNumber, value.name, value.parent, names[i],
                        "\$FILE_NAME", "CORROBORATIVE", record.inUse,
                        "Timestamp is embedded in a FILE_NAME attribute and may be stale relative to STANDARD_INFORMATION."
                    )
                }
            }
            if (si != null) {
                fn.forEach { value ->
                    if (si.indices.any { i -> si[i] != null && value.times[i] != null && si[i] != value.times[i] }) disagreements++
                }
            }
        }
        if (!mft.mftStreamComplete) warnings += "MFT stream is partial; this timeline covers only records reachable through verified mapping pairs."
        if (mft.truncatedByLimit) warnings += "MFT enumeration reached maxRecords=$maxRecords; timeline is truncated."
        warnings += "NTFS timestamps are metadata claims, not proof of user activity; they can be changed by applications, system operations, copying, or timestomping."
        return NtfsMetadataTimelineReport(mft.recordsExamined, standardCount, fileNameCount,
            events.sortedBy { it.timestamp }, disagreements, mft.mftStreamComplete, mft.truncatedByLimit, warnings)
    }

    private data class NameTimes(val name: String, val parent: Long?, val times: List<Instant?>)

    private fun parseRecord(b: ByteArray): Pair<List<Instant?>?, List<NameTimes>> {
        require(b.size >= 48)
        val first = u16(b, 20)
        require(first in 24 until b.size)
        var p = first
        var si: List<Instant?>? = null
        val fn = mutableListOf<NameTimes>()
        var count = 0
        while (p + 8 <= b.size && count++ < 256) {
            val type = u32(b, p)
            if (type == ATTR_END) break
            val len = u32(b, p + 4).toInt()
            require(len >= 24 && p + len <= b.size) { "attribute bounds invalid" }
            val nonResident = (b[p + 8].toInt() and 0xff) != 0
            if (!nonResident) {
                val valueLen = u32(b, p + 16).toInt()
                val valueOff = u16(b, p + 20)
                require(valueOff >= 24 && valueLen >= 0 && valueOff + valueLen <= len)
                val value = b.copyOfRange(p + valueOff, p + valueOff + valueLen)
                if (type == ATTR_STANDARD_INFORMATION && value.size >= 32 && si == null) {
                    si = (0..3).map { filetime(u64(value, it * 8)) }
                } else if (type == ATTR_FILE_NAME && value.size >= 66 && fn.size < 32) {
                    val chars = value[64].toInt() and 0xff
                    val bytes = chars * 2
                    if (chars <= 255 && 66 + bytes <= value.size) {
                        val name = String(value, 66, bytes, utf16)
                        val parent = u64(value, 0) and 0x0000ffffffffffffL
                        fn += NameTimes(name, parent, (0..3).map { filetime(u64(value, 8 + it * 8)) })
                    }
                }
            }
            p += len
        }
        return si to fn
    }

    private fun filetime(value: Long): Instant? {
        if (value <= 0L) return null
        return runCatching {
            val seconds = value / 10_000_000L - FILETIME_EPOCH_SECONDS
            val nanos = (value % 10_000_000L) * 100L
            Instant.ofEpochSecond(seconds, nanos)
        }.getOrNull()
    }

    private fun readMftVirtual(source: RandomAccessEvidence, volumeOffset: Long, partitionLength: Long,
        runs: List<NtfsDataRun>, clusterBytes: Long, virtualOffset: Long, length: Int): ByteArray {
        require(virtualOffset >= 0 && length >= 0)
        val out = ByteArray(length)
        var done = 0
        while (done < length) {
            val at = Math.addExact(virtualOffset, done.toLong())
            val vcn = at / clusterBytes
            val within = at % clusterBytes
            val run = runs.firstOrNull { vcn >= it.startingVcn && vcn < it.startingVcn + it.clusterCount }
                ?: error("MFT virtual offset is outside mapped runs")
            require(!run.sparse) { "Sparse MFT run is not readable" }
            val runLcn = run.startingLcn ?: error("MFT run has no physical LCN")
            val lcn = Math.addExact(runLcn, vcn - run.startingVcn)
            val physical = Math.addExact(volumeOffset, Math.addExact(Math.multiplyExact(lcn, clusterBytes), within))
            val chunk = minOf(length - done, (clusterBytes - within).toInt())
            require(physical >= volumeOffset && physical + chunk <= volumeOffset + partitionLength)
            val bytes = source.readAt(physical, chunk)
            require(bytes.size == chunk) { "short evidence read" }
            bytes.copyInto(out, done)
            done += chunk
        }
        return out
    }

    private fun applyFixups(b: ByteArray, sector: Int): Boolean {
        if (b.size < 8 || sector <= 0) return false
        val usaOff = u16(b, 4); val usaCount = u16(b, 6)
        if (usaCount < 2 || usaOff + usaCount * 2 > b.size || (usaCount - 1) * sector > b.size) return false
        val usn = u16(b, usaOff)
        for (i in 1 until usaCount) {
            val end = i * sector - 2
            if (end + 2 > b.size || u16(b, end) != usn) return false
        }
        for (i in 1 until usaCount) {
            val end = i * sector - 2
            b[end] = b[usaOff + i * 2]; b[end + 1] = b[usaOff + i * 2 + 1]
        }
        return true
    }
    private fun ascii(b: ByteArray, o: Int, n: Int) = String(b, o, n, StandardCharsets.US_ASCII)
    private fun u16(b: ByteArray, o: Int) = (b[o].toInt() and 255) or ((b[o + 1].toInt() and 255) shl 8)
    private fun u32(b: ByteArray, o: Int) = (u16(b, o).toLong() or (u16(b, o + 2).toLong() shl 16))
    private fun u64(b: ByteArray, o: Int): Long = (0 until 8).fold(0L) { v, i -> v or ((b[o + i].toLong() and 255L) shl (8 * i)) }
}
