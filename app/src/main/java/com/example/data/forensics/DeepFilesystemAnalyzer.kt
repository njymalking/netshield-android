package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class Fat32DirEntry(
    val shortName: String,
    val attributes: String,
    val isDirectory: Boolean,
    val firstCluster: Long,
    val sizeBytes: Long,
    val byteOffset: Long
)

data class Fat32RootReport(
    val volumeOffset: Long,
    val rootCluster: Long,
    val visitedClusters: Int,
    val entries: List<Fat32DirEntry>,
    val cycleDetected: Boolean,
    val truncated: Boolean,
    val warnings: List<String>
)

data class NtfsTimelineItem(
    val mftRecordNumber: Long,
    val sequenceNumber: Int,
    val inUse: Boolean,
    val fileName: String,
    val parentRecordNumber: Long,
    val siCreatedUtc: String?,
    val siModifiedUtc: String?,
    val fnCreatedUtc: String?,
    val fnModifiedUtc: String?,
    val timestampDisagreement: Boolean,
    val note: String
)

data class NtfsStreamReport(
    val volumeOffset: Long,
    val recordSize: Int,
    val scannedRecords: Int,
    val validRecords: Int,
    val mftDataRunsCount: Int,
    val timeline: List<NtfsTimelineItem>,
    val warnings: List<String>
)

data class DeepFilesystemReport(
    val fat32Roots: List<Fat32RootReport>,
    val ntfsStreams: List<NtfsStreamReport>,
    val warnings: List<String>
)

/**
 * Bounded, strictly read-only FAT32 root-directory and NTFS MFT/timeline parser.
 * Applies NTFS Update Sequence Array (USA) fixups exclusively to in-memory copies.
 */
object DeepFilesystemAnalyzer {
    private const val MAX_FAT_CLUSTERS = 64
    private const val MAX_FAT_ENTRIES = 200
    private const val MAX_NTFS_RECORDS = 512
    private const val FILETIME_EPOCH_DIFF_100NS = 116444736000000000L

    fun analyzeFilesystems(
        reader: EvidenceReader,
        diskReport: DiskImageAnalysisReport
    ): DeepFilesystemReport {
        val fatReports = mutableListOf<Fat32RootReport>()
        val ntfsReports = mutableListOf<NtfsStreamReport>()
        val warnings = mutableListOf<String>()

        for (fs in diskReport.filesystems) {
            val partLen = diskReport.partitions
                .firstOrNull { it.index == fs.partitionIndex }
                ?.byteLength
                ?: (reader.totalSize - fs.volumeOffset).coerceAtLeast(0L)

            when (fs.fsType) {
                "FAT32" -> {
                    runCatching { parseFat32Root(reader, fs.volumeOffset, partLen) }
                        .onSuccess { fatReports.add(it) }
                        .onFailure { warnings.add("FAT32 P#${fs.partitionIndex}: ${it.message}") }
                }
                "NTFS" -> {
                    runCatching { parseNtfsMftTimeline(reader, fs.volumeOffset, partLen) }
                        .onSuccess { ntfsReports.add(it) }
                        .onFailure { warnings.add("NTFS P#${fs.partitionIndex}: ${it.message}") }
                }
            }
        }
        return DeepFilesystemReport(fatReports, ntfsReports, warnings)
    }

    fun parseFat32Root(
        reader: EvidenceReader,
        volumeOffset: Long,
        volumeLength: Long,
        maxClusters: Int = MAX_FAT_CLUSTERS,
        maxEntries: Int = MAX_FAT_ENTRIES
    ): Fat32RootReport {
        val boot = reader.readAt(volumeOffset, 512)
        require(boot.size >= 512) { "قطاع إقلاع FAT32 مقطوع." }
        val bb = ByteBuffer.wrap(boot).order(ByteOrder.LITTLE_ENDIAN)
        val bytesPerSector = bb.getShort(11).toInt() and 0xFFFF
        val sectorsPerCluster = boot[13].toInt() and 0xFF
        val reservedSectors = bb.getShort(14).toInt() and 0xFFFF
        val fatCount = boot[16].toInt() and 0xFF
        val fatSize32 = bb.getInt(36).toLong() and 0xFFFFFFFFL
        val rootCluster = bb.getInt(44).toLong() and 0xFFFFFFFFL

        require(bytesPerSector in setOf(512, 1024, 2048, 4096)) { "حجم قطاع FAT32 غير صالح." }
        require(sectorsPerCluster > 0 && fatCount > 0 && fatSize32 > 0L && rootCluster >= 2L) {
            "هندسة FAT32 غير صالحة."
        }

        val fatOffset = volumeOffset + reservedSectors.toLong() * bytesPerSector
        val dataOffset = fatOffset + fatCount.toLong() * fatSize32 * bytesPerSector
        val clusterBytes = bytesPerSector.toLong() * sectorsPerCluster.toLong()
        val maxEnd = minOf(reader.totalSize, volumeOffset + volumeLength.coerceAtLeast(0L))

        val entries = mutableListOf<Fat32DirEntry>()
        val warnings = mutableListOf<String>()
        val seen = mutableSetOf<Long>()
        var current = rootCluster
        var cycle = false
        var truncated = false

        while (current >= 2L && current < 0x0FFFFFF8L) {
            if (!seen.add(current)) {
                cycle = true
                warnings.add("اكتُشفت حلقة في سلسلة عناقيد الجذر عند Cluster #$current.")
                break
            }
            if (seen.size > maxClusters) {
                truncated = true
                warnings.add("تم إيقاف القراءة عند الحد الأقصى ($maxClusters عنقود).")
                break
            }

            val clusterOff = dataOffset + (current - 2L) * clusterBytes
            if (clusterOff < volumeOffset || clusterOff + clusterBytes > maxEnd) {
                warnings.add("Cluster #$current خارج نطاق القسم.")
                break
            }
            val data = reader.readAt(clusterOff, clusterBytes.coerceAtMost(128 * 1024L).toInt())
            var off = 0
            while (off + 32 <= data.size) {
                val first = data[off].toInt() and 0xFF
                if (first == 0x00) {
                    current = 0x0FFFFFFFL // End of directory
                    break
                }
                if (first == 0xE5) {
                    off += 32
                    continue
                }
                val attr = data[off + 11].toInt() and 0xFF
                if (attr == 0x0F) {
                    // Long filename record — skipped cleanly (documented limitation)
                    off += 32
                    continue
                }
                val name = formatShortName(data, off)
                val eb = ByteBuffer.wrap(data, off, 32).slice().order(ByteOrder.LITTLE_ENDIAN)
                val hi = eb.getShort(20).toLong() and 0xFFFFL
                val lo = eb.getShort(26).toLong() and 0xFFFFL
                val firstClus = (hi shl 16) or lo
                val size = eb.getInt(28).toLong() and 0xFFFFFFFFL
                val isDir = (attr and 0x10) != 0

                entries.add(
                    Fat32DirEntry(
                        shortName = name,
                        attributes = formatFatAttrs(attr),
                        isDirectory = isDir,
                        firstCluster = firstClus,
                        sizeBytes = size,
                        byteOffset = clusterOff + off
                    )
                )
                if (entries.size >= maxEntries) {
                    truncated = true
                    warnings.add("تم الوصول إلى الحد الأقصى ($maxEntries مدخلاً).")
                    break
                }
                off += 32
            }
            if (truncated || current >= 0x0FFFFFF8L) break

            // Follow FAT1 entry
            val fatEntryOff = fatOffset + current * 4L
            val nextBytes = reader.readAt(fatEntryOff, 4)
            if (nextBytes.size < 4) break
            val nextVal = ByteBuffer.wrap(nextBytes).order(ByteOrder.LITTLE_ENDIAN).getInt(0).toLong() and 0x0FFFFFFFL
            if (nextVal == 0L || nextVal == 0x0FFFFFF7L) {
                warnings.add("مرجع عنقود غير صالح/تالف في FAT: 0x${nextVal.toString(16).uppercase(Locale.US)}")
                break
            }
            current = nextVal
        }

        return Fat32RootReport(
            volumeOffset = volumeOffset,
            rootCluster = rootCluster,
            visitedClusters = seen.size,
            entries = entries,
            cycleDetected = cycle,
            truncated = truncated,
            warnings = warnings
        )
    }

    fun parseNtfsMftTimeline(
        reader: EvidenceReader,
        volumeOffset: Long,
        volumeLength: Long,
        maxRecords: Int = MAX_NTFS_RECORDS
    ): NtfsStreamReport {
        val boot = reader.readAt(volumeOffset, 512)
        require(boot.size >= 512) { "قطاع إقلاع NTFS مقطوع." }
        val oem = String(boot, 3, 8, Charsets.US_ASCII)
        require(oem.startsWith("NTFS")) { "ليس قطاع إقلاع NTFS صالحاً." }

        val bb = ByteBuffer.wrap(boot).order(ByteOrder.LITTLE_ENDIAN)
        val bytesPerSector = bb.getShort(11).toInt() and 0xFFFF
        val sectorsPerCluster = boot[13].toInt() and 0xFF
        val mftLcn = bb.getLong(48)
        val rawRecordSpec = boot[64].toInt()
        val clusterSize = bytesPerSector.toLong() * sectorsPerCluster.toLong()
        val recordSize = if (rawRecordSpec < 0) {
            1 shl (-rawRecordSpec)
        } else {
            rawRecordSpec * clusterSize.toInt()
        }.coerceIn(512, 4096)

        val warnings = mutableListOf<String>()
        val firstRecordOff = volumeOffset + mftLcn * clusterSize
        val record0Raw = reader.readAt(firstRecordOff, recordSize)
        if (record0Raw.size < recordSize) {
            return NtfsStreamReport(volumeOffset, recordSize, 0, 0, 0, emptyList(), listOf("سجل MFT #0 خارج نطاق الصورة."))
        }

        val record0 = applyUsaFixupCopy(record0Raw, bytesPerSector)
            ?: return NtfsStreamReport(volumeOffset, recordSize, 1, 0, 0, emptyList(), listOf("توقيع FILE أو USA غير صالح في سجل MFT #0."))

        val runs = extractDataRuns(record0)
        val timeline = mutableListOf<NtfsTimelineItem>()
        var scanned = 0
        var valid = 0
        val maxEnd = minOf(reader.totalSize, volumeOffset + volumeLength.coerceAtLeast(0L))

        val effectiveRuns = if (runs.isEmpty()) {
            warnings.add("لم يُعثر على runlist لـ \$MFT::\$DATA — تم فحص السجل #0 فقط.")
            listOf(firstRecordOff to recordSize.toLong())
        } else {
            runs.map { (lcn, count) ->
                (volumeOffset + lcn * clusterSize) to (count * clusterSize)
            }
        }

        outer@ for ((runOffset, runBytes) in effectiveRuns) {
            if (runOffset < volumeOffset || runOffset >= maxEnd) continue
            val usableLen = minOf(runBytes, maxEnd - runOffset)
            val recordsInRun = usableLen / recordSize
            for (i in 0 until recordsInRun) {
                if (scanned >= maxRecords) {
                    warnings.add("توقف التعداد عند الحد الأقصى ($maxRecords سجل MFT).")
                    break@outer
                }
                val recOff = runOffset + i * recordSize
                val raw = reader.readAt(recOff, recordSize)
                if (raw.size < recordSize) break
                val recNum = scanned.toLong()
                scanned++

                val fixed = applyUsaFixupCopy(raw, bytesPerSector) ?: continue
                valid++
                val rb = ByteBuffer.wrap(fixed).order(ByteOrder.LITTLE_ENDIAN)
                val seq = rb.getShort(16).toInt() and 0xFFFF
                val flags = rb.getShort(22).toInt() and 0xFFFF
                val inUse = (flags and 0x01) != 0

                parseRecordTimelineItem(fixed, recNum, seq, inUse)?.let { item ->
                    timeline.add(item)
                }
            }
        }

        return NtfsStreamReport(
            volumeOffset = volumeOffset,
            recordSize = recordSize,
            scannedRecords = scanned,
            validRecords = valid,
            mftDataRunsCount = runs.size,
            timeline = timeline.sortedByDescending { it.siModifiedUtc ?: it.fnModifiedUtc ?: "" },
            warnings = warnings
        )
    }

    /**
     * Applies NTFS Update Sequence Array (USA) fixup to an in-memory copy ONLY.
     * Never mutates the original buffer or underlying evidence bytes.
     */
    fun applyUsaFixupCopy(raw: ByteArray, sectorSize: Int = 512): ByteArray? {
        if (raw.size < 48 || String(raw, 0, 4, Charsets.US_ASCII) != "FILE") return null
        val copy = raw.copyOf()
        val bb = ByteBuffer.wrap(copy).order(ByteOrder.LITTLE_ENDIAN)
        val usaOff = bb.getShort(4).toInt() and 0xFFFF
        val usaCount = bb.getShort(6).toInt() and 0xFFFF
        if (usaCount < 2 || usaOff + usaCount * 2 > copy.size) return copy

        val usn0 = copy[usaOff]
        val usn1 = copy[usaOff + 1]
        for (i in 1 until usaCount) {
            val sectorEnd = i * sectorSize - 2
            if (sectorEnd + 1 >= copy.size) break
            if (copy[sectorEnd] != usn0 || copy[sectorEnd + 1] != usn1) {
                return null // Torn/corrupted sector trailer
            }
            copy[sectorEnd] = copy[usaOff + i * 2]
            copy[sectorEnd + 1] = copy[usaOff + i * 2 + 1]
        }
        return copy
    }

    private fun extractDataRuns(record: ByteArray): List<Pair<Long, Long>> {
        val bb = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN)
        var off = bb.getShort(20).toInt() and 0xFFFF
        val result = mutableListOf<Pair<Long, Long>>()

        while (off + 8 <= record.size) {
            val type = bb.getInt(off)
            if (type == -1) break
            val attrLen = bb.getInt(off + 4)
            if (attrLen <= 0 || off + attrLen > record.size) break
            val nonResident = record[off + 8].toInt() and 0xFF
            val nameLen = record[off + 9].toInt() and 0xFF

            // Unnamed $DATA attribute (0x80)
            if (type == 0x80 && nonResident == 1 && nameLen == 0 && off + 34 <= record.size) {
                val runOffRel = bb.getShort(off + 32).toInt() and 0xFFFF
                var p = off + runOffRel
                var prevLcn = 0L
                while (p < off + attrLen) {
                    val hdr = record[p].toInt() and 0xFF
                    if (hdr == 0) break
                    val lenSize = hdr and 0x0F
                    val offSize = (hdr shr 4) and 0x0F
                    p++
                    if (lenSize == 0 || p + lenSize + offSize > off + attrLen) break
                    var runLen = 0L
                    for (k in 0 until lenSize) {
                        runLen = runLen or ((record[p + k].toLong() and 0xFFL) shl (8 * k))
                    }
                    p += lenSize
                    if (offSize > 0) {
                        var delta = 0L
                        for (k in 0 until offSize) {
                            delta = delta or ((record[p + k].toLong() and 0xFFL) shl (8 * k))
                        }
                        val signBit = 1L shl (offSize * 8 - 1)
                        if ((delta and signBit) != 0L) {
                            delta -= (1L shl (offSize * 8))
                        }
                        prevLcn += delta
                        if (prevLcn >= 0 && runLen > 0) {
                            result.add(prevLcn to runLen)
                        }
                        p += offSize
                    }
                }
                break
            }
            off += attrLen
        }
        return result
    }

    private fun parseRecordTimelineItem(
        record: ByteArray,
        recNum: Long,
        seq: Int,
        inUse: Boolean
    ): NtfsTimelineItem? {
        val bb = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN)
        var off = bb.getShort(20).toInt() and 0xFFFF

        var siCreated: Long? = null
        var siModified: Long? = null
        var fnCreated: Long? = null
        var fnModified: Long? = null
        var fileName: String? = null
        var parentRef = 0L

        while (off + 8 <= record.size) {
            val type = bb.getInt(off)
            if (type == -1) break
            val attrLen = bb.getInt(off + 4)
            if (attrLen <= 0 || off + attrLen > record.size) break
            val nonResident = record[off + 8].toInt() and 0xFF

            if (nonResident == 0 && off + 24 <= record.size) {
                val contentSize = bb.getInt(off + 16)
                val contentOff = bb.getShort(off + 20).toInt() and 0xFFFF
                val abs = off + contentOff
                if (contentSize >= 0 && abs + contentSize <= off + attrLen) {
                    val cb = ByteBuffer.wrap(record, abs, contentSize).slice().order(ByteOrder.LITTLE_ENDIAN)
                    if (type == 0x10 && contentSize >= 32) { // $STANDARD_INFORMATION
                        siCreated = cb.getLong(0)
                        siModified = cb.getLong(8)
                    } else if (type == 0x30 && contentSize >= 66) { // $FILE_NAME
                        val pRef = cb.getLong(0) and 0x0000FFFFFFFFFFFFL
                        val fCreated = cb.getLong(8)
                        val fModified = cb.getLong(16)
                        val nameChars = record[abs + 64].toInt() and 0xFF
                        val namespace = record[abs + 65].toInt() and 0xFF
                        val nameBytesLen = nameChars * 2
                        if (abs + 66 + nameBytesLen <= abs + contentSize) {
                            val decoded = String(record, abs + 66, nameBytesLen, Charsets.UTF_16LE)
                            // Prefer Win32/POSIX namespaces over DOS 8.3 short alias
                            if (fileName == null || namespace != 2) {
                                fileName = decoded
                                parentRef = pRef
                                fnCreated = fCreated
                                fnModified = fModified
                            }
                        }
                    }
                }
            }
            off += attrLen
        }

        val name = fileName ?: return null
        val disagreement = (siCreated != null && fnCreated != null && kotlin.math.abs(siCreated - fnCreated) > 10_000_000L * 2) ||
            (siModified != null && fnModified != null && kotlin.math.abs(siModified - fnModified) > 10_000_000L * 2)

        return NtfsTimelineItem(
            mftRecordNumber = recNum,
            sequenceNumber = seq,
            inUse = inUse,
            fileName = name,
            parentRecordNumber = parentRef,
            siCreatedUtc = siCreated?.let(::fileTimeToUtc),
            siModifiedUtc = siModified?.let(::fileTimeToUtc),
            fnCreatedUtc = fnCreated?.let(::fileTimeToUtc),
            fnModifiedUtc = fnModified?.let(::fileTimeToUtc),
            timestampDisagreement = disagreement,
            note = if (disagreement) "اختلاف بين \$SI و\$FN — ملاحظة وصفية تتطلب مراجعة (ليست دليلاً قاطعاً)." else "متوافق"
        )
    }

    private fun fileTimeToUtc(fileTime100ns: Long): String? {
        if (fileTime100ns <= FILETIME_EPOCH_DIFF_100NS) return null
        val millis = (fileTime100ns - FILETIME_EPOCH_DIFF_100NS) / 10_000L
        return SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date(millis))
    }

    private fun formatShortName(buf: ByteArray, off: Int): String {
        val base = String(buf, off, 8, Charsets.US_ASCII).trimEnd()
        val ext = String(buf, off + 8, 3, Charsets.US_ASCII).trimEnd()
        return if (ext.isNotEmpty()) "$base.$ext" else base
    }

    private fun formatFatAttrs(attr: Int): String = buildString {
        if ((attr and 0x01) != 0) append('R')
        if ((attr and 0x02) != 0) append('H')
        if ((attr and 0x04) != 0) append('S')
        if ((attr and 0x08) != 0) append('V')
        if ((attr and 0x10) != 0) append('D')
        if ((attr and 0x20) != 0) append('A')
    }.ifEmpty { "—" }
}
