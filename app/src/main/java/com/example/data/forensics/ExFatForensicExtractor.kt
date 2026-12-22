package com.example.data.forensics

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale

data class ExFatForensicEntry(
    val id: String,
    val volumeOffset: Long,
    val displayName: String,
    val isDirectory: Boolean,
    val isDeleted: Boolean,
    val noFatChain: Boolean,
    val sizeBytes: Long,
    val firstCluster: Long,
    val attributes: String,
    val createdUtc: String?,
    val modifiedUtc: String?,
    val accessedUtc: String?,
    val timestampAnomaly: Boolean,
    val anomalyNote: String?,
    val entryByteOffset: Long,
    val clusterHeapOffsetBytes: Long,
    val fatOffsetBytes: Long,
    val bytesPerCluster: Long,
    val totalClusters: Long
)

data class ExFatVolumeReport(
    val volumeOffset: Long,
    val bytesPerSector: Int,
    val sectorsPerCluster: Int,
    val bytesPerCluster: Long,
    val totalClusters: Long,
    val entries: List<ExFatForensicEntry>,
    val activeCount: Int,
    val deletedCount: Int,
    val anomalyCount: Int,
    val warnings: List<String>
)

data class ExFatForensicReport(
    val volumes: List<ExFatVolumeReport>,
    val totalActive: Int,
    val totalDeleted: Int,
    val totalAnomalies: Int
)

/**
 * Bounded, strictly read-only exFAT directory parser and deleted-file recovery engine.
 * Supports modern USB flash drives (>= 32 GB) and SDXC cards formatted with exFAT.
 */
object ExFatForensicExtractor {
    private const val MAX_DIRS = 64
    private const val MAX_ENTRIES = 400
    private const val MAX_DIR_CLUSTERS = 32
    const val MAX_EXTRACT_BYTES = 4 * 1024 * 1024 // 4 MiB in-memory safety cap

    fun scanAllExFat(
        reader: EvidenceReader,
        diskReport: DiskImageAnalysisReport
    ): ExFatForensicReport {
        val volumes = mutableListOf<ExFatVolumeReport>()
        for (fs in diskReport.filesystems) {
            if (fs.fsType == "exFAT") {
                val partLen = diskReport.partitions
                    .firstOrNull { it.index == fs.partitionIndex }
                    ?.byteLength
                    ?: (reader.totalSize - fs.volumeOffset).coerceAtLeast(0L)
                runCatching { scanVolume(reader, fs.volumeOffset, partLen) }
                    .onSuccess { volumes.add(it) }
            }
        }
        return ExFatForensicReport(
            volumes = volumes,
            totalActive = volumes.sumOf { it.activeCount },
            totalDeleted = volumes.sumOf { it.deletedCount },
            totalAnomalies = volumes.sumOf { it.anomalyCount }
        )
    }

    fun scanVolume(
        reader: EvidenceReader,
        volumeOffset: Long,
        volumeLength: Long,
        maxEntries: Int = MAX_ENTRIES
    ): ExFatVolumeReport {
        val boot = reader.readAt(volumeOffset, 512)
        require(boot.size >= 512 && String(boot, 3, 8, Charsets.US_ASCII) == "EXFAT   ") {
            "قطاع إقلاع exFAT غير صالح."
        }
        val bb = ByteBuffer.wrap(boot).order(ByteOrder.LITTLE_ENDIAN)
        val fatOffsetSectors = bb.getInt(80).toLong() and 0xFFFFFFFFL
        val clusterHeapSectors = bb.getInt(88).toLong() and 0xFFFFFFFFL
        val clusterCount = bb.getInt(92).toLong() and 0xFFFFFFFFL
        val rootCluster = bb.getInt(96).toLong() and 0xFFFFFFFFL
        val bpsShift = boot[108].toInt() and 0xFF
        val spcShift = boot[109].toInt() and 0xFF

        require(bpsShift in 9..12 && spcShift in 0..(25 - bpsShift)) {
            "إزاحة حجم القطاع أو العنقود في exFAT غير صالحة."
        }
        val bps = 1 shl bpsShift
        val spc = 1 shl spcShift
        val clusterSize = bps.toLong() * spc.toLong()
        val fatOffBytes = volumeOffset + fatOffsetSectors * bps.toLong()
        val heapOffBytes = volumeOffset + clusterHeapSectors * bps.toLong()
        val maxEnd = minOf(reader.totalSize, volumeOffset + volumeLength.coerceAtLeast(0L))

        val entries = mutableListOf<ExFatForensicEntry>()
        val warnings = mutableListOf<String>()
        val visitedDirs = mutableSetOf<Long>()
        val queue = ArrayDeque<Pair<Long, String>>()
        queue.add(rootCluster to "")

        while (queue.isNotEmpty() && visitedDirs.size < MAX_DIRS && entries.size < maxEntries) {
            val (dirCluster, dirPrefix) = queue.removeFirst()
            if (dirCluster < 2L || dirCluster >= clusterCount + 2L || !visitedDirs.add(dirCluster)) continue

            val dirBytes = readDirClusters(reader, dirCluster, clusterSize, heapOffBytes, fatOffBytes, clusterCount, maxEnd)
            var slot = 0
            while (slot + 32 <= dirBytes.size && entries.size < maxEntries) {
                val type = dirBytes[slot].toInt() and 0xFF
                if (type == 0x00) break // End of directory

                val isActiveFile = type == 0x85
                val isDeletedFile = type == 0x05
                if (!isActiveFile && !isDeletedFile) {
                    slot += 32
                    continue
                }

                val secondaryCount = dirBytes[slot + 1].toInt() and 0xFF
                if (secondaryCount < 2 || slot + (1 + secondaryCount) * 32 > dirBytes.size) {
                    slot += 32
                    continue
                }

                val fb = ByteBuffer.wrap(dirBytes, slot, 32).slice().order(ByteOrder.LITTLE_ENDIAN)
                val attrInt = fb.getShort(4).toInt() and 0xFFFF
                val isDir = (attrInt and 0x10) != 0
                val createdUtc = decodeExFatTimestamp(fb.getInt(8))
                val modifiedUtc = decodeExFatTimestamp(fb.getInt(12))
                val accessedUtc = decodeExFatTimestamp(fb.getInt(16))

                // Stream Extension (must be 0xC0 active or 0x40 deleted)
                val streamOff = slot + 32
                val streamType = dirBytes[streamOff].toInt() and 0xFF
                if (streamType != 0xC0 && streamType != 0x40) {
                    slot += 32
                    continue
                }
                val sb = ByteBuffer.wrap(dirBytes, streamOff, 32).slice().order(ByteOrder.LITTLE_ENDIAN)
                val noFatChain = (dirBytes[streamOff + 1].toInt() and 0x02) != 0
                val nameLen = dirBytes[streamOff + 3].toInt() and 0xFF
                val firstCluster = sb.getInt(20).toLong() and 0xFFFFFFFFL
                val dataLength = sb.getLong(24).coerceAtLeast(0L)

                // File Name Extensions (0xC1 active / 0x41 deleted)
                val nameBuilder = StringBuilder()
                for (k in 2..secondaryCount) {
                    val nameOff = slot + k * 32
                    val nt = dirBytes[nameOff].toInt() and 0xFF
                    if (nt != 0xC1 && nt != 0x41) break
                    for (c in 0 until 15) {
                        if (nameBuilder.length >= nameLen) break
                        val lo = dirBytes[nameOff + 2 + c * 2].toInt() and 0xFF
                        val hi = dirBytes[nameOff + 3 + c * 2].toInt() and 0xFF
                        val ch = ((hi shl 8) or lo).toChar()
                        if (ch == '\u0000') break
                        nameBuilder.append(ch)
                    }
                }

                val baseName = nameBuilder.toString().ifEmpty { "exfat_entry_$slot" }
                val displayName = if (dirPrefix.isEmpty()) baseName else "$dirPrefix/$baseName"
                val anomaly = createdUtc != null && modifiedUtc != null && modifiedUtc < createdUtc
                val anomalyNote = if (anomaly) {
                    "شذوذ زمني: تاريخ التعديل ($modifiedUtc) أقدم من تاريخ الإنشاء ($createdUtc)."
                } else null

                val entryOff = heapOffBytes + (dirCluster - 2L) * clusterSize + slot.toLong()
                entries.add(
                    ExFatForensicEntry(
                        id = "exfat:$volumeOffset:$dirCluster:$slot:${if (isDeletedFile) "del" else "act"}",
                        volumeOffset = volumeOffset,
                        displayName = displayName,
                        isDirectory = isDir,
                        isDeleted = isDeletedFile,
                        noFatChain = noFatChain,
                        sizeBytes = dataLength,
                        firstCluster = firstCluster,
                        attributes = formatAttributes(attrInt),
                        createdUtc = createdUtc,
                        modifiedUtc = modifiedUtc,
                        accessedUtc = accessedUtc,
                        timestampAnomaly = anomaly,
                        anomalyNote = anomalyNote,
                        entryByteOffset = entryOff,
                        clusterHeapOffsetBytes = heapOffBytes,
                        fatOffsetBytes = fatOffBytes,
                        bytesPerCluster = clusterSize,
                        totalClusters = clusterCount
                    )
                )

                if (isDir && isActiveFile && firstCluster >= 2L && visitedDirs.size < MAX_DIRS) {
                    queue.add(firstCluster to displayName)
                }

                slot += (1 + secondaryCount) * 32
            }
        }

        if (entries.size >= maxEntries) {
            warnings.add("توقف التعداد عند الحد الأقصى ($maxEntries عنصر exFAT).")
        }

        return ExFatVolumeReport(
            volumeOffset = volumeOffset,
            bytesPerSector = bps,
            sectorsPerCluster = spc,
            bytesPerCluster = clusterSize,
            totalClusters = clusterCount,
            entries = entries,
            activeCount = entries.count { !it.isDeleted },
            deletedCount = entries.count { it.isDeleted },
            anomalyCount = entries.count { it.timestampAnomaly },
            warnings = warnings
        )
    }

    fun extractEntryBytes(
        reader: EvidenceReader,
        entry: ExFatForensicEntry,
        maxBytes: Int = MAX_EXTRACT_BYTES
    ): ExtractedBytesResult {
        if (entry.isDirectory) return ExtractedBytesResult(ByteArray(0), "العنصر مجلد وليس ملفاً.", false)
        if (entry.firstCluster < 2L || entry.firstCluster >= entry.totalClusters + 2L || entry.sizeBytes <= 0L) {
            return ExtractedBytesResult(ByteArray(0), "لا توجد عناقيد بيانات صالحة أو حجم الملف 0 بايت.", false)
        }

        val targetLen = minOf(entry.sizeBytes, maxBytes.toLong()).toInt()
        val truncatedByCap = entry.sizeBytes > maxBytes.toLong()
        val out = ByteArrayOutputStream(targetLen)
        var remaining = targetLen
        var current = entry.firstCluster
        val visited = mutableSetOf<Long>()
        val useContiguous = entry.isDeleted || entry.noFatChain

        while (remaining > 0 && current >= 2L && current < entry.totalClusters + 2L && visited.add(current)) {
            val clusterOff = entry.clusterHeapOffsetBytes + (current - 2L) * entry.bytesPerCluster
            if (clusterOff >= reader.totalSize) break
            val toRead = minOf(remaining.toLong(), entry.bytesPerCluster, reader.totalSize - clusterOff).toInt()
            if (toRead <= 0) break
            val chunk = reader.readAt(clusterOff, toRead)
            if (chunk.isEmpty()) break
            out.write(chunk)
            remaining -= chunk.size
            if (remaining <= 0) break

            current = if (useContiguous) {
                current + 1L
            } else {
                val next = readExFatNextCluster(reader, entry.fatOffsetBytes, current)
                if (next == null || next >= 0xFFFFFFF7L || next < 2L) break
                next
            }
        }

        val note = buildString {
            when {
                entry.isDeleted -> append("استرداد تجريبي exFAT (ملف محذوف 0x05 — عناقيد متتالية مفترضة).")
                entry.noFatChain -> append("استخراج exFAT سليم (NoFatChain / متتالٍ).")
                else -> append("استخراج exFAT عبر سلسلة FAT.")
            }
            if (truncatedByCap) append(" (اقتُطع عند سقف ${maxBytes / (1024 * 1024)} MiB لحماية الذاكرة)")
            if (remaining > 0) append(" (بيانات ناقصة: استُرد ${out.size()} من $targetLen بايت)")
        }
        return ExtractedBytesResult(out.toByteArray(), note, truncatedByCap || remaining > 0)
    }

    private fun readDirClusters(
        reader: EvidenceReader,
        startCluster: Long,
        clusterSize: Long,
        heapOffBytes: Long,
        fatOffBytes: Long,
        totalClusters: Long,
        maxEnd: Long
    ): ByteArray {
        val out = ByteArrayOutputStream()
        var current = startCluster
        val visited = mutableSetOf<Long>()
        var count = 0
        while (count < MAX_DIR_CLUSTERS && current >= 2L && current < totalClusters + 2L && visited.add(current)) {
            val off = heapOffBytes + (current - 2L) * clusterSize
            if (off >= maxEnd) break
            val toRead = minOf(clusterSize, maxEnd - off).toInt()
            if (toRead <= 0) break
            val chunk = reader.readAt(off, toRead)
            if (chunk.isEmpty()) break
            out.write(chunk)
            count++
            val next = readExFatNextCluster(reader, fatOffBytes, current)
            if (next == null || next >= 0xFFFFFFF7L || next < 2L) break
            current = next
        }
        return out.toByteArray()
    }

    private fun readExFatNextCluster(reader: EvidenceReader, fatOffBytes: Long, cluster: Long): Long? {
        val entryOff = fatOffBytes + cluster * 4L
        if (entryOff < 0 || entryOff + 4L > reader.totalSize) return null
        val bytes = reader.readAt(entryOff, 4)
        if (bytes.size < 4) return null
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(0).toLong() and 0xFFFFFFFFL
    }

    private fun decodeExFatTimestamp(raw: Int): String? {
        if (raw == 0) return null
        val sec = (raw and 0x1F) * 2
        val min = (raw shr 5) and 0x3F
        val hour = (raw shr 11) and 0x1F
        val day = (raw shr 16) and 0x1F
        val month = (raw shr 21) and 0x0F
        val year = ((raw ushr 25) and 0x7F) + 1980
        if (month !in 1..12 || day !in 1..31 || hour > 23 || min > 59 || sec > 59) return null
        return "%04d-%02d-%02dT%02d:%02d:%02dZ".format(Locale.US, year, month, day, hour, min, sec)
    }

    private fun formatAttributes(attr: Int): String = buildString {
        if ((attr and 0x01) != 0) append('R')
        if ((attr and 0x02) != 0) append('H')
        if ((attr and 0x04) != 0) append('S')
        if ((attr and 0x10) != 0) append('D')
        if ((attr and 0x20) != 0) append('A')
        if (isEmpty()) append('-')
    }
}
