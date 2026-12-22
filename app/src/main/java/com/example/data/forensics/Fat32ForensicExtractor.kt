package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Locale
import java.util.TimeZone

data class Fat32ForensicEntry(
    val id: String,
    val volumeOffset: Long,
    val volumeLength: Long,
    val displayName: String,
    val shortName: String,
    val isDeleted: Boolean,
    val isDirectory: Boolean,
    val attributes: String,
    val firstCluster: Long,
    val sizeBytes: Long,
    val entryByteOffset: Long,
    val createdUtc: String?,
    val modifiedUtc: String?,
    val accessedDateUtc: String?,
    val createdEpochMs: Long?,
    val modifiedEpochMs: Long?,
    val timestampAnomaly: Boolean,
    val anomalyNote: String?
)

data class Fat32ForensicVolumeReport(
    val volumeOffset: Long,
    val rootCluster: Long,
    val activeCount: Int,
    val deletedCount: Int,
    val anomalyCount: Int,
    val entries: List<Fat32ForensicEntry>,
    val warnings: List<String>
)

data class Fat32ForensicReport(
    val volumes: List<Fat32ForensicVolumeReport>,
    val totalActive: Int,
    val totalDeleted: Int,
    val totalAnomalies: Int
)

data class ExtractedBytesResult(
    val bytes: ByteArray,
    val recoveryNote: String,
    val truncated: Boolean
)

/**
 * Read-only FAT32 forensic scanner supporting:
 * - Long File Name (LFN 0x0F) reconstruction
 * - Deleted directory entry discovery (0xE5 marker)
 * - DOS MAC timestamps (Created + 10ms, Modified, Last Accessed)
 * - Modification/timestomp anomaly checks (modified < created)
 * - Active chain extraction & best-effort contiguous deleted-file recovery
 */
object Fat32ForensicExtractor {
    private const val MAX_CLUSTERS = 64
    private const val MAX_ENTRIES = 250
    const val MAX_EXTRACT_BYTES = 2 * 1024 * 1024 // 2 MiB safe in-memory cap

    fun scanAllFat32(
        reader: EvidenceReader,
        diskReport: DiskImageAnalysisReport
    ): Fat32ForensicReport {
        val vols = mutableListOf<Fat32ForensicVolumeReport>()
        for (fs in diskReport.filesystems) {
            if (fs.fsType != "FAT32") continue
            val partLen = diskReport.partitions
                .firstOrNull { it.index == fs.partitionIndex }
                ?.byteLength
                ?: (reader.totalSize - fs.volumeOffset).coerceAtLeast(0L)
            runCatching { scanVolume(reader, fs.volumeOffset, partLen) }
                .onSuccess { vols.add(it) }
        }
        return Fat32ForensicReport(
            volumes = vols,
            totalActive = vols.sumOf { it.activeCount },
            totalDeleted = vols.sumOf { it.deletedCount },
            totalAnomalies = vols.sumOf { it.anomalyCount }
        )
    }

    fun scanVolume(
        reader: EvidenceReader,
        volumeOffset: Long,
        volumeLength: Long,
        maxDepth: Int = 2,
        maxEntries: Int = MAX_ENTRIES
    ): Fat32ForensicVolumeReport {
        val geom = readGeometry(reader, volumeOffset, volumeLength)
        val entries = mutableListOf<Fat32ForensicEntry>()
        val warnings = mutableListOf<String>()
        val visitedDirs = mutableSetOf<Long>()

        scanDirectory(
            reader = reader,
            geom = geom,
            startCluster = geom.rootCluster,
            parentPath = "",
            depth = 0,
            maxDepth = maxDepth,
            maxEntries = maxEntries,
            visitedDirs = visitedDirs,
            out = entries,
            warnings = warnings
        )

        return Fat32ForensicVolumeReport(
            volumeOffset = volumeOffset,
            rootCluster = geom.rootCluster,
            activeCount = entries.count { !it.isDeleted },
            deletedCount = entries.count { it.isDeleted },
            anomalyCount = entries.count { it.timestampAnomaly },
            entries = entries,
            warnings = warnings
        )
    }

    fun extractEntryBytes(
        reader: EvidenceReader,
        entry: Fat32ForensicEntry,
        maxBytes: Int = MAX_EXTRACT_BYTES
    ): ExtractedBytesResult {
        if (entry.isDirectory) {
            return ExtractedBytesResult(ByteArray(0), "هذا مدخل مجلد وليس ملف بيانات.", false)
        }
        if (entry.sizeBytes <= 0L || entry.firstCluster < 2L) {
            return ExtractedBytesResult(ByteArray(0), "الملف فارغ (0 بايت) أو لا يشير إلى عنقود بيانات صالح.", false)
        }

        val geom = readGeometry(reader, entry.volumeOffset, entry.volumeLength)
        val targetLen = entry.sizeBytes.coerceAtMost(maxBytes.toLong()).toInt()
        val truncated = entry.sizeBytes > maxBytes.toLong()

        if (entry.isDeleted) {
            // Best-effort contiguous carving from firstCluster (FAT chain is typically zeroed upon delete)
            val startOff = geom.clusterOffset(entry.firstCluster)
            if (startOff < geom.volumeOffset || startOff >= geom.maxEnd) {
                return ExtractedBytesResult(ByteArray(0), "عنقود الملف المحذوف خارج نطاق القسم.", false)
            }
            val avail = minOf(targetLen.toLong(), geom.maxEnd - startOff).toInt()
            val bytes = reader.readAt(startOff, avail)
            val note = buildString {
                append("استرداد تجريبي متجاور لملف محذوف بدءاً من Cluster #${entry.firstCluster}. ")
                append("قد يكون جزء من المحتوى قد أُعيدت الكتابة فوقه أو تجزأ بعد الحذف.")
                if (truncated) append(" تم اقتطاع المعاينة عند ${maxBytes / 1024} KiB.")
            }
            return ExtractedBytesResult(bytes, note, truncated)
        }

        // Active file: follow FAT1 cluster chain safely with cycle protection
        val out = ByteArray(targetLen)
        var written = 0
        var current = entry.firstCluster
        val seen = mutableSetOf<Long>()
        var warning: String? = null

        while (written < targetLen && current >= 2L && current < 0x0FFFFFF8L) {
            if (!seen.add(current)) {
                warning = "رُصدت حلقة في سلسلة FAT عند Cluster #$current — توقفت القراءة."
                break
            }
            if (seen.size > 4096) {
                warning = "تم الوصول إلى حد الأمان لعدد العناقيد."
                break
            }
            val off = geom.clusterOffset(current)
            if (off < geom.volumeOffset || off >= geom.maxEnd) {
                warning = "تجاوز Cluster #$current حدود القسم."
                break
            }
            val toRead = minOf(geom.clusterBytes.toLong(), (targetLen - written).toLong(), geom.maxEnd - off).toInt()
            val chunk = reader.readAt(off, toRead)
            if (chunk.isEmpty()) break
            chunk.copyInto(out, written, 0, minOf(chunk.size, targetLen - written))
            written += minOf(chunk.size, targetLen - written)

            if (written < targetLen) {
                val next = readFatNext(reader, geom, current)
                if (next == null || next == 0L || next == 0x0FFFFFF7L) {
                    warning = "انتهت سلسلة FAT مبكراً قبل اكتمال الحجم المعلن."
                    break
                }
                current = next
            }
        }

        val finalBytes = if (written < targetLen) out.copyOf(written) else out
        val note = warning ?: if (truncated) {
            "تم استخراج أول ${maxBytes / 1024} KiB من أصل ${entry.sizeBytes} بايت (قراءة فقط)."
        } else {
            "تم استخراج الملف كاملاً عبر سلسلة FAT للقراءة فقط (${finalBytes.size} بايت)."
        }
        return ExtractedBytesResult(finalBytes, note, truncated)
    }

    private data class FatGeometry(
        val volumeOffset: Long,
        val bytesPerSector: Int,
        val sectorsPerCluster: Int,
        val fatOffset: Long,
        val dataOffset: Long,
        val clusterBytes: Long,
        val rootCluster: Long,
        val maxEnd: Long
    ) {
        fun clusterOffset(cluster: Long): Long = dataOffset + (cluster - 2L) * clusterBytes
    }

    private fun readGeometry(reader: EvidenceReader, volumeOffset: Long, volumeLength: Long): FatGeometry {
        val boot = reader.readAt(volumeOffset, 512)
        require(boot.size >= 512) { "قطاع إقلاع FAT32 مقطوع." }
        val bb = ByteBuffer.wrap(boot).order(ByteOrder.LITTLE_ENDIAN)
        val bps = bb.getShort(11).toInt() and 0xFFFF
        val spc = boot[13].toInt() and 0xFF
        val reserved = bb.getShort(14).toInt() and 0xFFFF
        val fatCount = boot[16].toInt() and 0xFF
        val fatSize32 = bb.getInt(36).toLong() and 0xFFFFFFFFL
        val rootCluster = bb.getInt(44).toLong() and 0xFFFFFFFFL
        require(bps in setOf(512, 1024, 2048, 4096) && spc > 0 && fatCount > 0 && fatSize32 > 0L && rootCluster >= 2L) {
            "هندسة FAT32 غير صالحة."
        }
        val fatOffset = volumeOffset + reserved.toLong() * bps
        val dataOffset = fatOffset + fatCount.toLong() * fatSize32 * bps
        val clusterBytes = bps.toLong() * spc.toLong()
        val maxEnd = minOf(reader.totalSize, volumeOffset + volumeLength.coerceAtLeast(0L))
        return FatGeometry(volumeOffset, bps, spc, fatOffset, dataOffset, clusterBytes, rootCluster, maxEnd)
    }

    private fun readFatNext(reader: EvidenceReader, geom: FatGeometry, cluster: Long): Long? {
        val bytes = reader.readAt(geom.fatOffset + cluster * 4L, 4)
        if (bytes.size < 4) return null
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(0).toLong() and 0x0FFFFFFFL
    }

    private fun scanDirectory(
        reader: EvidenceReader,
        geom: FatGeometry,
        startCluster: Long,
        parentPath: String,
        depth: Int,
        maxDepth: Int,
        maxEntries: Int,
        visitedDirs: MutableSet<Long>,
        out: MutableList<Fat32ForensicEntry>,
        warnings: MutableList<String>
    ) {
        if (!visitedDirs.add(startCluster)) return
        val seenClusters = mutableSetOf<Long>()
        var current = startCluster
        val lfnParts = mutableMapOf<Int, String>()
        var lfnFromDeleted = false
        val subDirsToVisit = mutableListOf<Pair<Long, String>>()

        while (current >= 2L && current < 0x0FFFFFF8L && out.size < maxEntries) {
            if (!seenClusters.add(current)) {
                warnings.add("حلقة في سلسلة عناقيد المجلد عند Cluster #$current.")
                break
            }
            if (seenClusters.size > MAX_CLUSTERS) break
            val offCluster = geom.clusterOffset(current)
            if (offCluster < geom.volumeOffset || offCluster + geom.clusterBytes > geom.maxEnd) break

            val data = reader.readAt(offCluster, geom.clusterBytes.coerceAtMost(128 * 1024L).toInt())
            var off = 0
            while (off + 32 <= data.size && out.size < maxEntries) {
                val first = data[off].toInt() and 0xFF
                if (first == 0x00) {
                    current = 0x0FFFFFFFL
                    break
                }
                val attr = data[off + 11].toInt() and 0xFF
                if (attr == 0x0F) {
                    // Long File Name (LFN) fragment
                    val isDelLfn = first == 0xE5
                    val seq = if (isDelLfn) (lfnParts.size + 1) else (first and 0x1F)
                    if (!isDelLfn && (first and 0x40) != 0) {
                        lfnParts.clear()
                        lfnFromDeleted = false
                    }
                    if (isDelLfn) lfnFromDeleted = true
                    lfnParts[seq] = decodeLfnChunk(data, off)
                    off += 32
                    continue
                }

                val isDeleted = first == 0xE5
                // Skip volume label entries (0x08) and "." / ".." navigation entries
                if ((attr and 0x08) != 0 && (attr and 0x10) == 0) {
                    lfnParts.clear()
                    off += 32
                    continue
                }

                val shortName = formatShortName(data, off, isDeleted)
                if (shortName == "." || shortName == "..") {
                    lfnParts.clear()
                    off += 32
                    continue
                }

                val assembledLfn = if (lfnParts.isNotEmpty() && (!isDeleted || lfnFromDeleted)) {
                    lfnParts.entries.sortedBy { it.key }.joinToString("") { it.value }.trim().ifEmpty { null }
                } else null
                lfnParts.clear()
                lfnFromDeleted = false

                val eb = ByteBuffer.wrap(data, off, 32).slice().order(ByteOrder.LITTLE_ENDIAN)
                val crtTenth = data[off + 13].toInt() and 0xFF
                val crtTime = eb.getShort(14).toInt() and 0xFFFF
                val crtDate = eb.getShort(16).toInt() and 0xFFFF
                val accDate = eb.getShort(18).toInt() and 0xFFFF
                val hi = eb.getShort(20).toLong() and 0xFFFFL
                val modTime = eb.getShort(22).toInt() and 0xFFFF
                val modDate = eb.getShort(24).toInt() and 0xFFFF
                val lo = eb.getShort(26).toLong() and 0xFFFFL
                val size = eb.getInt(28).toLong() and 0xFFFFFFFFL
                val firstClus = (hi shl 16) or lo
                val isDir = (attr and 0x10) != 0

                val createdMs = decodeDosDateTimeMs(crtDate, crtTime, crtTenth)
                val modifiedMs = decodeDosDateTimeMs(modDate, modTime, 0)
                val accessedMs = decodeDosDateTimeMs(accDate, 0, 0)
                val anomaly = createdMs != null && modifiedMs != null && (modifiedMs + 2000L < createdMs)
                val displayBase = assembledLfn ?: shortName
                val fullPath = if (parentPath.isEmpty()) displayBase else "$parentPath/$displayBase"

                out.add(
                    Fat32ForensicEntry(
                        id = "${geom.volumeOffset}:${offCluster + off}",
                        volumeOffset = geom.volumeOffset,
                        volumeLength = geom.maxEnd - geom.volumeOffset,
                        displayName = fullPath,
                        shortName = shortName,
                        isDeleted = isDeleted,
                        isDirectory = isDir,
                        attributes = formatFatAttrs(attr),
                        firstCluster = firstClus,
                        sizeBytes = size,
                        entryByteOffset = offCluster + off,
                        createdUtc = createdMs?.let(::formatUtc),
                        modifiedUtc = modifiedMs?.let(::formatUtc),
                        accessedDateUtc = accessedMs?.let { formatUtcDate(it) },
                        createdEpochMs = createdMs,
                        modifiedEpochMs = modifiedMs,
                        timestampAnomaly = anomaly,
                        anomalyNote = if (anomaly) {
                            "تاريخ التعديل أقدم من تاريخ الإنشاء — مؤشر وصفي قد ينتج عن نسخ الملف أو تعديل الطوابع الزمنية."
                        } else null
                    )
                )

                if (isDir && !isDeleted && firstClus >= 2L && depth < maxDepth) {
                    subDirsToVisit.add(firstClus to fullPath)
                }
                off += 32
            }

            if (current >= 0x0FFFFFF8L) break
            current = readFatNext(reader, geom, current) ?: break
        }

        for ((subCluster, subPath) in subDirsToVisit) {
            if (out.size >= maxEntries) break
            scanDirectory(reader, geom, subCluster, subPath, depth + 1, maxDepth, maxEntries, visitedDirs, out, warnings)
        }
    }

    private fun decodeLfnChunk(data: ByteArray, off: Int): String {
        val sb = StringBuilder()
        val offsets = listOf(1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)
        for (rel in offsets) {
            val code = (data[off + rel].toInt() and 0xFF) or ((data[off + rel + 1].toInt() and 0xFF) shl 8)
            if (code == 0x0000 || code == 0xFFFF) break
            sb.append(code.toChar())
        }
        return sb.toString()
    }

    private fun formatShortName(buf: ByteArray, off: Int, isDeleted: Boolean): String {
        val rawBase = buf.copyOfRange(off, off + 8)
        if (isDeleted && rawBase.isNotEmpty()) rawBase[0] = '?'.code.toByte()
        val base = String(rawBase, Charsets.US_ASCII).trimEnd()
        val ext = String(buf, off + 8, 3, Charsets.US_ASCII).trimEnd()
        return if (ext.isNotEmpty()) "$base.$ext" else base
    }

    private fun decodeDosDateTimeMs(dosDate: Int, dosTime: Int, tenthSeconds: Int): Long? {
        if (dosDate == 0) return null
        val day = dosDate and 0x1F
        val month = (dosDate shr 5) and 0x0F
        val year = ((dosDate shr 9) and 0x7F) + 1980
        if (month !in 1..12 || day !in 1..31) return null
        val second = ((dosTime and 0x1F) * 2 + (tenthSeconds / 100)).coerceIn(0, 59)
        val minute = ((dosTime shr 5) and 0x3F).coerceIn(0, 59)
        val hour = ((dosTime shr 11) and 0x1F).coerceIn(0, 23)
        return Calendar.getInstance(TimeZone.getTimeZone("UTC")).apply {
            clear()
            set(year, month - 1, day, hour, minute, second)
        }.timeInMillis
    }

    private fun formatUtc(ms: Long): String = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }.format(java.util.Date(ms))

    private fun formatUtcDate(ms: Long): String = SimpleDateFormat("yyyy-MM-dd", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }.format(java.util.Date(ms))

    private fun formatFatAttrs(attr: Int): String = buildString {
        if ((attr and 0x01) != 0) append('R')
        if ((attr and 0x02) != 0) append('H')
        if ((attr and 0x04) != 0) append('S')
        if ((attr and 0x08) != 0) append('V')
        if ((attr and 0x10) != 0) append('D')
        if ((attr and 0x20) != 0) append('A')
    }.ifEmpty { "—" }
}
