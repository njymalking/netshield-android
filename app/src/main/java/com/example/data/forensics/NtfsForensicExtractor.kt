package com.example.data.forensics

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import kotlin.math.abs

data class NtfsDataRun(
    val lcn: Long,
    val clusterCount: Long
)

data class NtfsRecoverableEntry(
    val id: String,
    val volumeOffset: Long,
    val mftRecordNumber: Long,
    val fileName: String,
    val isDirectory: Boolean,
    val isDeleted: Boolean,
    val isResident: Boolean,
    val sizeBytes: Long,
    val siCreatedUtc: String?,
    val siModifiedUtc: String?,
    val fnCreatedUtc: String?,
    val fnModifiedUtc: String?,
    val timestampDisagreement: Boolean,
    val mftRecordOffset: Long,
    val recordSize: Int,
    val bytesPerSector: Int,
    val clusterSize: Long,
    val dataRuns: List<NtfsDataRun>,
    val parentReference: Long? = null,
    val sequence: Int = 0,
    val accessedUtc: String? = null,
    val changedUtc: String? = null
)

data class NtfsRecoveryVolumeReport(
    val volumeOffset: Long,
    val entries: List<NtfsRecoverableEntry>,
    val activeCount: Int,
    val deletedCount: Int,
    val anomalyCount: Int,
    val warnings: List<String>
)

data class NtfsRecoveryReport(
    val volumes: List<NtfsRecoveryVolumeReport>,
    val totalActive: Int,
    val totalDeleted: Int,
    val totalAnomalies: Int
)

/**
 * Bounded, strictly read-only NTFS MFT file recovery engine.
 * Reuses in-memory USA fixup copies (never modifies source evidence) and extracts
 * both resident $DATA (exact recovery even for small deleted files) and non-resident
 * $DATA runlists (best-effort up to MAX_EXTRACT_BYTES).
 */
object NtfsForensicExtractor {
    private const val MAX_RECORDS = 256
    private const val FILETIME_EPOCH_DIFF_100NS = 116444736000000000L
    const val MAX_EXTRACT_BYTES = 4 * 1024 * 1024 // 4 MiB safety cap

    fun scanAllNtfs(
        reader: EvidenceReader,
        diskReport: DiskImageAnalysisReport
    ): NtfsRecoveryReport {
        val volumes = mutableListOf<NtfsRecoveryVolumeReport>()
        for (fs in diskReport.filesystems) {
            if (fs.fsType == "NTFS") {
                val partLen = diskReport.partitions
                    .firstOrNull { it.index == fs.partitionIndex }
                    ?.byteLength
                    ?: (reader.totalSize - fs.volumeOffset).coerceAtLeast(0L)
                runCatching { scanVolume(reader, fs.volumeOffset, partLen) }
                    .onSuccess { volumes.add(it) }
            }
        }
        return NtfsRecoveryReport(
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
        maxRecords: Int = MAX_RECORDS
    ): NtfsRecoveryVolumeReport {
        val boot = reader.readAt(volumeOffset, 512)
        require(boot.size >= 512 && String(boot, 3, 4, Charsets.US_ASCII) == "NTFS") {
            "قطاع إقلاع NTFS غير صالح."
        }
        val bb = ByteBuffer.wrap(boot).order(ByteOrder.LITTLE_ENDIAN)
        val bps = bb.getShort(11).toInt() and 0xFFFF
        val spc = boot[13].toInt() and 0xFF
        val mftLcn = bb.getLong(48)
        val rawClustersPerRec = boot[64].toInt()
        require(bps in setOf(512, 1024, 2048, 4096) && spc > 0 && mftLcn >= 0L) {
            "هندسة NTFS غير صالحة."
        }
        val clusterSize = bps.toLong() * spc.toLong()
        val recordSize = if (rawClustersPerRec < 0) {
            1 shl abs(rawClustersPerRec).coerceIn(7, 16)
        } else {
            (rawClustersPerRec * clusterSize.toInt()).coerceIn(512, 4096)
        }

        val firstRecordOff = volumeOffset + mftLcn * clusterSize
        val rawRec0 = reader.readAt(firstRecordOff, recordSize)
        val fixed0 = DeepFilesystemAnalyzer.applyUsaFixupCopy(rawRec0, bps)
            ?: error("فشل إصلاح USA للسجل #0 في MFT.")

        val mftRuns = parseDataRuns(fixed0).ifEmpty {
            listOf(NtfsDataRun(mftLcn, 1L))
        }
        val maxEnd = minOf(reader.totalSize, volumeOffset + volumeLength.coerceAtLeast(0L))
        val entries = mutableListOf<NtfsRecoverableEntry>()
        val warnings = mutableListOf<String>()
        var scanned = 0

        outer@ for (run in mftRuns) {
            val runOff = volumeOffset + run.lcn * clusterSize
            val runBytes = run.clusterCount * clusterSize
            if (runOff < volumeOffset || runOff >= maxEnd) continue
            val usableLen = minOf(runBytes, maxEnd - runOff)
            val recsInRun = usableLen / recordSize

            for (i in 0 until recsInRun) {
                if (scanned >= maxRecords) {
                    warnings.add("توقف التعداد عند الحد الأقصى ($maxRecords سجل MFT).")
                    break@outer
                }
                val recOff = runOff + i * recordSize
                val raw = reader.readAt(recOff, recordSize)
                if (raw.size < recordSize) break
                val recNum = scanned.toLong()
                scanned++

                val fixed = DeepFilesystemAnalyzer.applyUsaFixupCopy(raw, bps) ?: continue
                parseEntry(fixed, recNum, volumeOffset, recOff, recordSize, bps, clusterSize)?.let {
                    // Skip NTFS internal metadata files ($MFT, $LogFile, etc.) only if active & unnamed? Keep visible if named.
                    if (it.fileName.isNotBlank() && !it.fileName.startsWith("\$")) {
                        entries.add(it)
                    }
                }
            }
        }

        return NtfsRecoveryVolumeReport(
            volumeOffset = volumeOffset,
            entries = entries,
            activeCount = entries.count { !it.isDeleted },
            deletedCount = entries.count { it.isDeleted },
            anomalyCount = entries.count { it.timestampDisagreement },
            warnings = warnings
        )
    }

    fun extractEntryBytes(
        reader: EvidenceReader,
        entry: NtfsRecoverableEntry,
        maxBytes: Int = MAX_EXTRACT_BYTES
    ): ExtractedBytesResult {
        if (entry.isDirectory) return ExtractedBytesResult(ByteArray(0), "العنصر مجلد وليس ملفاً.", false)
        if (entry.sizeBytes <= 0L) return ExtractedBytesResult(ByteArray(0), "حجم الملف 0 بايت (فارغ).", false)

        if (entry.isResident) {
            val raw = reader.readAt(entry.mftRecordOffset, entry.recordSize)
            val fixed = DeepFilesystemAnalyzer.applyUsaFixupCopy(raw, entry.bytesPerSector)
                ?: return ExtractedBytesResult(ByteArray(0), "تعذّر قراءة سجل MFT أو فشل إصلاح USA.", false)
            val bytes = readResidentData(fixed)
                ?: return ExtractedBytesResult(ByteArray(0), "لم يُعثر على سمة \$DATA مقيمة داخل السجل.", false)
            val note = if (entry.isDeleted) {
                "استرداد كامل من بيانات MFT المقيمة (Resident \$DATA) رغم حذف السجل."
            } else {
                "استخراج كامل من بيانات MFT المقيمة (Resident \$DATA)."
            }
            return ExtractedBytesResult(bytes, note, false)
        }

        if (entry.dataRuns.isEmpty()) {
            return ExtractedBytesResult(ByteArray(0), "لا توجد Data Runs صالحة لسمة \$DATA غير المقيمة.", false)
        }

        val targetLen = minOf(entry.sizeBytes, maxBytes.toLong()).toInt()
        val truncatedByCap = entry.sizeBytes > maxBytes.toLong()
        val out = ByteArrayOutputStream(targetLen)
        var remaining = targetLen

        for (run in entry.dataRuns) {
            if (remaining <= 0) break
            val runOff = entry.volumeOffset + run.lcn * entry.clusterSize
            if (runOff < entry.volumeOffset || runOff >= reader.totalSize) continue
            val runBytes = run.clusterCount * entry.clusterSize
            val toRead = minOf(remaining.toLong(), runBytes, reader.totalSize - runOff).toInt()
            if (toRead <= 0) continue
            val chunk = reader.readAt(runOff, toRead)
            if (chunk.isEmpty()) break
            out.write(chunk)
            remaining -= chunk.size
        }

        val note = buildString {
            if (entry.isDeleted) {
                append("استرداد تجريبي NTFS (سجل MFT محذوف — عبر Data Runs).")
            } else {
                append("استخراج NTFS عبر Data Runs.")
            }
            if (truncatedByCap) append(" (اقتُطع عند سقف ${maxBytes / (1024 * 1024)} MiB)")
            if (remaining > 0) append(" (استُرد ${out.size()} من $targetLen بايت)")
        }
        return ExtractedBytesResult(out.toByteArray(), note, truncatedByCap || remaining > 0)
    }

    private fun parseEntry(
        record: ByteArray,
        recNum: Long,
        volumeOffset: Long,
        recOff: Long,
        recordSize: Int,
        bps: Int,
        clusterSize: Long
    ): NtfsRecoverableEntry? {
        val bb = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN)
        val flags = bb.getShort(22).toInt() and 0xFFFF
        val inUse = (flags and 0x01) != 0
        val isDir = (flags and 0x02) != 0

        var off = bb.getShort(20).toInt() and 0xFFFF
        var siCreated: Long? = null
        var siModified: Long? = null
        var changed: Long? = null
        var accessed: Long? = null
        var parentReference: Long? = null
        var fnCreated: Long? = null
        var fnModified: Long? = null
        var bestName: String? = null
        var bestNs = -1

        var isResident = true
        var dataSize = 0L
        var hasDataAttr = false
        val runs = mutableListOf<NtfsDataRun>()

        while (off + 8 <= record.size) {
            val type = bb.getInt(off)
            if (type == -1) break
            val attrLen = bb.getInt(off + 4)
            if (attrLen <= 0 || off + attrLen > record.size) break
            val nonResident = record[off + 8].toInt() and 0xFF
            val nameLen = record[off + 9].toInt() and 0xFF

            if (nonResident == 0 && off + 24 <= record.size) {
                val contentSize = bb.getInt(off + 16)
                val contentOff = bb.getShort(off + 20).toInt() and 0xFFFF
                val abs = off + contentOff
                if (contentSize >= 0 && abs + contentSize <= off + attrLen) {
                    val cb = ByteBuffer.wrap(record, abs, contentSize).slice().order(ByteOrder.LITTLE_ENDIAN)
                    when (type) {
                        0x10 -> if (contentSize >= 32) {
                            siCreated = cb.getLong(0)
                            siModified = cb.getLong(8)
                            changed = cb.getLong(16)
                            accessed = cb.getLong(24)
                        }
                        0x30 -> if (contentSize >= 66) {
                            val nameChars = record[abs + 64].toInt() and 0xFF
                            val ns = record[abs + 65].toInt() and 0xFF
                            val endIdx = abs + 66 + nameChars * 2
                            if (endIdx <= abs + contentSize) {
                                val decoded = String(record, abs + 66, nameChars * 2, Charsets.UTF_16LE)
                                // Prefer Win32 (1) or Win32&DOS (3) over DOS-only (2)
                                val rank = when (ns) { 3 -> 3; 1 -> 2; 0 -> 1; else -> 0 }
                                if (rank > bestNs) {
                                    bestNs = rank
                                    bestName = decoded
                                    parentReference = cb.getLong(0)
                                    fnCreated = cb.getLong(8)
                                    fnModified = cb.getLong(16)
                                }
                            }
                        }
                        0x80 -> if (nameLen == 0) {
                            hasDataAttr = true
                            isResident = true
                            dataSize = contentSize.toLong()
                        }
                    }
                }
            } else if (type == 0x80 && nonResident == 1 && nameLen == 0 && off + 56 <= record.size) {
                hasDataAttr = true
                isResident = false
                dataSize = bb.getLong(off + 48).coerceAtLeast(0L)
                runs.addAll(parseRunlistFromAttr(record, off, attrLen))
            }
            off += attrLen
        }

        val finalName = bestName ?: return null
        if (!hasDataAttr && !isDir) return null
        val disagreement = siModified != null && fnModified != null && abs(siModified - fnModified) > 60_000_000L * 10L
        return NtfsRecoverableEntry(
            id = "ntfs:$volumeOffset:$recNum",
            volumeOffset = volumeOffset,
            mftRecordNumber = recNum,
            fileName = finalName,
            isDirectory = isDir,
            isDeleted = !inUse,
            isResident = isResident,
            sizeBytes = dataSize,
            siCreatedUtc = siCreated?.let(::filetimeToUtc),
            siModifiedUtc = siModified?.let(::filetimeToUtc),
            fnCreatedUtc = fnCreated?.let(::filetimeToUtc),
            fnModifiedUtc = fnModified?.let(::filetimeToUtc),
            timestampDisagreement = disagreement,
            mftRecordOffset = recOff,
            recordSize = recordSize,
            bytesPerSector = bps,
            clusterSize = clusterSize,
            dataRuns = runs,
            parentReference = parentReference,
            sequence = bb.getShort(16).toInt() and 65535,
            accessedUtc = accessed?.let(::filetimeToUtc),
            changedUtc = changed?.let(::filetimeToUtc)
        )
    }

    private fun readResidentData(record: ByteArray): ByteArray? {
        val bb = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN)
        var off = bb.getShort(20).toInt() and 0xFFFF
        while (off + 8 <= record.size) {
            val type = bb.getInt(off)
            if (type == -1) break
            val attrLen = bb.getInt(off + 4)
            if (attrLen <= 0 || off + attrLen > record.size) break
            val nonResident = record[off + 8].toInt() and 0xFF
            val nameLen = record[off + 9].toInt() and 0xFF
            if (type == 0x80 && nonResident == 0 && nameLen == 0 && off + 24 <= record.size) {
                val contentSize = bb.getInt(off + 16)
                val contentOff = bb.getShort(off + 20).toInt() and 0xFFFF
                val abs = off + contentOff
                if (contentSize >= 0 && abs + contentSize <= off + attrLen) {
                    return record.copyOfRange(abs, abs + contentSize)
                }
            }
            off += attrLen
        }
        return null
    }

    private fun parseDataRuns(record: ByteArray): List<NtfsDataRun> {
        val bb = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN)
        var off = bb.getShort(20).toInt() and 0xFFFF
        while (off + 8 <= record.size) {
            val type = bb.getInt(off)
            if (type == -1) break
            val attrLen = bb.getInt(off + 4)
            if (attrLen <= 0 || off + attrLen > record.size) break
            val nonResident = record[off + 8].toInt() and 0xFF
            val nameLen = record[off + 9].toInt() and 0xFF
            if (type == 0x80 && nonResident == 1 && nameLen == 0) {
                return parseRunlistFromAttr(record, off, attrLen)
            }
            off += attrLen
        }
        return emptyList()
    }

    private fun parseRunlistFromAttr(record: ByteArray, attrOff: Int, attrLen: Int): List<NtfsDataRun> {
        if (attrOff + 34 > record.size) return emptyList()
        val bb = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN)
        val runOffRel = bb.getShort(attrOff + 32).toInt() and 0xFFFF
        var p = attrOff + runOffRel
        var prevLcn = 0L
        val result = mutableListOf<NtfsDataRun>()
        while (p < attrOff + attrLen) {
            val hdr = record[p].toInt() and 0xFF
            if (hdr == 0) break
            val lenSize = hdr and 0x0F
            val offSize = (hdr shr 4) and 0x0F
            p++
            if (lenSize == 0 || p + lenSize + offSize > attrOff + attrLen) break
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
                if (prevLcn >= 0L && runLen > 0L) {
                    result.add(NtfsDataRun(prevLcn, runLen))
                }
                p += offSize
            }
        }
        return result
    }

    private fun filetimeToUtc(ft: Long): String? {
        if (ft <= FILETIME_EPOCH_DIFF_100NS) return null
        val epochMs = (ft - FILETIME_EPOCH_DIFF_100NS) / 10_000L
        if (epochMs < 0L || epochMs > 4_102_444_800_000L) return null // up to year 2100
        return SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date(epochMs))
    }
}
