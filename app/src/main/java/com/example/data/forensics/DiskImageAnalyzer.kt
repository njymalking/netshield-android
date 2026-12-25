package com.example.data.forensics

import android.content.Context
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.system.Os
import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.CRC32

/**
 * Read-only positional byte reader for forensic disk images.
 */
interface EvidenceReader : Closeable {
    val totalSize: Long
    val isSeekable: Boolean
    fun readAt(offset: Long, length: Int): ByteArray
}

class ByteArrayEvidenceReader(private val data: ByteArray) : EvidenceReader {
    override val totalSize: Long = data.size.toLong()
    override val isSeekable: Boolean = true

    override fun readAt(offset: Long, length: Int): ByteArray {
        if (offset < 0 || offset >= totalSize || length <= 0) return ByteArray(0)
        val avail = minOf(length.toLong(), totalSize - offset).toInt()
        return data.copyOfRange(offset.toInt(), offset.toInt() + avail)
    }

    override fun close() = Unit
}

class PfdEvidenceReader(
    private val pfd: ParcelFileDescriptor
) : EvidenceReader {
    override val totalSize: Long = pfd.statSize.coerceAtLeast(0L)
    override val isSeekable: Boolean = totalSize > 0L

    override fun readAt(offset: Long, length: Int): ByteArray {
        if (offset < 0 || length <= 0) return ByteArray(0)
        val cappedLen = if (totalSize > 0L) {
            minOf(length.toLong(), (totalSize - offset).coerceAtLeast(0L)).toInt()
        } else {
            length
        }
        if (cappedLen <= 0) return ByteArray(0)
        val out = ByteArray(cappedLen)
        var filled = 0
        while (filled < cappedLen) {
            val n = Os.pread(pfd.fileDescriptor, out, filled, cappedLen - filled, offset + filled)
            if (n <= 0) break
            filled += n
        }
        return if (filled == cappedLen) out else out.copyOf(filled)
    }

    override fun close() {
        runCatching { pfd.close() }
    }
}

data class PartitionEntry(
    val scheme: String,
    val index: Int,
    val typeCode: String,
    val typeName: String,
    val name: String,
    val startLba: Long,
    val sectorCount: Long,
    val byteOffset: Long,
    val byteLength: Long,
    val bootable: Boolean = false,
    val warning: String? = null
)

data class GptHeaderReport(
    val headerSize: Int,
    val currentLba: Long,
    val backupLba: Long,
    val firstUsableLba: Long,
    val lastUsableLba: Long,
    val diskGuid: String,
    val headerCrcValid: Boolean,
    val partitionArrayCrcValid: Boolean
)

data class FilesystemBootReport(
    val partitionIndex: Int,
    val fsType: String,
    val volumeOffset: Long,
    val volumeLabel: String,
    val bytesPerSector: Int,
    val sectorsPerCluster: Int,
    val detail: String,
    val warning: String? = null
)

data class SignatureHit(
    val signatureName: String,
    val offset: Long,
    val hexPreview: String
)

data class HexDumpLine(
    val offset: Long,
    val hex: String,
    val ascii: String
)

data class DiskImageAnalysisReport(
    val totalSizeBytes: Long,
    val sectorSize: Int,
    val detectedScheme: String,
    val hasMbrSignature: Boolean,
    val gptHeader: GptHeaderReport?,
    val partitions: List<PartitionEntry>,
    val filesystems: List<FilesystemBootReport>,
    val signatureHits: List<SignatureHit>,
    val scannedSignatureBytes: Long,
    val warnings: List<String>,
    val sha256PrefixNote: String? = null
)

object DiskImageAnalyzer {
    const val DEFAULT_SECTOR_SIZE = 512
    const val DEFAULT_SIGNATURE_SCAN_LIMIT = 16L * 1024L * 1024L // 16 MiB bounded scan
    private const val MAX_SIGNATURE_HITS = 120
    private const val MAX_HEX_BYTES = 4096
    private const val CHUNK_SIZE = 64 * 1024

    private data class SigSpec(val name: String, val pattern: ByteArray)

    private val KNOWN_SIGNATURES = listOf(
        SigSpec("JPEG", byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte())),
        SigSpec("PNG", byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)),
        SigSpec("PDF", "%PDF-".toByteArray(Charsets.US_ASCII)),
        SigSpec("ZIP/DOCX/APK", byteArrayOf(0x50, 0x4B, 0x03, 0x04)),
        SigSpec("SQLite 3", "SQLite format 3\u0000".toByteArray(Charsets.US_ASCII)),
        SigSpec("ELF", byteArrayOf(0x7F, 0x45, 0x4C, 0x46)),
        SigSpec("PE/MZ", byteArrayOf(0x4D, 0x5A)),
        SigSpec("GZIP", byteArrayOf(0x1F, 0x8B.toByte(), 0x08)),
        SigSpec("PCAP (LE)", byteArrayOf(0xD4.toByte(), 0xC3.toByte(), 0xB2.toByte(), 0xA1.toByte())),
        SigSpec("PCAP (BE)", byteArrayOf(0xA1.toByte(), 0xB2.toByte(), 0xC3.toByte(), 0xD4.toByte())),
        SigSpec("PCAPNG", byteArrayOf(0x0A, 0x0D, 0x0D, 0x0A)),
        SigSpec("E01/EVF", byteArrayOf(0x45, 0x56, 0x46, 0x09))
    )

    fun openSeekableReader(context: Context, uri: Uri): Result<EvidenceReader> = runCatching {
        val pfd = context.contentResolver.openFileDescriptor(uri, "r")
            ?: throw IllegalStateException("تعذّر فتح واصف الملف للقراءة.")
        val reader = PfdEvidenceReader(pfd)
        if (!reader.isSeekable) {
            reader.close()
            throw IllegalStateException("المصدر المختار لا يدعم القراءة الموضعية (Seekable FD)؛ لتفادي نسخ ملف ضخم إلى الذاكرة تم رفضه.")
        }
        reader
    }

    fun analyze(
        reader: EvidenceReader,
        sectorSize: Int = DEFAULT_SECTOR_SIZE,
        signatureScanLimit: Long = DEFAULT_SIGNATURE_SCAN_LIMIT
    ): DiskImageAnalysisReport {
        val warnings = mutableListOf<String>()
        val safeSector = if (sectorSize == 4096) 4096 else 512
        val total = reader.totalSize
        if (total < 512L) {
            val hits = scanSignatures(reader, minOf(total, signatureScanLimit))
            return DiskImageAnalysisReport(
                totalSizeBytes = total,
                sectorSize = safeSector,
                detectedScheme = "ملف صغير (< 512 بايت)",
                hasMbrSignature = false,
                gptHeader = null,
                partitions = emptyList(),
                filesystems = emptyList(),
                signatureHits = hits,
                scannedSignatureBytes = minOf(total, signatureScanLimit),
                warnings = listOf("حجم الملف أصغر من قطاع إقلاع قياسي.")
            )
        }

        val mbrBytes = reader.readAt(0L, 512)
        val hasMbrSig = mbrBytes.size >= 512 &&
            (mbrBytes[510].toInt() and 0xFF) == 0x55 &&
            (mbrBytes[511].toInt() and 0xFF) == 0xAA

        // Check GPT first at LBA 1
        val gptResult = parseGpt(reader, safeSector, total, warnings)
        val (scheme, partitions, gptHeader) = if (gptResult != null) {
            Triple("GPT", gptResult.second, gptResult.first)
        } else if (hasMbrSig) {
            val mbrParts = parseMbr(mbrBytes, safeSector, total, warnings)
            val label = if (mbrParts.isNotEmpty()) "MBR" else "Raw / Boot Sector"
            Triple(label, mbrParts, null)
        } else {
            Triple("Raw / غير معروف", emptyList(), null)
        }

        val fsReports = mutableListOf<FilesystemBootReport>()
        if (partitions.isEmpty()) {
            // Attempt direct boot-sector parse at offset 0 (volume image)
            parseBootSector(reader, 0, 0L, total)?.let { fsReports.add(it) }
        } else {
            for (part in partitions) {
                if (part.byteOffset >= 0 && part.byteOffset < total && part.byteLength >= 512L) {
                    parseBootSector(reader, part.index, part.byteOffset, part.byteLength)?.let {
                        fsReports.add(it)
                    }
                }
            }
        }

        val scanLimit = minOf(total, signatureScanLimit)
        val hits = scanSignatures(reader, scanLimit)

        val headSample = reader.readAt(0L, minOf(4096L, total).toInt())
        val prefixHash = MessageDigest.getInstance("SHA-256")
            .digest(headSample)
            .joinToString("") { "%02x".format(it) }

        return DiskImageAnalysisReport(
            totalSizeBytes = total,
            sectorSize = safeSector,
            detectedScheme = scheme,
            hasMbrSignature = hasMbrSig,
            gptHeader = gptHeader,
            partitions = partitions,
            filesystems = fsReports,
            signatureHits = hits,
            scannedSignatureBytes = scanLimit,
            warnings = warnings,
            sha256PrefixNote = "SHA-256 أول ${headSample.size} بايت: ${prefixHash.take(24)}…"
        )
    }

    fun readHexDump(
        reader: EvidenceReader,
        offset: Long,
        length: Int = 256
    ): List<HexDumpLine> {
        val safeLen = length.coerceIn(16, MAX_HEX_BYTES)
        val safeOffset = offset.coerceAtLeast(0L)
        val bytes = reader.readAt(safeOffset, safeLen)
        if (bytes.isEmpty()) return emptyList()

        val lines = mutableListOf<HexDumpLine>()
        var pos = 0
        while (pos < bytes.size) {
            val end = minOf(pos + 16, bytes.size)
            val hex = StringBuilder()
            val ascii = StringBuilder()
            for (i in pos until end) {
                val b = bytes[i].toInt() and 0xFF
                hex.append("%02X ".format(Locale.US, b))
                ascii.append(if (b in 0x20..0x7E) b.toChar() else '.')
            }
            lines.add(
                HexDumpLine(
                    offset = safeOffset + pos,
                    hex = hex.toString().trimEnd(),
                    ascii = ascii.toString()
                )
            )
            pos += 16
        }
        return lines
    }

    private fun parseMbr(
        mbr: ByteArray,
        sectorSize: Int,
        totalSize: Long,
        warnings: MutableList<String>
    ): List<PartitionEntry> {
        val result = mutableListOf<PartitionEntry>()
        val buf = ByteBuffer.wrap(mbr).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 4) {
            val entryOff = 446 + i * 16
            val status = mbr[entryOff].toInt() and 0xFF
            val type = mbr[entryOff + 4].toInt() and 0xFF
            val startLba = buf.getInt(entryOff + 8).toLong() and 0xFFFFFFFFL
            val sectorCount = buf.getInt(entryOff + 12).toLong() and 0xFFFFFFFFL
            if (type == 0 || sectorCount == 0L) continue

            val byteOffset = startLba * sectorSize
            val byteLength = sectorCount * sectorSize
            val warn = when {
                byteOffset >= totalSize -> "يتجاوز نهاية الصورة"
                byteOffset + byteLength > totalSize -> "يمتد بعد نهاية الصورة"
                else -> null
            }
            if (warn != null) warnings.add("MBR #$i: $warn")
            result.add(
                PartitionEntry(
                    scheme = "MBR",
                    index = i + 1,
                    typeCode = "0x%02X".format(Locale.US, type),
                    typeName = mbrTypeName(type),
                    name = "",
                    startLba = startLba,
                    sectorCount = sectorCount,
                    byteOffset = byteOffset,
                    byteLength = byteLength,
                    bootable = status == 0x80,
                    warning = warn
                )
            )
        }
        detectOverlaps(result, warnings)
        return result
    }

    private fun parseGpt(
        reader: EvidenceReader,
        sectorSize: Int,
        totalSize: Long,
        warnings: MutableList<String>
    ): Pair<GptHeaderReport, List<PartitionEntry>>? {
        val headerOff = sectorSize.toLong()
        val hdr = reader.readAt(headerOff, 512)
        if (hdr.size < 92) return null
        val sig = String(hdr, 0, 8, Charsets.US_ASCII)
        if (sig != "EFI PART") return null

        val bb = ByteBuffer.wrap(hdr).order(ByteOrder.LITTLE_ENDIAN)
        val headerSize = bb.getInt(12).coerceIn(92, 512)
        val storedHeaderCrc = bb.getInt(16).toLong() and 0xFFFFFFFFL
        val currentLba = bb.getLong(24)
        val backupLba = bb.getLong(32)
        val firstUsable = bb.getLong(40)
        val lastUsable = bb.getLong(48)
        val diskGuid = formatGuid(hdr, 56)
        val entriesLba = bb.getLong(72)
        val numEntries = bb.getInt(80).coerceIn(0, 256)
        val entrySize = bb.getInt(84).coerceIn(128, 512)
        val storedArrayCrc = bb.getInt(88).toLong() and 0xFFFFFFFFL

        val headerCopy = hdr.copyOf(headerSize)
        headerCopy[16] = 0; headerCopy[17] = 0; headerCopy[18] = 0; headerCopy[19] = 0
        val calcHeaderCrc = crc32(headerCopy)
        val headerCrcValid = calcHeaderCrc == storedHeaderCrc
        if (!headerCrcValid) warnings.add("GPT Header CRC32 غير مطابق.")

        val arrayOffset = if (entriesLba in 0..(Long.MAX_VALUE / sectorSize)) entriesLba * sectorSize else -1L
        val arrayBytesLen = numEntries * entrySize
        val entriesBytes = if (arrayOffset >= 0 && arrayOffset < totalSize && arrayBytesLen > 0) {
            reader.readAt(arrayOffset, arrayBytesLen)
        } else {
            ByteArray(0)
        }
        val arrayCrcValid = entriesBytes.size == arrayBytesLen && crc32(entriesBytes) == storedArrayCrc
        if (!arrayCrcValid) warnings.add("GPT Partition Array CRC32 غير مطابق أو مقطوع.")

        val parts = mutableListOf<PartitionEntry>()
        val eb = ByteBuffer.wrap(entriesBytes).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until (entriesBytes.size / entrySize)) {
            val base = i * entrySize
            val isZero = (0 until 16).all { entriesBytes[base + it].toInt() == 0 }
            if (isZero) continue
            val typeGuid = formatGuid(entriesBytes, base)
            val startLba = eb.getLong(base + 32)
            val endLba = eb.getLong(base + 40)
            if (startLba < 0 || endLba < startLba || endLba >= Long.MAX_VALUE / sectorSize) {
                warnings.add("GPT #${i + 1}: نطاق LBA غير صالح")
                continue
            }
            val count = (endLba - startLba) + 1L
            val byteOff = startLba * sectorSize
            val byteLen = count * sectorSize
            val nameBytes = entriesBytes.copyOfRange(base + 56, minOf(base + 128, base + entrySize))
            val name = String(nameBytes, Charsets.UTF_16LE).substringBefore('\u0000').trim()
            val warn = when {
                byteOff >= totalSize -> "يتجاوز نهاية الصورة"
                byteOff + byteLen > totalSize -> "يمتد بعد نهاية الصورة"
                else -> null
            }
            if (warn != null) warnings.add("GPT #${i + 1}: $warn")
            parts.add(
                PartitionEntry(
                    scheme = "GPT",
                    index = i + 1,
                    typeCode = typeGuid.take(8),
                    typeName = gptTypeName(typeGuid),
                    name = name,
                    startLba = startLba,
                    sectorCount = count,
                    byteOffset = byteOff,
                    byteLength = byteLen,
                    warning = warn
                )
            )
        }
        detectOverlaps(parts, warnings)

        val headerReport = GptHeaderReport(
            headerSize = headerSize,
            currentLba = currentLba,
            backupLba = backupLba,
            firstUsableLba = firstUsable,
            lastUsableLba = lastUsable,
            diskGuid = diskGuid,
            headerCrcValid = headerCrcValid,
            partitionArrayCrcValid = arrayCrcValid
        )
        return headerReport to parts
    }

    private fun parseBootSector(
        reader: EvidenceReader,
        partitionIndex: Int,
        volumeOffset: Long,
        volumeLength: Long
    ): FilesystemBootReport? {
        if (volumeOffset < 0 || volumeOffset >= reader.totalSize || volumeLength < 512L) return null
        LinuxSuperblockInspector.inspect(reader, partitionIndex, volumeOffset, volumeLength)?.let { return it }
        val boot = reader.readAt(volumeOffset, 512)
        if (boot.size < 512) return null
        val oem = String(boot, 3, 8, Charsets.US_ASCII)
        val bb = ByteBuffer.wrap(boot).order(ByteOrder.LITTLE_ENDIAN)

        // exFAT (offsets 11..53 are zero; geometry shifts live at offsets 108..109)
        if (oem == "EXFAT   ") {
            val bpsShift = boot[108].toInt() and 0xFF
            val spcShift = boot[109].toInt() and 0xFF
            if (bpsShift in 9..12 && spcShift in 0..(25 - bpsShift)) {
                val bps = 1 shl bpsShift
                val spc = 1 shl spcShift
                val volLenSectors = bb.getLong(72)
                val fatOffSectors = bb.getInt(80).toLong() and 0xFFFFFFFFL
                val heapOffSectors = bb.getInt(88).toLong() and 0xFFFFFFFFL
                val clusterCount = bb.getInt(92).toLong() and 0xFFFFFFFFL
                val rootCluster = bb.getInt(96).toLong() and 0xFFFFFFFFL
                val serial = bb.getInt(100)
                val warning = if (volLenSectors * bps > reader.totalSize) "طول وحدة exFAT يتجاوز حجم الصورة." else null
                return FilesystemBootReport(
                    partitionIndex = partitionIndex,
                    fsType = "exFAT",
                    volumeOffset = volumeOffset,
                    volumeLabel = "exFAT",
                    bytesPerSector = bps,
                    sectorsPerCluster = spc,
                    detail = "Serial: ${"%08X".format(Locale.US, serial)} • Clusters=$clusterCount • HeapSec=$heapOffSectors • FatSec=$fatOffSectors • Root=$rootCluster",
                    warning = warning
                )
            }
        }

        val bytesPerSector = bb.getShort(11).toInt() and 0xFFFF
        val sectorsPerCluster = boot[13].toInt() and 0xFF
        if (bytesPerSector !in setOf(512, 1024, 2048, 4096) || sectorsPerCluster == 0) return null

        // NTFS
        if (oem.startsWith("NTFS")) {
            val mftLcn = bb.getLong(48)
            val mftMirrLcn = bb.getLong(56)
            val serial = bb.getLong(72)
            val clusterSize = bytesPerSector.toLong() * sectorsPerCluster.toLong()
            val mftOff = volumeOffset + mftLcn * clusterSize
            val firstMft = if (mftOff >= 0 && mftOff + 4 <= reader.totalSize) {
                reader.readAt(mftOff, 4)
            } else ByteArray(0)
            val hasFileSig = firstMft.size == 4 && String(firstMft, Charsets.US_ASCII) == "FILE"
            return FilesystemBootReport(
                partitionIndex = partitionIndex,
                fsType = "NTFS",
                volumeOffset = volumeOffset,
                volumeLabel = "NTFS",
                bytesPerSector = bytesPerSector,
                sectorsPerCluster = sectorsPerCluster,
                detail = "Serial: ${"%016X".format(Locale.US, serial)} • MFT LCN=$mftLcn • Mirr=$mftMirrLcn • أول سجل MFT: ${if (hasFileSig) "FILE ✓" else "غير متاح"}",
                warning = if (!hasFileSig) "لم يُعثر على توقيع FILE عند موقع MFT المحسوب." else null
            )
        }

        // FAT32
        val fsTypeTag = String(boot, 82, 8, Charsets.US_ASCII).trim()
        val fatSize16 = bb.getShort(22).toInt() and 0xFFFF
        val fatSize32 = bb.getInt(36).toLong() and 0xFFFFFFFFL
        if (fsTypeTag.startsWith("FAT32") || (fatSize16 == 0 && fatSize32 > 0L)) {
            val reserved = bb.getShort(14).toInt() and 0xFFFF
            val fatCount = boot[16].toInt() and 0xFF
            val rootCluster = bb.getInt(44).toLong() and 0xFFFFFFFFL
            val label = String(boot, 71, 11, Charsets.US_ASCII).trim().ifEmpty { "NO NAME" }
            val warning = if (volumeLength < bytesPerSector * reserved.toLong()) "حجم القسم أصغر من القطاعات المحجوزة" else null
            return FilesystemBootReport(
                partitionIndex = partitionIndex,
                fsType = "FAT32",
                volumeOffset = volumeOffset,
                volumeLabel = label,
                bytesPerSector = bytesPerSector,
                sectorsPerCluster = sectorsPerCluster,
                detail = "Reserved=$reserved • FATs=$fatCount • FATSize=$fatSize32 • RootCluster=$rootCluster",
                warning = warning
            )
        }
        return null
    }

    private fun scanSignatures(reader: EvidenceReader, scanLimit: Long): List<SignatureHit> {
        val hits = mutableListOf<SignatureHit>()
        val maxPatternLen = KNOWN_SIGNATURES.maxOf { it.pattern.size }
        val overlap = maxPatternLen - 1
        var offset = 0L
        var carry = ByteArray(0)

        while (offset < scanLimit && hits.size < MAX_SIGNATURE_HITS) {
            val toRead = minOf(CHUNK_SIZE.toLong(), scanLimit - offset).toInt()
            val chunk = reader.readAt(offset, toRead)
            if (chunk.isEmpty()) break

            val window = if (carry.isNotEmpty()) carry + chunk else chunk
            val windowBase = offset - carry.size
            val scanEnd = window.size - overlap

            for (i in 0 until scanEnd.coerceAtLeast(0)) {
                if (hits.size >= MAX_SIGNATURE_HITS) break
                for (spec in KNOWN_SIGNATURES) {
                    if (i + spec.pattern.size <= window.size && matchesAt(window, i, spec.pattern)) {
                        val previewLen = minOf(8, window.size - i)
                        val hex = (0 until previewLen).joinToString(" ") {
                            "%02X".format(Locale.US, window[i + it].toInt() and 0xFF)
                        }
                        hits.add(SignatureHit(spec.name, windowBase + i, hex))
                        break
                    }
                }
            }

            carry = if (window.size >= overlap) window.copyOfRange(window.size - overlap, window.size) else window
            offset += chunk.size
        }
        return hits
    }

    private fun matchesAt(buf: ByteArray, index: Int, pat: ByteArray): Boolean {
        for (j in pat.indices) {
            if (buf[index + j] != pat[j]) return false
        }
        return true
    }

    private fun detectOverlaps(parts: List<PartitionEntry>, warnings: MutableList<String>) {
        val sorted = parts.sortedBy { it.byteOffset }
        for (i in 0 until sorted.lastIndex) {
            val a = sorted[i]
            val b = sorted[i + 1]
            if (a.byteOffset + a.byteLength > b.byteOffset) {
                warnings.add("تداخل أقسام بين #${a.index} و#${b.index}")
            }
        }
    }

    private fun crc32(bytes: ByteArray): Long {
        val crc = CRC32()
        crc.update(bytes)
        return crc.value
    }

    private fun formatGuid(data: ByteArray, off: Int): String {
        if (off + 16 > data.size) return "—"
        val bb = ByteBuffer.wrap(data, off, 16).order(ByteOrder.LITTLE_ENDIAN)
        val d1 = bb.int
        val d2 = bb.short
        val d3 = bb.short
        val tail = (8 until 16).joinToString("") { "%02x".format(Locale.US, data[off + it].toInt() and 0xFF) }
        return "%08x-%04x-%04x-%s-%s".format(
            Locale.US,
            d1,
            d2.toInt() and 0xFFFF,
            d3.toInt() and 0xFFFF,
            tail.substring(0, 4),
            tail.substring(4)
        )
    }

    private fun mbrTypeName(type: Int): String = when (type) {
        0x07 -> "NTFS / exFAT"
        0x0B, 0x0C -> "FAT32"
        0x05, 0x0F -> "Extended Partition"
        0x82 -> "Linux Swap"
        0x83 -> "Linux Native"
        0xEE -> "GPT Protective"
        0xEF -> "EFI System"
        else -> "غير مصنّف"
    }

    private fun gptTypeName(guid: String): String = when (guid.lowercase(Locale.US)) {
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" -> "EFI System"
        "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7" -> "Basic Data (NTFS/FAT)"
        "e3c9e316-0b5c-4db8-817d-f92df00215ae" -> "Microsoft Reserved"
        "0fc63daf-8483-4772-8e79-3d69d8477de4" -> "Linux Filesystem"
        else -> "قسم GPT"
    }
}
