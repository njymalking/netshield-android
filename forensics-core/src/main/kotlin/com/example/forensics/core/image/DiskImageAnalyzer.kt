package com.example.forensics.core.image

import com.example.forensics.core.FileSignature
import java.nio.charset.Charset
import java.util.zip.CRC32

private const val GPT_SIGNATURE = "EFI PART"
private const val MBR_SIGNATURE_0 = 0x55
private const val MBR_SIGNATURE_1 = 0xaa

/** Partition metadata derived from a disk image. Offsets are byte offsets from image start. */
data class ImagePartition(
    val index: Int,
    val source: String,
    val type: String,
    val typeName: String,
    val startLba: Long,
    val endLba: Long,
    val startOffsetBytes: Long,
    val lengthBytes: Long,
    val label: String = "",
    val warnings: List<String> = emptyList()
)

data class ImageSignatureHit(
    val offsetBytes: Long,
    val format: String,
    val description: String
)

data class DiskImageAnalysis(
    val imageSizeBytes: Long,
    val sectorSizeBytes: Int,
    val partitionScheme: String,
    val partitions: List<ImagePartition>,
    val signatureHits: List<ImageSignatureHit>,
    val warnings: List<String>
)

/**
 * Read-only parser for common MBR and GPT partition tables, plus a bounded signature scan.
 * It does not mount filesystems, repair partition tables, or alter evidence bytes.
 */
object DiskImageAnalyzer {
    const val DEFAULT_SECTOR_SIZE = 512
    const val DEFAULT_SIGNATURE_SCAN_LIMIT = 16L * 1024 * 1024
    const val MAX_GPT_ENTRIES = 4096
    const val MAX_GPT_ENTRY_SIZE = 1024
    private const val GPT_MIN_HEADER_SIZE = 92

    fun analyze(
        source: RandomAccessEvidence,
        sectorSizeBytes: Int = DEFAULT_SECTOR_SIZE,
        signatureScanLimitBytes: Long = DEFAULT_SIGNATURE_SCAN_LIMIT
    ): DiskImageAnalysis {
        require(sectorSizeBytes == 512 || sectorSizeBytes == 4096) { "Sector size must be 512 or 4096 bytes" }
        require(signatureScanLimitBytes in 0L..(256L * 1024 * 1024)) { "Signature scan limit must be between 0 and 256 MiB" }

        val warnings = mutableListOf<String>()
        val partitions: List<ImagePartition>
        val scheme: String

        if (source.sizeBytes < 512) {
            scheme = "TOO_SMALL"
            partitions = emptyList()
            warnings += "Image is smaller than one 512-byte sector; no partition table can be parsed."
        } else {
            val mbr = source.readAt(0, 512)
            val hasMbrSignature = (mbr[510].toInt() and 0xff) == MBR_SIGNATURE_0 &&
                (mbr[511].toInt() and 0xff) == MBR_SIGNATURE_1
            if (!hasMbrSignature) {
                scheme = "UNRECOGNIZED"
                partitions = emptyList()
                warnings += "No valid MBR signature at byte offsets 510-511. The image may be a partition image, filesystem image, or unsupported layout."
                val leadingFormat = FileSignature.detect(source.readAt(0, minOf(16L, source.sizeBytes).toInt()))
                if (leadingFormat.format == "E01/EVF") {
                    warnings += "E01/EVF container signature detected; segment parsing and decompression are not implemented in this stage."
                }
            } else {
                val protectiveMbr = (0 until 4).any { entry -> u8(mbr, 446 + entry * 16 + 4) == 0xeeL }
                if (protectiveMbr) {
                    val gpt = parseGpt(source, sectorSizeBytes, warnings)
                    scheme = if (gpt.valid) "GPT" else "GPT_INVALID"
                    partitions = markOverlaps(gpt.partitions)
                } else {
                    scheme = "MBR"
                    partitions = markOverlaps(parseMbr(mbr, source.sizeBytes, sectorSizeBytes))
                }
            }
        }

        val hits = SignatureScanner.scan(source, signatureScanLimitBytes)
        if (source.sizeBytes % sectorSizeBytes != 0L) {
            warnings += "Image size is not an exact multiple of the selected sector size ($sectorSizeBytes bytes)."
        }
        return DiskImageAnalysis(
            imageSizeBytes = source.sizeBytes,
            sectorSizeBytes = sectorSizeBytes,
            partitionScheme = scheme,
            partitions = partitions,
            signatureHits = hits,
            warnings = warnings
        )
    }

    private data class GptResult(val valid: Boolean, val partitions: List<ImagePartition>)

    private fun parseMbr(
        mbr: ByteArray,
        imageSize: Long,
        sectorSize: Int
    ): List<ImagePartition> {
        val result = mutableListOf<ImagePartition>()
        val totalSectors = imageSize / sectorSize
        for (entryIndex in 0 until 4) {
            val base = 446 + entryIndex * 16
            val type = u8(mbr, base + 4).toInt()
            val startLba = u32(mbr, base + 8)
            val sectorCount = u32(mbr, base + 12)
            if (type == 0 || sectorCount == 0L) continue

            val entryWarnings = mutableListOf<String>()
            if (type == 0x05 || type == 0x0f || type == 0x85) {
                entryWarnings += "Extended partition container detected; EBR/logical-partition traversal is not implemented yet."
            }
            val endLba = runCatching { Math.addExact(startLba, sectorCount - 1L) }.getOrElse {
                entryWarnings += "Partition end-LBA overflowed."
                Long.MAX_VALUE
            }
            if (startLba == 0L) entryWarnings += "Non-empty partition begins at LBA 0; verify the source layout."
            if (endLba >= totalSectors) entryWarnings += "Partition extends beyond the image boundary."
            val startOffset = safeMultiply(startLba, sectorSize.toLong(), entryWarnings)
            val length = safeMultiply(sectorCount, sectorSize.toLong(), entryWarnings)
            result += ImagePartition(
                index = entryIndex + 1,
                source = "MBR",
                type = "%02X".format(type),
                typeName = mbrTypeName(type),
                startLba = startLba,
                endLba = endLba,
                startOffsetBytes = startOffset,
                lengthBytes = length,
                warnings = entryWarnings
            )
        }
        return result
    }

    private fun parseGpt(
        source: RandomAccessEvidence,
        sectorSize: Int,
        warnings: MutableList<String>
    ): GptResult {
        if (source.sizeBytes < sectorSize.toLong() * 2) {
            warnings += "Protective MBR detected, but the image is too small to contain a primary GPT header."
            return GptResult(false, emptyList())
        }
        val header = source.readAt(sectorSize.toLong(), sectorSize)
        if (header.size < GPT_MIN_HEADER_SIZE || String(header.copyOfRange(0, 8), Charsets.US_ASCII) != GPT_SIGNATURE) {
            warnings += "Protective MBR detected, but the GPT header signature was not found at LBA 1."
            return GptResult(false, emptyList())
        }

        val headerSize = u32(header, 12)
        if (headerSize !in GPT_MIN_HEADER_SIZE.toLong()..sectorSize.toLong()) {
            warnings += "GPT header size is outside the supported range."
            return GptResult(false, emptyList())
        }
        val currentLba = u64(header, 24)
        val backupLba = u64(header, 32)
        val firstUsableLba = u64(header, 40)
        val lastUsableLba = u64(header, 48)
        val entriesLba = u64(header, 72)
        val entryCount = u32(header, 80)
        val entrySize = u32(header, 84)
        val expectedEntriesCrc = u32(header, 88)
        val headerCrcExpected = u32(header, 16)

        val imageSectorCount = source.sizeBytes / sectorSize
        if (currentLba != 1L || backupLba < 1L || backupLba >= imageSectorCount ||
            firstUsableLba < 0L || lastUsableLba < firstUsableLba || lastUsableLba >= imageSectorCount ||
            entriesLba < 0L || entriesLba >= imageSectorCount || entryCount !in 1L..MAX_GPT_ENTRIES.toLong() ||
            entrySize !in 128L..MAX_GPT_ENTRY_SIZE.toLong() || entrySize % 8L != 0L) {
            warnings += "GPT header contains unsupported or inconsistent geometry values."
            return GptResult(false, emptyList())
        }

        val headerForCrc = header.copyOf(headerSize.toInt())
        for (i in 16..19) headerForCrc[i] = 0
        val headerCrcActual = crc32(headerForCrc)
        if (headerCrcActual != headerCrcExpected) {
            warnings += "GPT primary header CRC32 mismatch (stored=%08X, calculated=%08X).".format(headerCrcExpected, headerCrcActual)
        }

        val arrayBytes = runCatching { Math.multiplyExact(entryCount, entrySize) }.getOrElse {
            warnings += "GPT partition-entry array size overflowed."
            return GptResult(false, emptyList())
        }
        val arraySectors = (arrayBytes + sectorSize - 1L) / sectorSize
        val arrayEndExclusive = runCatching { Math.addExact(entriesLba, arraySectors) }.getOrElse {
            warnings += "GPT partition-entry array LBA range overflowed."
            return GptResult(false, emptyList())
        }
        if (entriesLba < 2L || arrayEndExclusive > firstUsableLba) {
            warnings += "GPT partition-entry array overlaps reserved header space or the usable partition range."
            return GptResult(false, emptyList())
        }
        if (backupLba != imageSectorCount - 1L) {
            warnings += "GPT backup header is not located in the final image sector; verify disk geometry."
        }
        val arrayOffset = safeMultiply(entriesLba, sectorSize.toLong(), warnings)
        if (arrayOffset < 0L || arrayOffset > source.sizeBytes || arrayBytes > source.sizeBytes - arrayOffset) {
            warnings += "GPT partition-entry array lies outside the image boundary."
            return GptResult(false, emptyList())
        }

        val arrayCrc = CRC32()
        var consumed = 0L
        while (consumed < arrayBytes) {
            val chunkLength = minOf(1024L * 1024, arrayBytes - consumed).toInt()
            val chunk = source.readAt(arrayOffset + consumed, chunkLength)
            if (chunk.size != chunkLength) {
                warnings += "GPT partition-entry array is truncated."
                return GptResult(false, emptyList())
            }
            arrayCrc.update(chunk)
            consumed += chunk.size
        }
        if (arrayCrc.value != expectedEntriesCrc) {
            warnings += "GPT partition-entry array CRC32 mismatch (stored=%08X, calculated=%08X).".format(expectedEntriesCrc, arrayCrc.value)
        }

        val partitions = mutableListOf<ImagePartition>()
        for (index in 0 until entryCount.toInt()) {
            val entryOffset = arrayOffset + index.toLong() * entrySize
            val entry = source.readAt(entryOffset, entrySize.toInt())
            if (entry.size != entrySize.toInt()) {
                warnings += "GPT entry ${index + 1} could not be read completely."
                continue
            }
            if (entry.take(16).all { it.toInt() == 0 }) continue
            val typeGuid = formatGuid(entry, 0)
            val uniqueGuid = formatGuid(entry, 16)
            val startLba = u64(entry, 32)
            val endLba = u64(entry, 40)
            val partitionWarnings = mutableListOf<String>()
            if (startLba < 0L || endLba < 0L) {
                warnings += "GPT entry ${index + 1} contains an LBA outside the supported 64-bit range."
                continue
            }
            if (startLba > endLba) partitionWarnings += "Partition start-LBA is greater than end-LBA."
            if (startLba < firstUsableLba || endLba > lastUsableLba) partitionWarnings += "Partition lies outside GPT usable-LBA range."
            val totalSectors = source.sizeBytes / sectorSize
            if (endLba >= totalSectors) partitionWarnings += "Partition extends beyond the image boundary."
            val sectorCount = if (endLba >= startLba) runCatching { Math.addExact(endLba - startLba, 1L) }.getOrNull() else null
            val startOffset = safeMultiply(startLba, sectorSize.toLong(), partitionWarnings)
            val length = sectorCount?.let { safeMultiply(it, sectorSize.toLong(), partitionWarnings) } ?: 0L
            partitions += ImagePartition(
                index = index + 1,
                source = "GPT",
                type = typeGuid,
                typeName = gptTypeName(typeGuid),
                startLba = startLba,
                endLba = endLba,
                startOffsetBytes = startOffset,
                lengthBytes = length,
                label = decodeGptName(entry),
                warnings = partitionWarnings + if (uniqueGuid.isEmpty()) listOf("Unique partition GUID is empty.") else emptyList()
            )
        }
        return GptResult(true, partitions)
    }

    private fun markOverlaps(partitions: List<ImagePartition>): List<ImagePartition> {
        if (partitions.size < 2) return partitions
        return partitions.mapIndexed { index, current ->
            val overlaps = current.startLba <= current.endLba && partitions.withIndex().any { (otherIndex, other) ->
                otherIndex != index && other.startLba <= other.endLba &&
                    current.startLba <= other.endLba && other.startLba <= current.endLba
            }
            if (overlaps) current.copy(warnings = current.warnings + "Partition range overlaps another parsed partition.") else current
        }
    }

    private fun safeMultiply(value: Long, factor: Long, warnings: MutableList<String>): Long {
        return runCatching { Math.multiplyExact(value, factor) }.getOrElse {
            warnings += "Byte offset calculation overflowed."
            -1L
        }
    }

    private fun mbrTypeName(type: Int): String = when (type) {
        0x01 -> "FAT12"
        0x04, 0x06, 0x0e -> "FAT16"
        0x07 -> "NTFS/exFAT/HPFS (type 07; filesystem needs validation)"
        0x0b, 0x0c -> "FAT32"
        0x05, 0x0f, 0x85 -> "Extended partition"
        0x82 -> "Linux swap"
        0x83 -> "Linux filesystem"
        0xee -> "GPT protective partition"
        else -> "Unknown MBR type"
    }

    private fun gptTypeName(guid: String): String = when (guid.lowercase()) {
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" -> "EFI System Partition"
        "21686148-6449-6e6f-744e-656564454649" -> "BIOS Boot Partition"
        "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7" -> "Microsoft Basic Data"
        "e3c9e316-0b5c-4db8-817d-f92df00215ae" -> "Microsoft Reserved"
        "0fc63daf-8483-4772-8e79-3d69d8477de4" -> "Linux filesystem"
        "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f" -> "Linux swap"
        else -> "Unknown GPT partition type"
    }

    private fun decodeGptName(entry: ByteArray): String {
        if (entry.size <= 56) return ""
        val nameBytes = entry.copyOfRange(56, minOf(entry.size, 128))
        val end = nameBytes.indices.step(2).firstOrNull { i -> nameBytes[i] == 0.toByte() && (i + 1 >= nameBytes.size || nameBytes[i + 1] == 0.toByte()) } ?: nameBytes.size
        return String(nameBytes.copyOfRange(0, end), Charset.forName("UTF-16LE")).trim()
    }

    private fun formatGuid(bytes: ByteArray, offset: Int): String {
        if (offset + 16 > bytes.size) return ""
        val d1 = u32(bytes, offset)
        val d2 = u16(bytes, offset + 4)
        val d3 = u16(bytes, offset + 6)
        val tail = (offset + 8 until offset + 16).map { "%02x".format(u8(bytes, it)) }
        return "%08x-%04x-%04x-%s%s-%s".format(d1, d2, d3, tail[0], tail[1], tail.drop(2).joinToString(""))
    }

    private fun crc32(bytes: ByteArray): Long = CRC32().apply { update(bytes) }.value
    private fun u8(bytes: ByteArray, offset: Int): Long = (bytes[offset].toInt() and 0xff).toLong()
    private fun u16(bytes: ByteArray, offset: Int): Long = u8(bytes, offset) or (u8(bytes, offset + 1) shl 8)
    private fun u32(bytes: ByteArray, offset: Int): Long = u16(bytes, offset) or (u16(bytes, offset + 2) shl 16)
    private fun u64(bytes: ByteArray, offset: Int): Long {
        val low = u32(bytes, offset)
        val high = u32(bytes, offset + 4)
        if (high >= 0x80000000L) return -1L
        return (high shl 32) or low
    }
}
