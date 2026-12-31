package com.example.data.forensics

import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32

/** Bounded GPT header and entry-array validation; never writes to the image. */
object GptImageInspector {
    data class Header(val lba: Long, val alternateLba: Long, val firstUsable: Long,
        val lastUsable: Long, val entryLba: Long, val entryCount: Long, val entrySize: Long,
        val headerCrcValid: Boolean, val entriesCrcValid: Boolean?, val entriesCrc: Long)
    data class Partition(val index: Int, val firstLba: Long, val lastLba: Long, val name: String, val withinImage: Boolean)
    data class Result(val primary: Header?, val backup: Header?, val partitions: List<Partition> = emptyList(), val warnings: List<String> = emptyList())
    fun inspect(image: File, sectorSize: Int = 512): Result = withImageFile(image) { inspect(it, sectorSize) }
    fun inspect(image: ImageReadSource, sectorSize: Int = 512): Result {
        require(sectorSize == 512 || sectorSize == 4096)
        return image.let { f ->
            val sectors = f.length() / sectorSize
            fun crc(bytes: ByteArray) = CRC32().apply { update(bytes) }.value
            fun read(lba: Long): Header? {
                if (lba < 1 || lba >= sectors) return null
                val raw = ByteArray(sectorSize)
                f.seek(lba * sectorSize)
                f.readFully(raw)
                if (!raw.copyOfRange(0, 8).contentEquals("EFI PART".toByteArray(Charsets.US_ASCII))) return null
                val b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
                fun u32(i: Int) = b.getInt(i).toLong() and 0xffffffffL
                val size = u32(12)
                if (size !in 92L..sectorSize.toLong() || b.getLong(24) != lba) return null
                val alt = b.getLong(32)
                val first = b.getLong(40)
                val last = b.getLong(48)
                val entries = b.getLong(72)
                val count = u32(80)
                val stride = u32(84)
                if (alt <= 0 || alt == lba || first < 2 || last < first || entries < 2 ||
                    count == 0L || stride < 128 || stride % 128 != 0L) return null
                if (lba in first..last || alt in first..last) return null
                if (count <= 65536 && stride <= 4096) {
                    val arraySectors = (count * stride + sectorSize - 1) / sectorSize
                    if (entries > Long.MAX_VALUE - arraySectors) return null
                    val end = entries + arraySectors - 1
                    if (lba in entries..end || alt in entries..end ||
                        (entries <= last && end >= first)) return null
                }
                val expected = u32(16)
                val header = raw.copyOf(size.toInt())
                header.fill(0, 16, 20)
                val valid = crc(header) == expected
                val arrayValid = if (valid && entries < sectors && count <= 65536 && stride <= 4096 &&
                    count * stride <= 16L * 1024 * 1024 && count * stride <= f.length() - entries * sectorSize) {
                    val data = ByteArray((count * stride).toInt())
                    f.seek(entries * sectorSize)
                    f.readFully(data)
                    crc(data) == u32(88)
                } else null
                return Header(lba, alt, first, last, entries, count, stride, valid, arrayValid, u32(88))
            }
            val primary = read(1)
            val backup = if (primary?.headerCrcValid == true) read(primary.alternateLba)
                else if (f.length() % sectorSize == 0L && sectors > 2) read(sectors - 1) else null
            val warnings = mutableListOf<String>()
            if (primary != null && backup != null && primary.headerCrcValid && backup.headerCrcValid &&
                (primary.alternateLba != backup.lba || backup.alternateLba != primary.lba ||
                 primary.firstUsable != backup.firstUsable || primary.lastUsable != backup.lastUsable ||
                 primary.entryCount != backup.entryCount || primary.entrySize != backup.entrySize ||
                 primary.entriesCrc != backup.entriesCrc)) warnings.add("GPT headers disagree")
            val chosen = listOfNotNull(primary, backup).firstOrNull { it.headerCrcValid && it.entriesCrcValid == true }
            val partitions = if (chosen == null || warnings.isNotEmpty()) emptyList() else {
                val data = ByteArray((chosen.entryCount * chosen.entrySize).toInt())
                f.seek(chosen.entryLba * sectorSize)
                f.readFully(data)
                check(crc(data) == chosen.entriesCrc) { "GPT array changed during inspection" }
                val b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
                buildList {
                    for (i in 0 until chosen.entryCount.toInt()) {
                        val pos = i * chosen.entrySize.toInt()
                        if ((0 until 16).all { data[pos + it] == 0.toByte() }) continue
                        val first = b.getLong(pos + 32)
                        val last = b.getLong(pos + 40)
                        if (first < chosen.firstUsable || last < first || last > chosen.lastUsable) {
                            warnings.add("Invalid GPT partition bounds at entry ${i + 1}")
                            continue
                        }
                        val name = String(data, pos + 56, 72, Charsets.UTF_16LE).substringBefore('\u0000')
                        add(Partition(i + 1, first, last, name, last < sectors))
                    }
                }
            }
            val ordered = partitions.sortedBy { it.firstLba }
            if (ordered.zipWithNext().any { (a, b) -> a.lastLba >= b.firstLba }) warnings.add("Overlapping GPT partitions")
            Result(primary, backup, if (warnings.isEmpty()) partitions else emptyList(), warnings)
        }
    }
}
