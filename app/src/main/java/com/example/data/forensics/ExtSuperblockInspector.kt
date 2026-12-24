package com.example.data.forensics

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Preliminary ext superblock inspection; not a filesystem consistency check. */
object ExtSuperblockInspector {
    data class Result(val blockSize: Long, val inodeSize: Int, val blocks: Long,
        val extents: Boolean, val has64Bit: Boolean, val exceedsImage: Boolean)
    fun inspect(image: File, offset: Long = 0, partitionBytes: Long = Long.MAX_VALUE): Result = withImageFile(image) { inspect(it, offset, partitionBytes) }
    fun inspect(image: ImageReadSource, offset: Long = 0, partitionBytes: Long = Long.MAX_VALUE): Result {
        require(offset >= 0 && partitionBytes >= 0)
        return image.let { file ->
            require(offset <= file.length() && minOf(file.length() - offset, partitionBytes) >= 2048) { "Truncated superblock" }
            file.seek(offset + 1024)
            val raw = ByteArray(1024)
            file.readFully(raw)
            val b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
            fun u32(i: Int) = b.getInt(i).toLong() and 0xffffffffL
            fun u16(i: Int) = b.getShort(i).toInt() and 0xffff
            require(u16(56) == 0xef53) { "Invalid ext magic" }
            val log = u32(24)
            require(log <= 6) { "Invalid block size" }
            val blockSize = 1024L shl log.toInt()
            val revision = u32(76)
            val inodeSize = if (revision == 0L) 128 else u16(88)
            require(inodeSize >= 128 && inodeSize.toLong() <= blockSize && inodeSize and (inodeSize - 1) == 0)
            val incompat = u32(96)
            val wide = incompat and 0x80L != 0L
            val high = if (wide) u32(336) else 0L
            require(high <= 0x7fffffffL) { "Unsupported block count" }
            val blocks = (high shl 32) or u32(4)
            require(blocks > 0 && u32(32) > 0 && u32(40) > 0)
            Result(blockSize, inodeSize, blocks, incompat and 0x40L != 0L, wide,
                blocks > minOf(file.length() - offset, partitionBytes) / blockSize)
        }
    }
}
