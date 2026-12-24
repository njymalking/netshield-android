package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Bounded inspection of a bounded ext root directory. No mounting or recovery. */
object ExtRootDirectoryInspector {
    data class Entry(val inode: Long, val name: String, val type: Int)
    data class Result(val entries: List<Entry>, val limitation: String)
    fun inspect(source: ImageReadSource, offset: Long, bytes: Long): Result {
        val geometry = ExtSuperblockInspector.inspect(source, offset, bytes)
        val limit = minOf(bytes, source.length() - offset)
        fun read(at: Long, size: Int): ByteBuffer {
            require(at >= 0 && at <= limit && size.toLong() <= limit - at) { "Directory metadata outside capture" }
            source.seek(offset + at)
            return ByteBuffer.wrap(ByteArray(size).also { source.readFully(it) }).order(ByteOrder.LITTLE_ENDIAN)
        }
        fun ByteBuffer.u32(at: Int) = getInt(at).toLong() and 0xffffffffL
        fun ByteBuffer.u16(at: Int) = getShort(at).toInt() and 65535
        val sb = read(1024, 1024)
        val incompat = sb.u32(96)
        // Only filetype, extents, 64-bit, flex_bg and journal recovery flags.
        require(incompat and 0x2c6L.inv() == 0L) { "Unsupported ext incompatible features" }
        require(incompat and 2L != 0L) { "Legacy directory format unsupported" }
        require(geometry.blockSize <= 4096 && sb.u32(40) >= 2)
        val block = geometry.blockSize
        fun blockOffset(n: Long): Long {
            require(n > 0 && n < geometry.blocks && n <= Long.MAX_VALUE / block)
            return n * block
        }
        val descriptor = read(if (block == 1024L) 2048 else block, if (geometry.has64Bit) 64 else 32)
        require(!geometry.has64Bit || sb.u16(254) == 64)
        val high = if (geometry.has64Bit) descriptor.u32(40) else 0L
        require(high <= 0x7fffffffL)
        val table = blockOffset((high shl 32) or descriptor.u32(8))
        require(table <= Long.MAX_VALUE - geometry.inodeSize)
        val inode = read(table + geometry.inodeSize, geometry.inodeSize)
        require(inode.u16(0) and 0xf000 == 0x4000) { "Root inode is not a directory" }
        val flags = inode.u32(32)
        require(flags and 0x80000L != 0L && flags and 0x1000L == 0L) { "Only non-indexed extent directories supported" }
        val size = inode.u32(4)
        require(inode.u32(108) == 0L && size > 0 && size % block == 0L && size / block <= 128)
        val blocks = ExtExtentMap.directoryBlocks(inode, (size / block).toInt(), geometry.blocks) { n -> read(blockOffset(n), block.toInt()).array() }
        val entries = blocks.flatMap { n ->
            ExtDirectoryRecords.parse(read(blockOffset(n), block.toInt()).array(), sb.u32(0))
        }
        return Result(entries, "Unverified non-indexed directory records (up to 128 blocks); no metadata checksum, journal replay, recursive listing or deleted-file recovery")
    }
}
