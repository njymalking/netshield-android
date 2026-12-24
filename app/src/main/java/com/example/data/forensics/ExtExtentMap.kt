package com.example.data.forensics
import java.nio.ByteBuffer

/** Inline extent leaf only. Reject holes, overlaps, unwritten extents and oversized directories. */
internal object ExtExtentMap {
    fun directoryBlocks(inode: ByteBuffer, count: Int, filesystemBlocks: Long): List<Long> {
        require(count in 1..128)
        fun u16(i: Int) = inode.getShort(i).toInt() and 65535
        fun u32(i: Int) = inode.getInt(i).toLong() and 0xffffffffL
        require(u16(40) == 0xf30a && u16(46) == 0)
        val entries = u16(42)
        require(entries in 1..4 && u16(44) in entries..4)
        val blocks = mutableListOf<Long>()
        repeat(entries) { index ->
            val p = 52 + index*12
            val length = u16(p+4)
            val start = (u16(p+6).toLong() shl 32) or u32(p+8)
            require(u32(p) == blocks.size.toLong())
            require(length in 1..32768 && length <= count-blocks.size)
            require(start > 0 && start < filesystemBlocks && length.toLong() <= filesystemBlocks-start)
            repeat(length) { blocks.add(start+it) }
        }
        require(blocks.size == count && blocks.toSet().size == count)
        return blocks
    }
}
