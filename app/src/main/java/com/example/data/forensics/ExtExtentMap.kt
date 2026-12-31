package com.example.data.forensics
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Bounded extent tree traversal for dense directory data. */
internal object ExtExtentMap {
    fun directoryBlocks(inode: ByteBuffer, count: Int, filesystemBlocks: Long,
                        readNode: ((Long) -> ByteArray)? = null): List<Long> {
        require(count in 1..128)
        val blocks = mutableListOf<Long>()
        val nodes = mutableSetOf<Long>()
        fun walk(b: ByteBuffer, base: Int, capacity: Int, depth: Int) {
            fun u16(i: Int) = b.getShort(base+i).toInt() and 65535
            fun u32(i: Int) = b.getInt(base+i).toLong() and 0xffffffffL
            require(depth in 0..5 && capacity >= 12)
            require(u16(0) == 0xf30a && u16(6) == depth)
            val entries = u16(2)
            require(entries > 0 && u16(4) in entries..((capacity-12)/12))
            repeat(entries) { index ->
                val p = 12 + index*12
                require(u32(p) == blocks.size.toLong())
                if (depth == 0) {
                    val length = u16(p+4)
                    val start = (u16(p+6).toLong() shl 32) or u32(p+8)
                    require(length in 1..32768 && length <= count-blocks.size)
                    require(start > 0 && start < filesystemBlocks && length.toLong() <= filesystemBlocks-start)
                    repeat(length) { blocks.add(start+it) }
                } else {
                    val child = (u16(p+8).toLong() shl 32) or u32(p+4)
                    require(child > 0 && child < filesystemBlocks && nodes.size < 128 && nodes.add(child))
                    val raw = requireNotNull(readNode)(child)
                    require(raw.size in 1024..4096)
                    walk(ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN),0,raw.size,depth-1)
                }
            }
        }
        walk(inode,40,60,inode.getShort(46).toInt() and 65535)
        require(blocks.size == count && blocks.toSet().size == count && blocks.none { it in nodes })
        return blocks
    }
}
