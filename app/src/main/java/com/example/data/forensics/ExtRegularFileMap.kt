package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Logical file map. Holes and unwritten extents read as zero, not stale disk bytes. */
internal object ExtRegularFileMap {
    const val MAX_BYTES = 8L * 1024 * 1024
    const val MAX_BLOCKS = 8192
    data class Block(val physical: Long?, val zero: Boolean)
    fun map(inode: ByteBuffer, count: Int, filesystemBlocks: Long,
            readNode: (Long) -> ByteArray): List<Block> {
        require(count in 1..MAX_BLOCKS)
        val blocks = MutableList(count) { Block(null,true) }
        val used = mutableSetOf<Long>()
        val nodes = mutableSetOf<Long>()
        var end = 0L
        fun walk(b: ByteBuffer, base: Int, capacity: Int, depth: Int, lower: Long, upper: Long) {
            fun u16(i: Int) = b.getShort(base+i).toInt() and 65535
            fun u32(i: Int) = b.getInt(base+i).toLong() and 0xffffffffL
            require(depth in 0..5 && capacity >= 12 && u16(0)==0xf30a && u16(6)==depth)
            val entries=u16(2)
            require(u16(4) in entries..((capacity-12)/12) && u16(4)>0)
            require(entries>0 || (depth==0 && base==40))
            var previous = -1L
            repeat(entries) { i ->
                val p=12+i*12
                val logical=u32(p)
                require(logical>=lower && logical<upper && logical>previous && logical<count)
                previous=logical
                if(depth==0) {
                    val encoded=u16(p+4)
                    val unwritten=encoded>32768
                    val length=if(unwritten) encoded-32768 else encoded
                    val physical=(u16(p+6).toLong() shl 32) or u32(p+8)
                    require(length>0 && logical>=end && logical+length<=upper && logical+length<=count)
                    require(physical>0 && physical<filesystemBlocks && length.toLong()<=filesystemBlocks-physical)
                    repeat(length) { j ->
                        require(used.add(physical+j))
                        blocks[logical.toInt()+j]=Block(physical+j,unwritten)
                    }
                    end=logical+length
                } else {
                    val child=(u16(p+8).toLong() shl 32) or u32(p+4)
                    require(child>0 && child<filesystemBlocks && nodes.size<256 && nodes.add(child))
                    val next=if(i+1<entries) u32(p+12) else upper
                    require(next>logical && next<=upper)
                    val raw=readNode(child)
                    require(raw.size in 1024..4096)
                    walk(ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN),0,raw.size,depth-1,logical,next)
                }
            }
        }
        walk(inode,40,60,inode.getShort(46).toInt() and 65535,0,count.toLong())
        require(used.none { it in nodes })
        return blocks
    }
}
