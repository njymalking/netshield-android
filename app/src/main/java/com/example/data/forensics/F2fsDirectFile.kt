package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest

/** Conservative legacy direct-address regular files in closed data segments. */
internal object F2fsDirectFile {
    const val MAX_BYTES=1024L*1024
    data class Content(val bytes: Long,val blocks: List<Long>,val sha256: String)
    private fun view(raw: ByteArray)=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
    private fun ByteBuffer.u32(at: Int)=getInt(at).toLong() and 0xffffffffL
    fun inspect(raw: ByteArray,nid: Long,version: Int,nodeBlock: Long,
                g: F2fsCheckpointInspector.Layout,header: ByteArray,
                allocated: (Long)->Boolean,read: (Long)->ByteArray): Content {
        require(raw.size==4096 && header.size==4096)
        val n=view(raw); val h=view(header)
        val flags=h.u32(132)
        require(flags and 1L!=0L && flags and (1L or 4L or 0x40L or 0x80L or 0x100L).inv()==0L) { "Clean supported checkpoint required" }
        require(g.featureFlags and 0x800L.inv()==0L) { "Only legacy inode layout supported" }
        require(n.u32(4072)==nid && n.u32(4076)==nid && n.u32(4080) ushr 3==0L)
        require(nodeBlock>=g.main && nodeBlock<g.main+g.mainSegments*512 && allocated(nodeBlock)) { "Inode block not allocated" }
        require(n.getShort(0).toInt() and 0xf000==0x8000 && n.u32(12)>0)
        require(raw[2]==0.toByte() && raw[3]==0.toByte() && n.u32(76)==0L && n.u32(80)==0L) {
            "Inline, extra attributes, xattrs, compression or file advice unsupported"
        }
        val size=n.getLong(16)
        require(size in 1L..MAX_BYTES)
        require((0 until 5).all { n.u32(4052+it*4)==0L }) { "Indirect node pointers unsupported" }
        val count=((size+4095)/4096).toInt()
        require(n.getLong(24)==count.toLong()+1) { "Unexpected inode block accounting" }
        val blocks=(0 until count).map { n.u32(360+it*4) }
        require(blocks.distinct().size==count && nodeBlock !in blocks)
        require((count until 923).all { n.u32(360+it*4)==0L }) { "Additional address pointers unsupported" }
        val current=(0 until 8).flatMap { listOf(h.u32(36+it*4),h.u32(84+it*4)) }.toSet()
        val summaryCache=mutableMapOf<Long,ByteArray>()
        val digest=MessageDigest.getInstance("SHA-256")
        var remaining=size
        blocks.forEachIndexed { index,block ->
            require(block>=g.main && block<g.main+g.mainSegments*512 && allocated(block)) { "Data block not allocated in checkpoint" }
            val segment=(block-g.main)/512
            require(segment !in current && g.ssa+segment<g.main) { "Current segment or missing SSA summary" }
            val summary=summaryCache.getOrPut(segment) { read(g.ssa+segment) }
            val b=view(summary); val at=((block-g.main)%512).toInt()*7
            require(summary[4091]==0.toByte() && b.u32(at)==nid &&
                summary[at+4].toInt() and 255==version &&
                b.getShort(at+5).toInt() and 65535==index) { "SSA data ownership mismatch" }
            val data=read(block)
            val length=minOf(remaining,4096).toInt()
            digest.update(data,0,length); remaining-=length
        }
        check(remaining==0L)
        return Content(size,blocks,digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) })
    }
}
