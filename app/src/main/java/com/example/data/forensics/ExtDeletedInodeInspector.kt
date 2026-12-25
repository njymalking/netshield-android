package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CancellationException

/** Independent bounded scan for stale regular-file inode metadata. Never reads file payload. */
object ExtDeletedInodeInspector {
    data class Candidate(val inode: Long, val inodeByteOffset: Long, val size: Long?,
        val deletionEpoch: Long, val modifiedEpoch: Long, val mode: Int,
        val extentHeaderPresent: Boolean, val generation: Long)
    data class Result(val candidates: List<Candidate>, val scanned: Int, val free: Int,
        val unavailable: Int, val firstInode: Long, val nextInode: Long?,
        val limitation: String)
    fun inspect(source: ImageReadSource, offset: Long, bytes: Long,
                startInode: Long = 1, maxScan: Int = 4096, cancelled: () -> Boolean = { false }): Result {
        require(startInode >= 1 && maxScan in 1..4096)
        val geo=ExtSuperblockInspector.inspect(source,offset,bytes)
        require(geo.checksum in setOf("VALID","NOT_PRESENT")) { "Superblock checksum invalid or unsupported" }
        val block=geo.blockSize
        require(block in 1024L..4096L)
        val limit=minOf(bytes,source.length()-offset,
            if (geo.blocks<=Long.MAX_VALUE/block) geo.blocks*block else Long.MAX_VALUE)
        fun read(at: Long, n: Int): ByteBuffer {
            if(cancelled()) throw CancellationException()
            require(at>=0 && at<=limit && n.toLong()<=limit-at) { "Metadata outside capture" }
            source.seek(offset+at)
            return ByteBuffer.wrap(ByteArray(n).also { source.readFully(it) }).order(ByteOrder.LITTLE_ENDIAN)
        }
        fun ByteBuffer.u32(at: Int)=getInt(at).toLong() and 0xffffffffL
        fun ByteBuffer.u16(at: Int)=getShort(at).toInt() and 65535
        val sb=read(1024,1024)
        val integrity=ExtMetadataIntegrity(sb.array())
        val incompat=sb.u32(96)
        require(incompat and 0x22c6L.inv()==0L && incompat and 4L==0L) { "Unsupported features or journal recovery required" }
        val perGroup=sb.u32(40)
        val blocksPerGroup=sb.u32(32)
        val firstData=sb.u32(20)
        val total=sb.u32(0)
        require(perGroup in 1..block*8 && blocksPerGroup in 1..block*8 && firstData<geo.blocks)
        val first=maxOf(startInode,11L,sb.u32(84))
        val descriptorSize=if(geo.has64Bit) 64 else 32
        require(!geo.has64Bit || sb.u16(254)==64)
        val descriptorStart=if(block==1024L) 2048L else block
        fun blockOffset(n: Long): Long {
            require(n>0 && n<geo.blocks && n<=Long.MAX_VALUE/block)
            return n*block
        }
        var lastGroup=-1L
        var bitmap: ByteArray?=null
        var table: Long?=null
        fun loadGroup(group: Long) {
            lastGroup=group
            bitmap=null; table=null
            try {
                require(group<=(geo.blocks-1-firstData)/blocksPerGroup)
                val d=read(descriptorStart+group*descriptorSize,descriptorSize)
                require(integrity.group(group,d.array()))
                require(d.u16(18) and 1==0)
                fun pointer(field: Int): Long = ((if(geo.has64Bit) d.u32(field+32) else 0L) shl 32) or d.u32(field)
                val t=blockOffset(pointer(8))
                val map=read(blockOffset(pointer(4)),block.toInt()).array()
                require(integrity.bitmap(d.array(),map,true,perGroup))
                table=t; bitmap=map
            } catch(e: CancellationException) { throw e } catch(_: Exception) { }
        }
        val candidates=mutableListOf<Candidate>()
        var scanned=0; var free=0; var unavailable=0
        var n=first
        while(n<=total && scanned<maxScan && candidates.size<128) {
            if(cancelled()) throw CancellationException()
            val group=(n-1)/perGroup
            val index=(n-1)%perGroup
            if(group!=lastGroup) loadGroup(group)
            scanned++
            val bits=bitmap
            val base=table
            if(bits==null || base==null) unavailable++
            else if(ExtAllocationBitmap.bit(bits,index)==ExtAllocationBitmap.State.FREE) {
                free++
                try {
                    val relative=index*geo.inodeSize
                    require(base<=Long.MAX_VALUE-relative)
                    val at=base+relative
                    val i=read(at,geo.inodeSize)
                    val mode=i.u16(0)
                    val deletion=i.u32(20)
                    if(mode and 0xf000==0x8000 && i.u16(26)==0 && deletion>0) {
                        require(integrity.inode(n,i.array())) { "Stale inode checksum mismatch" }
                        val high=i.u32(108)
                        val size=if(high<=0x7fffffffL) (high shl 32) or i.u32(4) else null
                        candidates.add(Candidate(n,offset+at,size,deletion,i.u32(16),mode,
                            i.u32(32) and 0x80000L!=0L && i.u16(40)==0xf30a,i.u32(100)))
                    }
                } catch(e: CancellationException) { throw e } catch(_: Exception) { unavailable++ }
            }
            n++
        }
        return Result(candidates,scanned,free,unavailable,first,if(n<=total) n else null,
            "Unverified allocation and inode metadata hints; no names, payload reads or recovery; only free regular inodes with zero links and nonzero raw deletion field; metadata CRC32C checks enabled=${integrity.enabled}; absent checksums not verified")
    }
}
