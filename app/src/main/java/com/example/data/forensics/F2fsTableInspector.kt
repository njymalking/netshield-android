package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CancellationException

/** Checkpoint-selected base tables only; summary journals are not applied. */
object F2fsTableInspector {
    data class Node(val nid: Long,val ino: Long,val block: Long,val version: Int,
        val footerMatches: Boolean,val sitBit: Boolean?,val mode: Int?,val size: Long?,val links: Long?)
    data class Result(val status: String,val natEntriesScanned: Int=0,val sitEntriesScanned: Int=0,
        val nonzeroNatEntries: Int=0,val invalidNatEntries: Int=0,val sitCountMismatches: Int=0,
        val nodes: List<Node> = emptyList(),val warning: String)
    private fun view(raw: ByteArray)=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
    private fun ByteBuffer.u32(at: Int)=getInt(at).toLong() and 0xffffffffL
    private fun bit(raw: ByteArray,index: Long): Boolean {
        require(index>=0 && index/8<raw.size)
        return (raw[(index/8).toInt()].toInt() and (1 shl (7-(index%8).toInt())))!=0
    }
    fun inspect(source: ImageReadSource,offset: Long,bytes: Long,g: F2fsCheckpointInspector.Layout,
                cp: F2fsCheckpointInspector.Pack,cancelled: () -> Boolean={false}): Result {
        val limitation="Checkpoint-selected base tables only; NAT/SIT journals not applied; node footer and SIT agreement are hints, not current allocation or ownership proof"
        return try {
            require(offset>=0 && offset<=source.length() && bytes>=0)
            val limit=minOf(bytes,source.length()-offset)
            require(cp.status=="VALID_ENDPOINTS" && g.checkpointPayload==0L && requireNotNull(cp.flags) and 0x400L==0L) {
                "Only standard checkpoint bitmap layout without payload or large NAT bitmap is supported"
            }
            require(g.featureFlags and (0x2L or 0x4000L or 0x8000L or 0x10000L)==0L) { "Unsupported special device/layout feature" }
            fun read(block: Long): ByteArray {
                if(cancelled()) throw CancellationException()
                require(block>=0 && block<g.blockCount && block<limit/4096) { "Table or node block outside capture" }
                source.seek(offset+block*4096)
                return ByteArray(4096).also { source.readFully(it) }
            }
            val header=read(cp.startBlock); val h=view(header)
            require(h.u32(164)==4092L && F2fsCheckpointInspector.checkpointCrc(header,4092)==h.u32(4092))
            require(java.lang.Long.toUnsignedString(h.getLong(0))==cp.version)
            val sitLen=requireNotNull(cp.sitBitmapBytes); val natLen=requireNotNull(cp.natBitmapBytes)
            val sitBlocks=(g.nat-g.sit)/2; val natBlocks=(g.ssa-g.nat)/2
            require(sitBlocks>0 && natBlocks>0 && sitBlocks%512==0L && natBlocks%512==0L)
            require(sitLen==sitBlocks/8 && natLen==natBlocks/8 && sitLen+natLen<=4092-192)
            val sitMap=header.copyOfRange(192,192+sitLen.toInt())
            val natMap=header.copyOfRange(192+sitLen.toInt(),192+(sitLen+natLen).toInt())
            val sitPages=mutableMapOf<Long,ByteArray>()
            fun sitEntry(segment: Long): Pair<Int,ByteArray> {
                require(segment in 0 until g.mainSegments)
                val index=segment/55
                require(index in 0 until sitBlocks)
                val page=sitPages.getOrPut(index) { read(g.sit+index+(if(bit(sitMap,index)) sitBlocks else 0L)) }
                val at=(segment%55).toInt()*74
                return (view(page).getShort(at).toInt() and 1023) to page.copyOfRange(at+2,at+66)
            }
            val sitCount=minOf(256L,g.mainSegments).toInt()
            var mismatches=0
            repeat(sitCount) { segment ->
                val (count,map)=sitEntry(segment.toLong())
                if(count!=map.sumOf { Integer.bitCount(it.toInt() and 255) }) mismatches++
            }
            val nodes=mutableListOf<Node>()
            val seenBlocks=mutableSetOf<Long>()
            var scanned=0; var nonzero=0; var invalid=0
            for(index in 0 until minOf(8L,natBlocks)) {
                val page=read(g.nat+index*2-index%512+(if(bit(natMap,index)) 512 else 0))
                val b=view(page)
                repeat(455) { slot ->
                    val nid=index*455+slot
                    val at=slot*9
                    val ino=b.u32(at+1); val block=b.u32(at+5)
                    scanned++
                    if(block!=0L && nid>=3) {
                        nonzero++
                        if(ino==0L || ino>=natBlocks*455 || block<g.main || block>=g.main+g.mainSegments*512 || !seenBlocks.add(block)) invalid++
                        else if(nodes.size<128) {
                            val node=view(read(block))
                            val matches=node.u32(4072)==nid && node.u32(4076)==ino
                            val (count,map)=sitEntry((block-g.main)/512)
                            val sitBit=if(count==map.sumOf { Integer.bitCount(it.toInt() and 255) }) bit(map,(block-g.main)%512) else null
                            val isInode=matches && nid==ino
                            nodes.add(Node(nid,ino,block,page[at].toInt() and 255,matches,sitBit,
                                if(isInode) node.getShort(0).toInt() and 65535 else null,
                                if(isInode) node.getLong(16).takeIf { it>=0 } else null,
                                if(isInode) node.u32(12) else null))
                        }
                    }
                }
            }
            Result("BASE_TABLE_SAMPLE",scanned,sitCount,nonzero,invalid,mismatches,nodes,limitation)
        } catch(e: CancellationException) { throw e } catch(e: Exception) {
            Result("UNAVAILABLE",warning=(e.message ?: "Unreadable tables")+"; "+limitation)
        }
    }
}
