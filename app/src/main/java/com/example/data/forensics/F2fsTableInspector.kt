package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CancellationException

/** Bounded checkpoint-selected base tables with supported summary journal overlays. */
object F2fsTableInspector {
    data class Node(val nid: Long,val ino: Long,val block: Long,val version: Int,
        val footerMatches: Boolean,val sitBit: Boolean?,val mode: Int?,val size: Long?,val links: Long?,
        val natSource: String = "BASE",val sitSource: String = "BASE",
        val directSha256: String? = null,val directBlocks: List<Long> = emptyList())
    data class Result(val status: String,val natEntriesScanned: Int=0,val sitEntriesScanned: Int=0,
        val nonzeroNatEntries: Int=0,val invalidNatEntries: Int=0,val sitCountMismatches: Int=0,
        val nodes: List<Node> = emptyList(),val warning: String,
        val journalFormat: String = "UNAVAILABLE",val natJournalEntries: Int = 0,val sitJournalEntries: Int = 0)
    private fun view(raw: ByteArray)=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
    private fun ByteBuffer.u32(at: Int)=getInt(at).toLong() and 0xffffffffL
    private fun bit(raw: ByteArray,index: Long): Boolean {
        require(index>=0 && index/8<raw.size)
        return (raw[(index/8).toInt()].toInt() and (1 shl (7-(index%8).toInt())))!=0
    }
    fun inspect(source: ImageReadSource,offset: Long,bytes: Long,g: F2fsCheckpointInspector.Layout,
                cp: F2fsCheckpointInspector.Pack,cancelled: () -> Boolean={false}): Result {
        val limitation="Bounded checkpoint sample; no roll-forward replay, journal authentication or node ownership proof"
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
            val journalAttempt=try {
                kotlin.Result.success(F2fsSummaryJournal.read(header,natBlocks*455,g.mainSegments) { read(cp.startBlock+it) })
            } catch(e: CancellationException) { throw e } catch(e: Exception) { kotlin.Result.failure(e) }
            val journal=journalAttempt.getOrNull()
            val journalWarning=journalAttempt.exceptionOrNull()?.message
            val sitPages=mutableMapOf<Long,ByteArray>()
            fun sitEntry(segment: Long): Pair<Int,ByteArray> {
                require(segment in 0 until g.mainSegments)
                journal?.sit?.get(segment)?.let { return it.count to it.map }
                val index=segment/55
                require(index in 0 until sitBlocks)
                val page=sitPages.getOrPut(index) { read(g.sit+index+(if(bit(sitMap,index)) sitBlocks else 0L)) }
                val at=(segment%55).toInt()*74
                return (view(page).getShort(at).toInt() and 1023) to page.copyOfRange(at+2,at+66)
            }
            val segments=(0 until minOf(256L,g.mainSegments)).toSet()+journal?.sit.orEmpty().keys
            val sitCount=segments.size
            var mismatches=0
            for(segment in segments) {
                val (count,map)=sitEntry(segment)
                if(count!=map.sumOf { Integer.bitCount(it.toInt() and 255) }) mismatches++
            }
            val nodes=mutableListOf<Node>()
            val seenBlocks=mutableSetOf<Long>()
            var scanned=0; var nonzero=0; var invalid=0
            var hashBudget=16L*1024*1024
            fun allocated(block: Long): Boolean {
                val (count,map)=sitEntry((block-g.main)/512)
                return count==map.sumOf { Integer.bitCount(it.toInt() and 255) } && bit(map,(block-g.main)%512)
            }
            fun inspectNode(nid: Long,ino: Long,block: Long,version: Int,fromJournal: Boolean) {
                scanned++
                if(cancelled()) throw CancellationException()
                if(block==0L || nid<3) return
                nonzero++
                if(ino==0L || ino>=natBlocks*455 || block<g.main || block>=g.main+g.mainSegments*512 || !seenBlocks.add(block)) {
                    invalid++; return
                }
                if(nodes.size>=128) return
                val rawNode=read(block)
                val node=view(rawNode)
                val matches=node.u32(4072)==nid && node.u32(4076)==ino
                val segment=(block-g.main)/512
                val (count,map)=sitEntry(segment)
                val sitBit=if(count==map.sumOf { Integer.bitCount(it.toInt() and 255) }) bit(map,(block-g.main)%512) else null
                val isInode=matches && nid==ino
                val direct=if(journal!=null && isInode && sitBit==true && g.blockCount<=limit/4096 &&
                    node.getLong(16) in 1L..minOf(F2fsDirectFile.MAX_BYTES,hashBudget)) {
                    try {
                        F2fsDirectFile.inspect(rawNode,nid,version,block,g,header,::allocated,::read).also { hashBudget-=it.bytes }
                    } catch(e: CancellationException) { throw e } catch(_: Exception) { null }
                } else null
                nodes.add(Node(nid,ino,block,version,matches,sitBit,
                    if(isInode) node.getShort(0).toInt() and 65535 else null,
                    if(isInode) node.getLong(16).takeIf { it>=0 } else null,
                    if(isInode) node.u32(12) else null,
                    if(fromJournal) "JOURNAL" else "BASE",
                    if(journal?.sit?.containsKey(segment)==true) "JOURNAL" else "BASE",
                    direct?.sha256,direct?.blocks ?: emptyList()))
            }
            val pageCount=minOf(8L,natBlocks)
            for(index in 0 until pageCount) {
                val page=read(g.nat+index*2-index%512+(if(bit(natMap,index)) 512 else 0))
                val b=view(page)
                repeat(455) { slot ->
                    val nid=index*455+slot
                    val at=slot*9
                    val updated=journal?.nat?.get(nid)
                    inspectNode(nid,updated?.ino ?: b.u32(at+1),updated?.block ?: b.u32(at+5),
                        updated?.version ?: (page[at].toInt() and 255),updated!=null)
                }
            }
            journal?.nat?.filterKeys { it>=pageCount*455 }?.forEach { (nid,n) ->
                inspectNode(nid,n.ino,n.block,n.version,true)
            }
            Result(if(journal==null) "BASE_TABLE_SAMPLE" else "CHECKPOINT_JOURNAL_SAMPLE",
                scanned,sitCount,nonzero,invalid,mismatches,nodes,
                if(journal==null) "Journals not applied: "+(journalWarning ?: "unavailable")+"; "+limitation
                else limitation,journal?.format ?: "UNAVAILABLE",journal?.nat?.size ?: 0,journal?.sit?.size ?: 0)

        } catch(e: CancellationException) { throw e } catch(e: Exception) {
            Result("UNAVAILABLE",warning=(e.message ?: "Unreadable tables")+"; "+limitation)
        }
    }
}
