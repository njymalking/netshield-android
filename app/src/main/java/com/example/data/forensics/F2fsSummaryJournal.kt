package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Classic 4 KiB checkpoint summary journal records. No replay or disk writes. */
internal object F2fsSummaryJournal {
    private const val JOURNAL_BYTES=507
    private const val JOURNAL_OFFSET=3584
    data class Nat(val version: Int,val ino: Long,val block: Long)
    data class Sit(val count: Int,val map: ByteArray)
    data class Result(val format: String,val nat: Map<Long,Nat>,val sit: Map<Long,Sit>)
    private fun view(raw: ByteArray)=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
    private fun ByteBuffer.u32(at: Int)=getInt(at).toLong() and 0xffffffffL
    private fun ByteBuffer.u16(at: Int)=getShort(at).toInt() and 65535
    fun read(header: ByteArray,maxNid: Long,mainSegments: Long,readRelative: (Long)->ByteArray): Result {
        require(header.size==4096)
        val h=view(header)
        val flags=h.u32(132)
        val total=h.u32(136)
        val start=h.u32(140)
        require(total in 3L..512L && start in 1L until total-1)
        val compact=flags and 4L!=0L
        val nodeSummaries=flags and 0x21L!=0L
        val dataEnd=total-1-(if(nodeSummaries) 3 else 0)
        require(dataEnd>start) { "Summary range outside checkpoint pack" }
        val (nat,sit)=if(compact) {
            require(dataEnd-start in 1L..3L)
            val raw=readRelative(start)
            require(raw.size==4096)
            raw.copyOfRange(0,JOURNAL_BYTES) to raw.copyOfRange(JOURNAL_BYTES,2*JOURNAL_BYTES)
        } else {
            require(dataEnd-start==3L) { "Invalid normal data summary count" }
            val hot=readRelative(start); val cold=readRelative(start+2)
            require(hot.size==4096 && cold.size==4096 && hot[4091]==0.toByte() && cold[4091]==0.toByte()) {
                "Invalid data summary footer"
            }
            hot.copyOfRange(JOURNAL_OFFSET,JOURNAL_OFFSET+JOURNAL_BYTES) to
                cold.copyOfRange(JOURNAL_OFFSET,JOURNAL_OFFSET+JOURNAL_BYTES)
        }
        val n=view(nat); val t=view(sit)
        val nc=n.u16(0); val sc=t.u16(0)
        require(nc<=38 && sc<=6) { "Summary journal entry count out of bounds" }
        val ns=linkedMapOf<Long,Nat>(); val ss=linkedMapOf<Long,Sit>()
        repeat(nc) { i ->
            val p=2+i*13
            val nid=n.u32(p)
            require(nid in 3 until maxNid && nid !in ns) { "Invalid or duplicate journal NID" }
            ns[nid]=Nat(nat[p+4].toInt() and 255,n.u32(p+5),n.u32(p+9))
        }
        repeat(sc) { i ->
            val p=2+i*78
            val segment=t.u32(p)
            require(segment<mainSegments && segment !in ss) { "Invalid or duplicate journal segment" }
            val count=t.u16(p+4) and 1023
            val map=sit.copyOfRange(p+6,p+70)
            require(count==map.sumOf { Integer.bitCount(it.toInt() and 255) }) { "SIT journal count mismatch" }
            ss[segment]=Sit(count,map)
        }
        return Result(if(compact) "COMPACT" else "NORMAL",ns,ss)
    }
}
