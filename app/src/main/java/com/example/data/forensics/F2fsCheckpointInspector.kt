package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CancellationException

/** Read-only single-device, 4 KiB F2FS layout and checkpoint endpoint checks.
 * Not a mount, journal replay, NAT/SIT reconstruction or filesystem consistency check. */
object F2fsCheckpointInspector {
    data class Layout(val blockCount: Long, val segmentCount: Long, val checkpoint: Long,
        val sit: Long, val nat: Long, val ssa: Long, val main: Long, val mainSegments: Long,
        val rootInode: Long, val nodeInode: Long, val metaInode: Long, val uuid: String,
        val checkpointPayload: Long, val featureFlags: Long, val superChecksum: String)
    data class Pack(val index: Int, val startBlock: Long, val status: String,
        val version: String? = null, val totalBlocks: Long? = null, val flags: Long? = null,
        val userBlocks: Long? = null, val validBlocks: Long? = null,
        val freeSegments: Long? = null, val validNodes: Long? = null, val validInodes: Long? = null,
        val nextNid: Long? = null, val sitBitmapBytes: Long? = null, val natBitmapBytes: Long? = null,
        val warning: String? = null)
    data class Result(val primary: Layout?, val secondary: Layout?, val copiesAgree: Boolean?,
        val packs: List<Pack>, val selectedPack: Int?, val warnings: List<String>, val tables: F2fsTableInspector.Result? = null)
    private fun view(raw: ByteArray) = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
    private fun ByteBuffer.u32(i: Int)=getInt(i).toLong() and 0xffffffffL
    internal fun crc(raw: ByteArray, from: Int=0, until: Int=raw.size, seed: Long=0xf2f52010L): Long {
        require(from in 0..until && until<=raw.size)
        var value=seed.toInt()
        for(i in from until until) {
            value=value xor (raw[i].toInt() and 255)
            repeat(8) { value=(value ushr 1) xor (if(value and 1!=0) 0xedb88320.toInt() else 0) }
        }
        return value.toLong() and 0xffffffffL
    }
    internal fun checkpointCrc(raw: ByteArray, offset: Int): Long =
        crc(raw,offset+4,raw.size,crc(raw,0,offset))
    fun inspect(source: ImageReadSource, offset: Long=0, bytes: Long=Long.MAX_VALUE,
                cancelled: () -> Boolean={false}): Result {
        require(offset>=0 && offset<=source.length() && bytes>=0)
        val limit=minOf(bytes,source.length()-offset)
        val warnings=mutableListOf<String>()
        fun read(at: Long,n: Int): ByteArray {
            if(cancelled()) throw CancellationException()
            require(at>=0 && at<=limit && n.toLong()<=limit-at) { "Outside captured partition" }
            source.seek(offset+at)
            return ByteArray(n).also { source.readFully(it) }
        }
        fun layout(at: Long): Layout? = try {
            val raw=read(at,3072)
            val b=view(raw)
            require(b.u32(0)==0xf2f52010L && b.u32(8) in 9L..12L &&
                b.u32(8)+b.u32(12)==12L && b.u32(16)==12L && b.u32(20)==9L) { "Invalid F2FS geometry" }
            val blocks=b.getLong(36); val segments=b.u32(48)
            val counts=(0..4).map { b.u32(52+it*4) }
            val addresses=(0..4).map { b.u32(76+it*4) }
            val start=b.u32(72)
            require(blocks>0 && segments>0 && counts.all { it>0 } && counts.sum()==segments &&
                counts[0]==2L && counts[1]%2==0L && counts[2]%2==0L &&
                start==addresses[0] && start>=2L) { "Invalid segment layout" }
            for(i in 0..3) require(addresses[i]+counts[i]*512==addresses[i+1]) { "Noncontiguous metadata layout" }
            require(addresses[4]+counts[4]*512<=blocks) { "Main area exceeds filesystem" }
            val root=b.u32(96); val node=b.u32(100); val meta=b.u32(104)
            require(root>0 && node>0 && meta>0 && setOf(root,node,meta).size==3) { "Invalid reserved inode IDs" }
            val features=b.u32(2180)
            // Device array begins after encryption level and salt; nonempty first path
            // indicates an explicit device list, not supported by this reader.
            require((0 until 8).all { d -> raw.copyOfRange(2201+d*68,2201+d*68+64).all { it==0.toByte() } }) { "Explicit device layout unsupported" }
            val checksumOffset=b.u32(32)
            val checksum=if(features and 0x800L==0L) "NOT_PRESENT" else {
                require(checksumOffset==3068L && crc(raw,0,3068)==b.u32(3068)) { "Invalid superblock CRC" }
                "VALID"
            }
            val uuid=raw.copyOfRange(108,124).joinToString("") { "%02x".format(it.toInt() and 255) }
            Layout(blocks,segments,addresses[0],addresses[1],addresses[2],addresses[3],addresses[4],
                counts[4],root,node,meta,uuid,b.u32(1664),features,checksum)
        } catch(e: CancellationException) { throw e } catch(e: Exception) {
            warnings.add("Superblock at $at: "+(e.message ?: "unavailable")); null
        }
        val primary=layout(1024); val secondary=layout(5120)
        val agree=if(primary!=null && secondary!=null) primary==secondary else null
        if(agree==false) return Result(primary,secondary,false,emptyList(),null,warnings+"Superblock layouts disagree; checkpoint selection withheld")
        val g=primary ?: secondary ?: return Result(null,null,null,emptyList(),null,warnings)
        if(primary==null || secondary==null) warnings.add("Only one supported superblock copy")
        if(g.blockCount>limit/4096) warnings.add("Filesystem extends beyond capture")
        fun pack(index: Int): Pair<Pack,Long?> {
            val start=g.checkpoint+(index-1)*512L
            return try {
                fun header(block: Long): ByteBuffer {
                    val raw=read(block*4096,4096); val b=view(raw)
                    val crcAt=b.u32(164)
                    require(crcAt in 192L..4092L && checkpointCrc(raw,crcAt.toInt())==b.u32(crcAt.toInt())) { "Checkpoint CRC mismatch or unsupported layout" }
                    return b
                }
                val h=header(start); val total=h.u32(136); val sum=h.u32(140)
                require(total in 3L..512L && sum in 1L until total-1 && g.checkpointPayload<sum) { "Invalid checkpoint pack bounds" }
                val tail=header(start+total-1)
                val version=h.getLong(0)
                require(tail.getLong(0)==version) { "Checkpoint endpoint versions disagree" }
                require((132..164 step 4).all { tail.u32(it)==h.u32(it) } &&
                    tail.getLong(8)==h.getLong(8) && tail.getLong(16)==h.getLong(16)) { "Checkpoint endpoint metadata disagree" }
                require((24..128 step 4).all { tail.u32(it)==h.u32(it) }) { "Checkpoint endpoint segment state disagrees" }
                val users=h.getLong(8); val valid=h.getLong(16)
                val free=h.u32(32); val nodes=h.u32(144); val inodes=h.u32(148)
                require(users>0 && users<=g.mainSegments*512 && valid in 0..users &&
                    free<=g.mainSegments && inodes<=nodes && nodes<=valid) { "Invalid checkpoint counters" }
                val sitBytes=h.u32(156); val natBytes=h.u32(160)
                require(g.checkpointPayload in 0L..510L && sitBytes>0 && natBytes>0 &&
                    sitBytes==(g.nat-g.sit)/16 && natBytes==(g.ssa-g.nat)/16) { "Invalid version bitmap lengths" }
                val crcAt=h.u32(164)
                val flags=h.u32(132)
                if(flags and 0x400L==0L) {
                    if(g.checkpointPayload==0L) {
                        require(sitBytes+natBytes<=crcAt-192)
                        val end=192+(sitBytes+natBytes).toInt()
                        require(h.array().copyOfRange(192,end).contentEquals(tail.array().copyOfRange(192,end))) { "Checkpoint version maps disagree" }
                    }
                    else require(natBytes<=crcAt-192 && sitBytes<=g.checkpointPayload*4096)
                } else {
                    require(crcAt==192L && sitBytes+natBytes<=(1+g.checkpointPayload)*4096-196)
                }
                Pack(index,start,"VALID_ENDPOINTS",java.lang.Long.toUnsignedString(version),total,h.u32(132),
                    users,valid,free,nodes,inodes,h.u32(152),sitBytes,natBytes) to version
            } catch(e: CancellationException) { throw e } catch(e: Exception) {
                Pack(index,start,"UNAVAILABLE_OR_INVALID",warning=e.message ?: "Unreadable checkpoint") to null
            }
        }
        val a=pack(1); val b=pack(2)
        val av=a.second; val bv=b.second
        val selected=when {
            av==null && bv==null -> null
            av==null -> 2
            bv==null -> 1
            av==bv -> { warnings.add("Equal checkpoint versions; no unique selection"); null }
            av-bv==Long.MIN_VALUE -> { warnings.add("Ambiguous version distance"); null }
            av-bv>0 -> 1
            else -> 2
        }
        val active=listOf(a.first,b.first).firstOrNull { it.index==selected }
        active?.flags?.let { flags ->
            if(flags and 1L==0L) warnings.add("Selected checkpoint does not indicate clean unmount")
            if(flags and 0x18L!=0L) warnings.add("Selected checkpoint indicates error or fsck requirement")
            if(flags and 2L!=0L) warnings.add("Orphan inode flag present; orphan entries not interpreted")
            if(flags and 0x100L!=0L) warnings.add("Checkpoint trimmed flag present; not proof of data destruction")
        }
        warnings.add("Checkpoint endpoints and bounded table sample; not a full consistency check or authenticated metadata")
        val tables=active?.let { F2fsTableInspector.inspect(source,offset,limit,g,it,cancelled) }
        return Result(primary,secondary,agree,listOf(a.first,b.first),selected,warnings,tables)
    }
}
