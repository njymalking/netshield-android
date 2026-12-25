package com.example.data.forensics

import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CancellationException
import org.json.JSONObject

/** Conservative reconstruction from a surviving, checksummed, dense inline extent map. */
object ExtDeletedRecovery {
    data class Selection(val partitionIndex: Int?, val offset: Long, val partitionBytes: Long,
        val imageSha256: String, val inode: ExtDeletedInodeInspector.Candidate)
    fun eligible(c: ExtDeletedInodeInspector.Candidate): Boolean =
        c.extentHeaderPresent && c.size?.let { it in 1L..ExtRegularFileMap.MAX_BYTES } == true

    fun acquire(root: File, source: ImageReadSource, selection: Selection, authorization: String,
                cancelled: () -> Boolean = { false }): ExternalAcquisitionArchive.Record {
        require(authorization.isNotBlank() && authorization.length<=512 && eligible(selection.inode))
        require(selection.imageSha256.matches(Regex("[0-9a-f]{64}")))
        val before=ImageFingerprint.sha256(source,cancelled)
        require(before.second==selection.imageSha256) { "Source image fingerprint mismatch" }
        val started=Instant.now().toString()
        val c=selection.inode
        val offset=selection.offset
        val geo=ExtSuperblockInspector.inspect(source,offset,selection.partitionBytes)
        require(geo.checksum=="VALID" && !geo.exceedsImage && geo.blockSize in 1024L..4096L) {
            "Recovery requires complete ext filesystem and valid metadata checksum"
        }
        val block=geo.blockSize
        val limit=minOf(selection.partitionBytes,source.length()-offset,geo.blocks*block)
        fun read(at: Long,n: Int): ByteBuffer {
            if(cancelled()) throw CancellationException()
            require(at>=0 && at<=limit && n.toLong()<=limit-at) { "Outside captured filesystem" }
            source.seek(offset+at)
            return ByteBuffer.wrap(ByteArray(n).also { source.readFully(it) }).order(ByteOrder.LITTLE_ENDIAN)
        }
        fun ByteBuffer.u32(at: Int)=getInt(at).toLong() and 0xffffffffL
        fun ByteBuffer.u16(at: Int)=getShort(at).toInt() and 65535
        val sb=read(1024,1024)
        val integrity=ExtMetadataIntegrity(sb.array())
        require(integrity.enabled && sb.u32(96) and 0x22c6L.inv()==0L && sb.u32(96) and 4L==0L &&
            sb.u32(100) and 0x200L==0L) { "Unsupported feature or dirty journal" }
        val first=sb.u32(20)
        val bpg=sb.u32(32)
        val ipg=sb.u32(40)
        require(first==(if(block==1024L) 1L else 0L) && bpg in 1..block*8 && ipg in 1..block*8)
        val groups=(geo.blocks-1-first)/bpg+1
        require(groups in 1..4096) { "Group verification limit exceeded" }
        val ds=if(geo.has64Bit) 64 else 32
        require(!geo.has64Bit || sb.u16(254)==64)
        val descriptorStart=(first+1)*block
        fun at(n: Long): Long {
            require(n>0 && n<geo.blocks)
            return n*block
        }
        val metadata=mutableListOf<LongRange>()
        val primaryEnd=first+1+(groups*ds+block-1)/block+sb.u16(206)
        metadata.add(0L until primaryEnd)
        val descriptors=(0L until groups).map { g ->
            val d=read(descriptorStart+g*ds,ds)
            require(integrity.group(g,d.array())) { "Group descriptor checksum mismatch" }
            fun ptr(field: Int)=((if(geo.has64Bit) d.u32(field+32) else 0L) shl 32) or d.u32(field)
            val bb=ptr(0); val ib=ptr(4); val table=ptr(8)
            at(bb); at(ib); at(table)
            val length=(ipg*geo.inodeSize+block-1)/block
            require(length<=geo.blocks-table)
            metadata.add(bb..bb); metadata.add(ib..ib); metadata.add(table until table+length)
            d
        }
        val rescanned=ExtDeletedInodeInspector.inspect(source,offset,selection.partitionBytes,
            startInode=c.inode,maxScan=1,cancelled=cancelled).candidates.single()
        require(rescanned==c) { "Deleted inode candidate changed" }
        val i=read(c.inodeByteOffset-offset,geo.inodeSize)
        require(integrity.inode(c.inode,i.array()))
        require(i.u32(32) and 0x10000804L==0L && i.u16(46)==0) { "Only unencrypted inline extent maps supported" }
        val size=requireNotNull(c.size)
        val mapped=ExtRegularFileMap.map(i,((size+block-1)/block).toInt(),geo.blocks) {
            error("External extent nodes are not supported for deleted recovery")
        }
        require(mapped.all { it.physical!=null && !it.zero }) { "Holes or unwritten extents prevent recovery" }
        val bitmapCache=mutableMapOf<Long,ByteArray>()
        val physical=mapped.map { requireNotNull(it.physical) }
        for(n in physical) {
            require(n>=first && metadata.none { n in it }) { "Extent references filesystem metadata" }
            val group=(n-first)/bpg
            val d=descriptors[group.toInt()]
            require(d.u16(18) and 2==0) { "Uninitialized block bitmap" }
            val bits=bitmapCache.getOrPut(group) {
                val ptr=((if(geo.has64Bit) d.u32(32) else 0L) shl 32) or d.u32(0)
                val raw=read(at(ptr),block.toInt()).array()
                require(integrity.bitmap(d.array(),raw,false,bpg)) { "Block bitmap checksum mismatch" }
                raw
            }
            require(ExtAllocationBitmap.bit(bits,(n-first)%bpg)==ExtAllocationBitmap.State.FREE) {
                "Mapped block is allocated; recovery refused"
            }
        }
        require(root.isDirectory || root.mkdirs())
        require(root.usableSpace>size+65536) { "Insufficient destination space" }
        val id=UUID.randomUUID().toString()
        val dir=File(root,id)
        check(dir.mkdir())
        try {
            val digest=MessageDigest.getInstance("SHA-256")
            var remaining=size
            FileOutputStream(File(dir,"evidence.bin")).use { out ->
                for(n in physical) {
                    val raw=read(at(n),block.toInt()).array()
                    val count=minOf(remaining,block).toInt()
                    out.write(raw,0,count); digest.update(raw,0,count); remaining-=count
                }
                check(remaining==0L); out.fd.sync()
            }
            val hash=digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
            check(ImageFingerprint.sha256(source,cancelled)==before) { "Image changed during recovery" }
            File(dir,"acquisition.json").writeText(JSONObject()
                .put("schema","netshield-ext-recovery/v1").put("method","EXT_IMAGE_DELETED_CANDIDATE")
                .put("originalName","inode-"+c.inode+".bin").put("source","inode:"+c.inode)
                .put("authorizationReference",authorization).put("initialState","Free inode and free mapped blocks")
                .put("imageSha256",before.second).put("partitionIndex",selection.partitionIndex ?: JSONObject.NULL)
                .put("partitionOffset",offset).put("partitionBytes",selection.partitionBytes)
                .put("inode",c.inode).put("inodeByteOffset",c.inodeByteOffset).put("generation",c.generation)
                .put("deletionEpoch",c.deletionEpoch).put("physicalBlocks",org.json.JSONArray(physical))
                .put("bytes",size).put("sha256",hash).put("startedAtUtc",started).put("endedAtUtc",Instant.now().toString())
                .put("limitation","Candidate reconstructed from currently free blocks; original name and pre-deletion hash unknown; prior reuse, overwrite or TRIM possible; CRC32C and readback do not prove original contents").toString(2))
            return ExternalAcquisitionArchive.verify(root,id,cancelled)
        } catch(e: Exception) {
            if(!dir.deleteRecursively()) e.addSuppressed(IllegalStateException("Recovery cleanup failed"))
            throw e
        }
    }
}
