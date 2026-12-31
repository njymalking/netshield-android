package com.example.data.forensics

import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CancellationException
import org.json.JSONObject
import org.json.JSONArray

object F2fsDerivedEvidence {
    data class Selection(val partitionIndex: Int?,val offset: Long,val partitionBytes: Long,
        val imageSha256: String,val checkpointVersion: String,val node: F2fsTableInspector.Node)
    fun eligible(n: F2fsTableInspector.Node): Boolean =
        n.footerMatches && n.sitBit==true && n.nid==n.ino && n.directSha256!=null &&
            n.size?.let { it in 1L..F2fsDirectFile.MAX_BYTES }==true && n.directBlocks.isNotEmpty()
    fun acquire(root: File,source: ImageReadSource,c: Selection,authorization: String,
                cancelled: ()->Boolean={false}): ExternalAcquisitionArchive.Record {
        require(eligible(c.node) && authorization.isNotBlank() && authorization.length<=512)
        val started=Instant.now().toString()
        val before=ImageFingerprint.sha256(source,cancelled)
        require(before.second==c.imageSha256) { "Source image fingerprint mismatch" }
        val checkpoint=F2fsCheckpointInspector.inspect(source,c.offset,c.partitionBytes,cancelled)
        require(checkpoint.copiesAgree==true && checkpoint.tables?.status=="CHECKPOINT_JOURNAL_SAMPLE")
        val pack=checkpoint.packs.single { it.index==checkpoint.selectedPack }
        require(pack.version==c.checkpointVersion)
        val n=requireNotNull(checkpoint.tables).nodes.single { it.nid==c.node.nid }
        require(n==c.node && eligible(n)) { "Candidate changed" }
        val size=requireNotNull(n.size)
        require(root.isDirectory || root.mkdirs())
        require(root.usableSpace>size+65536)
        val id=UUID.randomUUID().toString(); val dir=File(root,id); check(dir.mkdir())
        try {
            val digest=MessageDigest.getInstance("SHA-256")
            var remaining=size
            val limit=minOf(c.partitionBytes,source.length()-c.offset)
            FileOutputStream(File(dir,"evidence.bin")).use { out ->
                for(block in n.directBlocks) {
                    if(cancelled()) throw CancellationException()
                    require(block>=0 && block<limit/4096)
                    source.seek(c.offset+block*4096)
                    val raw=ByteArray(4096); source.readFully(raw)
                    val count=minOf(remaining,4096).toInt()
                    out.write(raw,0,count); digest.update(raw,0,count); remaining-=count
                }
                check(remaining==0L); out.fd.sync()
            }
            val hash=digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
            require(hash==n.directSha256)
            check(ImageFingerprint.sha256(source,cancelled)==before)
            File(dir,"acquisition.json").writeText(JSONObject()
                .put("schema","netshield-f2fs-derived/v1").put("method","F2FS_IMAGE_DIRECT_CANDIDATE")
                .put("originalName","f2fs-inode-"+n.nid+".bin").put("source","nid:"+n.nid)
                .put("authorizationReference",authorization).put("initialState","Clean selected checkpoint; bounded direct file")
                .put("imageSha256",before.second).put("partitionIndex",c.partitionIndex ?: JSONObject.NULL)
                .put("partitionOffset",c.offset).put("partitionBytes",c.partitionBytes)
                .put("checkpointVersion",c.checkpointVersion).put("nid",n.nid).put("nodeBlock",n.block)
                .put("nodeVersion",n.version).put("physicalBlocks",JSONArray(n.directBlocks))
                .put("bytes",size).put("sha256",hash).put("startedAtUtc",started).put("endedAtUtc",Instant.now().toString())
                .put("limitation","Checkpoint-derived candidate; NAT/SIT and closed-segment SSA cross-checks; original name, path and authenticity not established; no roll-forward replay or independently validated node/summary checksums").toString(2))
            return ExternalAcquisitionArchive.verify(root,id,cancelled)
        } catch(e: Exception) {
            if(!dir.deleteRecursively()) e.addSuppressed(IllegalStateException("F2FS cleanup failed"))
            throw e
        }
    }
}
