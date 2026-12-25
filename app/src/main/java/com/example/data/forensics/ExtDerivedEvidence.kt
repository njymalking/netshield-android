package com.example.data.forensics

import java.io.File
import java.time.Instant
import java.util.UUID
import org.json.JSONObject

/** Private acquisition archive for a derived file, compatible with the independent ZIP verifier. */
object ExtDerivedEvidence {
    data class Candidate(val partitionIndex: Int?, val offset: Long, val partitionBytes: Long,
        val imageSha256: String, val entry: ExtRootDirectoryInspector.Entry)
    fun eligible(entry: ExtRootDirectoryInspector.Entry): Boolean =
        entry.type == 1 && entry.size?.let { it in 1L..ExtRegularFileMap.MAX_BYTES } == true &&
            entry.sha256?.matches(Regex("[0-9a-f]{64}")) == true && entry.warning == null &&
            entry.inodeAllocation == "ALLOCATED" && entry.dataAllocation in setOf("ALLOCATED","NO_PHYSICAL_BLOCKS")

    fun acquire(root: File, source: ImageReadSource, candidate: Candidate, authorization: String,
                cancelled: () -> Boolean = { false }): ExternalAcquisitionArchive.Record {
        require(authorization.isNotBlank() && authorization.length <= 512 && eligible(candidate.entry))
        require(root.isDirectory || root.mkdirs())
        val id = UUID.randomUUID().toString()
        val dir = File(root,id)
        check(dir.mkdir())
        try {
            val started = Instant.now().toString()
            val receipt = ExtVerifiedExtraction.extract(source,candidate.offset,candidate.partitionBytes,
                candidate.imageSha256,candidate.entry,File(dir,"evidence.bin"),cancelled)
            if (cancelled()) throw java.util.concurrent.CancellationException()
            File(dir,"acquisition.json").writeText(JSONObject()
                .put("schema","netshield-ext-derived/v1")
                .put("method","EXT_IMAGE_DERIVED_FILE")
                .put("originalName",candidate.entry.name)
                .put("source",receipt.path)
                .put("authorizationReference",authorization)
                .put("initialState","Previously inventoried read-only image")
                .put("imageSha256",receipt.imageSha256)
                .put("partitionIndex",candidate.partitionIndex ?: JSONObject.NULL)
                .put("partitionOffset",candidate.offset)
                .put("partitionBytes",candidate.partitionBytes)
                .put("inode",receipt.inode)
                .put("path",receipt.path)
                .put("inodeAllocation",candidate.entry.inodeAllocation)
                .put("dataAllocation",candidate.entry.dataAllocation)
                .put("holeBlocks",candidate.entry.holeBlocks).put("unwrittenBlocks",candidate.entry.unwrittenBlocks)
                .put("bytes",receipt.bytes).put("sha256",receipt.sha256)
                .put("startedAtUtc",started).put("endedAtUtc",Instant.now().toString())
                .put("limitation","Derived regular file; holes and unwritten extents represented as logical zero bytes; allocation hints without metadata checksum validation; unsigned archive; not deleted recovery").toString(2))
            return ExternalAcquisitionArchive.verify(root,id,cancelled)
        } catch (e: Exception) {
            if (!dir.deleteRecursively()) e.addSuppressed(IllegalStateException("Derived evidence cleanup failed"))
            throw e
        }
    }
}
