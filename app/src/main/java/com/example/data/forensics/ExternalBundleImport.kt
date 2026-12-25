package com.example.data.forensics

import java.io.File
import java.io.InputStream
import java.time.Instant
import java.util.UUID
import org.json.JSONObject

/** Retains the exact verified source ZIP rather than wrapping or rewriting it. */
object ExternalBundleImport {
    fun acquire(root: File,name: String,state: String,policy: ExternalAcquisitionPolicy.Context,
                trustedSha256: String?,open: ()->InputStream,cancelled: ()->Boolean={false}): ExternalAcquisitionArchive.Record {
        require(name.isNotBlank() && name.length<=4096 && state.isNotBlank() && state.length<=4096)
        require(policy.authorizationReference.length<=512)
        require(ExternalAcquisitionPolicy.evaluate(ExternalAcquisitionPolicy.Operation.FILESYSTEM_READ,policy).allowed)
        require(requireNotNull(policy.expectedBytes) in 1L..ExternalBundleVerifier.MAX_BYTES)
        require(root.isDirectory || root.mkdirs())
        val id=UUID.randomUUID().toString()
        val dir=File(root,id)
        check(dir.mkdir())
        try {
            val started=Instant.now().toString()
            val zip=File(dir,"evidence.bin")
            val copy=open().use { ExternalLogicalCopy.copy(policy,it,zip,cancelled,
                operation=ExternalAcquisitionPolicy.Operation.FILESYSTEM_READ) }
            val inner=ExternalBundleVerifier.verify(zip,trustedSha256,cancelled)
            File(dir,"acquisition.json").writeText(JSONObject()
                .put("schema","netshield-imported-bundle/v1").put("method","VERIFIED_EXTERNAL_BUNDLE")
                .put("originalName",name).put("source",policy.sourceIdentifier)
                .put("authorizationReference",policy.authorizationReference).put("initialState",state)
                .put("bytes",copy.bytes).put("sha256",copy.sha256)
                .put("innerBytes",inner.bytes).put("innerSha256",inner.sha256)
                .put("innerMetadataSha256",inner.metadataSha256).put("innerMethod",inner.method)
                .put("trustedInnerSha256",trustedSha256 ?: JSONObject.NULL)
                .put("startedAtUtc",started).put("endedAtUtc",Instant.now().toString())
                .put("limitation","Exact original ZIP retained; internal consistency and optional externally supplied payload digest; no authenticity assertion").toString(2))
            return ExternalAcquisitionArchive.verify(root,id,cancelled)
        } catch(e: Throwable) {
            if(!dir.deleteRecursively()) e.addSuppressed(IllegalStateException("Bundle import cleanup failed"))
            throw e
        }
    }
}
