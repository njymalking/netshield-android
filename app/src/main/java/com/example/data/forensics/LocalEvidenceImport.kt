package com.example.data.forensics

import java.io.File
import java.io.InputStream
import java.time.Instant
import java.util.UUID
import org.json.JSONObject

/** Imports a user-selected, already accessible file, not a remote filesystem. */
object LocalEvidenceImport {
    fun acquire(root: File, name: String, state: String, policy: ExternalAcquisitionPolicy.Context,
                open: () -> InputStream, cancelled: () -> Boolean = { false }): ExternalAcquisitionArchive.Record {
        require(name.isNotBlank() && state.isNotBlank())
        require(ExternalAcquisitionPolicy.evaluate(ExternalAcquisitionPolicy.Operation.FILESYSTEM_READ, policy).allowed)
        require(root.isDirectory || root.mkdirs())
        val id = UUID.randomUUID().toString()
        val dir = File(root, id)
        check(dir.mkdir())
        try {
            val started = Instant.now().toString()
            val result = open().use { ExternalLogicalCopy.copy(policy, it, File(dir, "evidence.bin"),
                cancelled, operation = ExternalAcquisitionPolicy.Operation.FILESYSTEM_READ) }
            check(!cancelled())
            File(dir, "acquisition.json").writeText(JSONObject()
                .put("method", "LOCAL_DOCUMENT_IMPORT").put("originalName", name)
                .put("source", policy.sourceIdentifier).put("authorizationReference", policy.authorizationReference)
                .put("initialState", state).put("bytes", result.bytes).put("sha256", result.sha256)
                .put("startedAtUtc", started).put("endedAtUtc", Instant.now().toString())
                .put("limitation", "User-selected accessible file; destination readback only; no source immutability guarantee").toString(2))
            return ExternalAcquisitionArchive.verify(root, id)
        } catch (e: Throwable) {
            if (!dir.deleteRecursively()) e.addSuppressed(IllegalStateException("Import cleanup failed"))
            throw e
        }
    }
}
