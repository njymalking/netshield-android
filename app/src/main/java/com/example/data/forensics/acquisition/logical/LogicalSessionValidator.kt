package com.example.data.forensics.acquisition.logical

import java.io.File
import java.io.IOException
import java.util.Locale

internal data class LogicalPayloadRecord(val storedName: String, val size: Long, val sha256: String)

/** Validates only the app's own generated payload layout; original names are metadata. */
internal object LogicalSessionValidator {
    fun validate(records: List<LogicalPayloadRecord>, declaredCount: Int, declaredBytes: Long,
                 complete: Boolean, skipped: Int) {
        require(declaredCount == records.size && declaredCount in 0..2000)
        require(skipped >= 0 && complete == (skipped == 0) && (!complete || declaredCount > 0))
        require(declaredBytes in 0L..(8L * 1024 * 1024 * 1024))
        val names = hashSetOf<String>()
        var total = 0L
        for (entry in records) {
            require(entry.storedName.matches(Regex("files/file-[0-9]{6}\\.bin")))
            require(names.add(entry.storedName))
            require(entry.size in 0L..(2L * 1024 * 1024 * 1024))
            require(entry.sha256.matches(Regex("[0-9a-fA-F]{64}")))
            total += entry.size
        }
        require(total == declaredBytes)
    }

    fun validateLayout(directory: File, records: List<LogicalPayloadRecord>) {
        val payload = File(directory, "files")
        require(payload.isDirectory && payload.canonicalFile == payload.absoluteFile)
        require(directory.list()?.toSet() == setOf("files", "manifest.json")) { "Unexpected session contents" }
        val expected = records.map { it.storedName.substringAfter('/') }.toSet()
        require(payload.list()?.toSet() == expected) { "Missing, extra or partial payload" }
        for (r in records) {
            val file = File(directory, r.storedName)
            require(file.isFile && file.canonicalFile == file.absoluteFile && file.length() == r.size) {
                "Payload layout or size mismatch"
            }
        }
    }

    fun verifyPayload(directory: File, record: LogicalPayloadRecord, checkActive: () -> Unit = {}) {
        File(directory, record.storedName).inputStream().use {
            LogicalStreamVerifier.verify(it, LogicalCopy(record.size, record.sha256.lowercase(Locale.ROOT)), checkActive)
        }
    }
}
