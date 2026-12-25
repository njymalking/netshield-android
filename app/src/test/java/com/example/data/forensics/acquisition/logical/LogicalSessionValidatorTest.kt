package com.example.data.forensics.acquisition.logical

import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import org.junit.Assert.*
import org.junit.Test

class LogicalSessionValidatorTest {
    private val data = byteArrayOf(1, 2, 3)
    private val hash = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }
    private val record = LogicalPayloadRecord("files/file-000001.bin", 3, hash)

    @Test fun validCompleteAndPartialManifests() {
        LogicalSessionValidator.validate(listOf(record), 1, 3, true, 0)
        LogicalSessionValidator.validate(listOf(record), 1, 3, false, 1)
    }
    @Test fun mismatchedCountsTotalsOrStatusFail() {
        assertThrows(IllegalArgumentException::class.java) { LogicalSessionValidator.validate(listOf(record), 2, 3, true, 0) }
        assertThrows(IllegalArgumentException::class.java) { LogicalSessionValidator.validate(listOf(record), 1, 4, true, 0) }
        assertThrows(IllegalArgumentException::class.java) { LogicalSessionValidator.validate(listOf(record), 1, 3, true, 1) }
    }
    @Test fun pathTraversalAndDuplicatesFail() {
        assertThrows(IllegalArgumentException::class.java) { LogicalSessionValidator.validate(listOf(record.copy(storedName = "../file")), 1, 3, true, 0) }
        assertThrows(IllegalArgumentException::class.java) { LogicalSessionValidator.validate(listOf(record, record), 2, 6, true, 0) }
    }
    @Test fun invalidHashAndOversizeFail() {
        assertThrows(IllegalArgumentException::class.java) { LogicalSessionValidator.validate(listOf(record.copy(sha256 = "bad")), 1, 3, true, 0) }
        assertThrows(IllegalArgumentException::class.java) { LogicalSessionValidator.validate(listOf(record.copy(size = Long.MAX_VALUE)), 1, 3, true, 0) }
    }
    private fun fixture(block: (File) -> Unit) {
        val root = Files.createTempDirectory("ns-session").toFile().canonicalFile
        try {
            File(root, "files").mkdir()
            File(root, "manifest.json").writeText("{}")
            File(root, record.storedName).writeBytes(data)
            block(root)
        } finally { root.deleteRecursively() }
    }
    @Test fun exactLayoutAndHashPass() = fixture { root ->
        LogicalSessionValidator.validateLayout(root, listOf(record))
        LogicalSessionValidator.verifyPayload(root, record)
    }
    @Test fun extraOrMissingFilesFail() = fixture { root ->
        val extra = File(root, "files/extra.part")
        extra.writeText("x")
        assertThrows(IllegalArgumentException::class.java) { LogicalSessionValidator.validateLayout(root, listOf(record)) }
        extra.delete()
        File(root, record.storedName).delete()
        assertThrows(IllegalArgumentException::class.java) { LogicalSessionValidator.validateLayout(root, listOf(record)) }
    }
    @Test fun sameLengthCorruptionFailsHashCheck() = fixture { root ->
        File(root, record.storedName).writeBytes(byteArrayOf(3, 2, 1))
        LogicalSessionValidator.validateLayout(root, listOf(record))
        assertThrows(java.io.IOException::class.java) { LogicalSessionValidator.verifyPayload(root, record) }
    }
}
