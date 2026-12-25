package com.example.data.forensics

import java.io.File
import java.security.MessageDigest

/** Extract one previously fingerprinted record into a new private file. */
object ExtVerifiedExtraction {
    data class Receipt(val path: String, val inode: Long, val bytes: Long, val sha256: String, val imageSha256: String)
    private fun hash(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
        .joinToString("") { "%02x".format(it.toInt() and 255) }

    fun extract(source: ImageReadSource, offset: Long, partitionBytes: Long,
                expectedImageSha256: String, expected: ExtRootDirectoryInspector.Entry,
                destination: File, cancelled: () -> Boolean = { false }): Receipt {
        require(expected.type == 1 && expected.size != null && expected.size in 0L..ExtRegularFileMap.MAX_BYTES)
        val digest = requireNotNull(expected.sha256)
        require(digest.matches(Regex("[0-9a-f]{64}")) && expectedImageSha256.matches(Regex("[0-9a-f]{64}")))
        require(expected.inodeAllocation == "ALLOCATED" && (expected.size == 0L || expected.dataAllocation in setOf("ALLOCATED","NO_PHYSICAL_BLOCKS")))
        require(!destination.exists())
        val before = ImageFingerprint.sha256(source,cancelled)
        require(before.second == expectedImageSha256) { "Source image fingerprint mismatch" }
        var selected: ByteArray? = null
        val inventory = ExtRootDirectoryInspector.inspect(source,offset,partitionBytes,true,cancelled, captureFilter = { it.path == expected.path && it.inode == expected.inode }) { entry, bytes ->
            if (entry.path == expected.path && entry.inode == expected.inode) {
                require(selected == null) { "Ambiguous path" }
                selected = bytes
            }
        }
        val actual = inventory.entries.filter { it.path == expected.path && it.inode == expected.inode }.single()
        require(actual.warning == null && actual.sha256 == digest && actual.size == expected.size)
        require(actual.dataAllocation == expected.dataAllocation && actual.holeBlocks == expected.holeBlocks && actual.unwrittenBlocks == expected.unwrittenBlocks)
        require(actual.inodeAllocation == "ALLOCATED" && (actual.size == 0L || actual.dataAllocation in setOf("ALLOCATED","NO_PHYSICAL_BLOCKS")))
        val bytes = requireNotNull(selected)
        require(bytes.size.toLong() == expected.size && hash(bytes) == digest)
        check(ImageFingerprint.sha256(source,cancelled) == before) { "Image changed during extraction" }
        if (cancelled()) throw java.util.concurrent.CancellationException()
        check(destination.createNewFile())
        try {
            java.io.FileOutputStream(destination).use { it.write(bytes); it.fd.sync() }
            check(destination.length() == expected.size && hash(destination.readBytes()) == digest)
            return Receipt(expected.path,expected.inode,expected.size,digest,before.second)
        } catch (e: Exception) { destination.delete(); throw e }
    }
}
