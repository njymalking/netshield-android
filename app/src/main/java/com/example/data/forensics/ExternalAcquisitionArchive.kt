package com.example.data.forensics

import java.io.File
import java.io.OutputStream
import java.security.MessageDigest
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.json.JSONObject

object ExternalAcquisitionArchive {
    data class Record(val id: String, val name: String, val bytes: Long, val sha256: String, val originalBundle: Boolean = false)
    private fun directory(root: File, id: String): File {
        require(UUID.fromString(id).toString() == id)
        val dir = File(root, id)
        require(dir.canonicalFile == File(root.canonicalFile, id))
        return dir
    }
    private fun member(dir: File, name: String): File {
        val file = File(dir, name)
        require(file.isFile && file.canonicalFile == File(dir.canonicalFile, name)) { "Invalid archive member" }
        return file
    }
    private fun metadataBytes(dir: File): ByteArray {
        val file = member(dir, "acquisition.json")
        return file.inputStream().use {
            val bytes = ByteArray(1024 * 1024 + 1)
            var count = 0
            while (count < bytes.size) {
                val n = it.read(bytes, count, bytes.size - count)
                if (n < 0) break
                check(n > 0)
                count += n
            }
            require(count <= 1024 * 1024) { "Metadata exceeds limit" }
            bytes.copyOf(count)
        }
    }
    fun record(root: File, id: String): Record {
        val dir = directory(root, id)
        val metadata = JSONObject(metadataBytes(dir).toString(Charsets.UTF_8))
        val hash = metadata.getString("sha256")
        require(hash.matches(Regex("[0-9a-f]{64}")))
        val bytes = metadata.getLong("bytes")
        require(bytes > 0)
        return Record(id, metadata.getString("originalName"), bytes, hash, metadata.optString("method")=="VERIFIED_EXTERNAL_BUNDLE")
    }
    fun list(root: File): List<Record> = root.listFiles().orEmpty().filter { it.isDirectory }
        .mapNotNull { runCatching { record(root, it.name) }.getOrNull() }.sortedBy { it.id }
    private fun digest(file: File, output: OutputStream? = null, cancelled: () -> Boolean = { false }): Pair<Long, String> {
        val md = MessageDigest.getInstance("SHA-256")
        var count = 0L
        file.inputStream().use { input ->
            val buffer = ByteArray(65536)
            while (true) {
                check(!cancelled()) { "Verification cancelled" }
                val n = input.read(buffer)
                if (n < 0) break
                check(n > 0) { "Evidence returned no data" }
                md.update(buffer, 0, n)
                output?.write(buffer, 0, n)
                count += n
            }
        }
        return count to md.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
    }
    fun verify(root: File, id: String, cancelled: () -> Boolean = { false }): Record {
        val r = record(root, id)
        require(digest(member(directory(root, id), "evidence.bin"), cancelled = cancelled) == (r.bytes to r.sha256)) { "Evidence integrity mismatch" }
        if(r.originalBundle) {
            val dir=directory(root,id)
            val m=JSONObject(metadataBytes(dir).toString(Charsets.UTF_8))
            val trusted=if(m.isNull("trustedInnerSha256")) null else m.getString("trustedInnerSha256")
            val inner=ExternalBundleVerifier.verify(member(dir,"evidence.bin"),trusted,cancelled)
            require(inner.bytes==m.getLong("innerBytes") && inner.sha256==m.getString("innerSha256") &&
                inner.metadataSha256==m.getString("innerMetadataSha256") && inner.method==m.getString("innerMethod")) { "Imported bundle receipt mismatch" }
        }
        return r
    }
    fun export(root: File, id: String, output: OutputStream, cancelled: () -> Boolean = { false }) {
        val r = verify(root, id, cancelled)
        val dir = directory(root, id)
        val metadata = metadataBytes(dir)
        val snapshot = JSONObject(metadata.toString(Charsets.UTF_8))
        require(snapshot.getString("sha256") == r.sha256 && snapshot.getLong("bytes") == r.bytes && snapshot.getString("originalName") == r.name) { "Metadata changed during export" }
        if(r.originalBundle) {
            output.use { require(digest(member(dir,"evidence.bin"),it,cancelled)==(r.bytes to r.sha256)) { "Original ZIP changed during export" } }
            return
        }
        ZipOutputStream(output).use { zip ->
            zip.putNextEntry(ZipEntry("evidence.bin"))
            require(digest(member(dir, "evidence.bin"), zip, cancelled) == (r.bytes to r.sha256)) { "Evidence changed during export" }
            zip.closeEntry()
            zip.putNextEntry(ZipEntry("acquisition.json"))
            zip.write(metadata)
            zip.closeEntry()
            val metaHash = MessageDigest.getInstance("SHA-256").digest(metadata).joinToString("") { "%02x".format(it.toInt() and 255) }
            zip.putNextEntry(ZipEntry("SHA256SUMS.txt"))
            zip.write(("${r.sha256}  evidence.bin\n$metaHash  acquisition.json\n").toByteArray(Charsets.UTF_8))
            zip.closeEntry()
        }
    }
}
