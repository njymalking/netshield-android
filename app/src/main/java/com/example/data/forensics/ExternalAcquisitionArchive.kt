package com.example.data.forensics

import java.io.File
import java.io.OutputStream
import java.security.MessageDigest
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.json.JSONObject

object ExternalAcquisitionArchive {
    data class Record(val id: String, val name: String, val bytes: Long, val sha256: String)
    private fun directory(root: File, id: String): File {
        require(UUID.fromString(id).toString() == id)
        val dir = File(root, id)
        require(dir.canonicalFile.parentFile == root.canonicalFile)
        return dir
    }
    fun record(root: File, id: String): Record {
        val dir = directory(root, id)
        val metadata = JSONObject(File(dir, "acquisition.json").readText())
        val hash = metadata.getString("sha256")
        require(hash.matches(Regex("[0-9a-f]{64}")))
        val bytes = metadata.getLong("bytes")
        require(bytes > 0)
        return Record(id, metadata.getString("originalName"), bytes, hash)
    }
    fun list(root: File): List<Record> = root.listFiles().orEmpty().filter { it.isDirectory }
        .mapNotNull { runCatching { record(root, it.name) }.getOrNull() }.sortedBy { it.id }
    private fun digest(file: File, output: OutputStream? = null): Pair<Long, String> {
        val md = MessageDigest.getInstance("SHA-256")
        var count = 0L
        file.inputStream().use { input ->
            val buffer = ByteArray(65536)
            while (true) {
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
    fun verify(root: File, id: String): Record {
        val r = record(root, id)
        require(digest(File(directory(root, id), "evidence.bin")) == (r.bytes to r.sha256)) { "Evidence integrity mismatch" }
        return r
    }
    fun export(root: File, id: String, output: OutputStream) {
        val r = verify(root, id)
        val dir = directory(root, id)
        val metadata = File(dir, "acquisition.json").readBytes()
        val snapshot = JSONObject(metadata.toString(Charsets.UTF_8))
        require(snapshot.getString("sha256") == r.sha256 && snapshot.getLong("bytes") == r.bytes && snapshot.getString("originalName") == r.name) { "Metadata changed during export" }
        ZipOutputStream(output).use { zip ->
            zip.putNextEntry(ZipEntry("evidence.bin"))
            require(digest(File(dir, "evidence.bin"), zip) == (r.bytes to r.sha256)) { "Evidence changed during export" }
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
