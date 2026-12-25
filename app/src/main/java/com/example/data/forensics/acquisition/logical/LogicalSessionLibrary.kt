package com.example.data.forensics.acquisition.logical

import android.content.Context
import com.example.data.forensics.acquisition.PrivateSessionPaths
import com.example.data.forensics.acquisition.VerifiedSessionManifest
import android.net.Uri
import android.os.Environment
import android.os.StatFs
import android.provider.DocumentsContract
import java.io.File
import java.io.IOException
import java.util.Locale
import java.util.UUID
import org.json.JSONObject

internal data class LogicalSavedSession(
    val id: String, val count: Int, val size: Long, val skipped: Int,
    val complete: Boolean, val eligible: Boolean, val reason: String? = null
)
internal data class LogicalLibraryProgress(val files: Int, val totalFiles: Int, val bytes: Long, val totalBytes: Long)

internal class LogicalSessionLibrary(private val context: Context) {
    private val root get() = PrivateSessionPaths.root(context.filesDir, "logical_v2")
    private val resolver = context.contentResolver

    private data class Snapshot(val directory: File, val summary: LogicalSavedSession,
                                val records: List<LogicalPayloadRecord>, val manifest: ByteArray)

    private fun directory(id: String): File {
        require(UUID.fromString(id).toString() == id)
        val dir = File(root, id)
        require(dir.isDirectory && dir.canonicalFile == dir.absoluteFile && dir.canonicalFile.parentFile == root.canonicalFile) { "SESSION_PATH_INVALID" }
        return dir
    }

    private fun snapshot(id: String): Snapshot {
        val dir = directory(id)
        val file = File(dir, "manifest.json")
        require(file.isFile) { "MANIFEST_MISSING" }
        require(file.canonicalFile == file.absoluteFile && file.length() in 1L..(32L * 1024 * 1024)) { "MANIFEST_PATH_OR_SIZE_INVALID" }
        val raw = file.readBytes()
        require(raw.size <= 32 * 1024 * 1024)
        val manifest = JSONObject(String(raw, Charsets.UTF_8))
        require(manifest.getString("schema") == "netshield-logical-directory/2" && manifest.getString("sessionId") == id) { "MANIFEST_ID_OR_SCHEMA_INVALID" }
        val count = manifest.getInt("fileCount")
        val size = manifest.getLong("totalBytes")
        val skipped = manifest.getInt("skippedCount")
        val complete = manifest.getBoolean("completeWithinSelection")
        val items = manifest.getJSONArray("files")
        require(items.length() <= 2000)
        val records = (0 until items.length()).map { i ->
            val item = items.getJSONObject(i)
            LogicalPayloadRecord(item.getString("storedName"), item.getLong("size"), item.getString("sha256").lowercase(Locale.ROOT))
        }
        try { LogicalSessionValidator.validate(records, count, size, complete, skipped) }
        catch (e: IllegalArgumentException) { throw IllegalArgumentException("MANIFEST_RECORDS_INVALID", e) }
        try { LogicalSessionValidator.validateLayout(dir, records) }
        catch (e: IllegalArgumentException) { throw IllegalArgumentException("PAYLOAD_LAYOUT_INVALID", e) }
        return Snapshot(dir, LogicalSavedSession(id, count, size, skipped, complete, records.isNotEmpty(), if (records.isEmpty()) "NO_VERIFIED_FILES" else null), records, raw)
    }

    fun list(): List<LogicalSavedSession> = root.listFiles().orEmpty()
        .filter { it.isDirectory && runCatching { UUID.fromString(it.name).toString() == it.name }.getOrDefault(false) }
        .sortedByDescending { it.lastModified() }.take(100)
        .map { dir ->
            runCatching { snapshot(dir.name).summary }.getOrElse {
                val reason = it.message?.takeIf { m -> m in setOf("SESSION_PATH_INVALID", "MANIFEST_MISSING", "MANIFEST_PATH_OR_SIZE_INVALID", "MANIFEST_ID_OR_SCHEMA_INVALID", "MANIFEST_RECORDS_INVALID", "PAYLOAD_LAYOUT_INVALID") } ?: "MANIFEST_READ_FAILED"
                LogicalSavedSession(dir.name, 0, 0, 0, false, false, reason)
            }
        }

    fun verify(id: String, checkActive: () -> Unit, progress: (LogicalLibraryProgress) -> Unit): LogicalSavedSession {
        val s = snapshot(id)
        require(s.summary.eligible)
        var bytes = 0L
        s.records.forEachIndexed { index, record ->
            checkActive()
            LogicalSessionValidator.verifyPayload(s.directory, record, checkActive)
            bytes += record.size
            progress(LogicalLibraryProgress(index + 1, s.summary.count, bytes, s.summary.size))
        }
        require(File(s.directory, "manifest.json").readBytes().contentEquals(s.manifest))
        LogicalSessionValidator.validateLayout(s.directory, s.records)
        return s.summary
    }

    fun verifiedManifest(id: String, checkActive: () -> Unit): VerifiedSessionManifest {
        val s = snapshot(id)
        require(s.summary.eligible)
        for (record in s.records) {
            checkActive()
            LogicalSessionValidator.verifyPayload(s.directory, record, checkActive)
        }
        require(File(s.directory, "manifest.json").readBytes().contentEquals(s.manifest))
        LogicalSessionValidator.validateLayout(s.directory, s.records)
        val hash = java.security.MessageDigest.getInstance("SHA-256").digest(s.manifest)
            .joinToString("") { "%02x".format(it) }
        return VerifiedSessionManifest(s.manifest.size.toLong(), hash, s.summary.size,
            s.summary.count, s.summary.complete, s.summary.skipped)
    }

    /** Export only to a new folder on built-in primary shared storage, with explicit SAF permission. */
    fun export(id: String, tree: Uri, checkActive: () -> Unit, progress: (LogicalLibraryProgress) -> Unit): String {
        val s = snapshot(id)
        require(s.summary.eligible)
        require(tree.authority == "com.android.externalstorage.documents" && DocumentsContract.isTreeUri(tree))
        val treeId = DocumentsContract.getTreeDocumentId(tree)
        require(treeId.startsWith("primary:")) { "Choose primary internal shared storage" }
        require(StatFs(Environment.getExternalStorageDirectory().absolutePath).availableBytes >=
            s.summary.size + s.manifest.size + 64L * 1024 * 1024) { "Insufficient storage" }
        checkActive()
        val parent = DocumentsContract.buildDocumentUriUsingTree(tree, treeId)
        val folderName = "NetShield-Logical-" + UUID.randomUUID()
        fun create(parentUri: Uri, mime: String, name: String): Uri {
            checkActive()
            val uri = DocumentsContract.createDocument(resolver, parentUri, mime, name)
                ?: throw IOException("Cannot create export document")
            val actual = resolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME), null, null, null)
                ?.use { if (it.moveToFirst()) it.getString(0) else null }
            require(actual == name) { "Provider changed requested name" }
            return uri
        }
        val output = create(parent, DocumentsContract.Document.MIME_TYPE_DIR, folderName)
        val payload = create(output, DocumentsContract.Document.MIME_TYPE_DIR, "files")
        var bytes = 0L
        for ((index, record) in s.records.withIndex()) {
            checkActive()
            val name = record.storedName.substringAfter('/')
            val uri = create(payload, "application/octet-stream", name)
            val copy = File(s.directory, record.storedName).inputStream().use { input ->
                (resolver.openOutputStream(uri, "wt") ?: throw IOException("Cannot open output")).use { stream ->
                    LogicalStreamVerifier.copy(input, stream, record.size, record.size, checkActive)
                }
            }
            require(copy == LogicalCopy(record.size, record.sha256)) { "Source payload changed" }
            (resolver.openInputStream(uri) ?: throw IOException("Cannot read export")).use {
                LogicalStreamVerifier.verify(it, copy, checkActive)
            }
            bytes += record.size
            progress(LogicalLibraryProgress(index + 1, s.summary.count, bytes, s.summary.size))
        }
        checkActive()
        require(File(s.directory, "manifest.json").readBytes().contentEquals(s.manifest))
        LogicalSessionValidator.validateLayout(s.directory, s.records)
        // Preserve the exact original manifest, including any omissions; publish it last.
        val manifest = create(output, "application/json", "manifest.json")
        (resolver.openOutputStream(manifest, "wt") ?: throw IOException("Cannot write manifest")).use {
            it.write(s.manifest)
        }
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(s.manifest)
            .joinToString("") { "%02x".format(it) }
        (resolver.openInputStream(manifest) ?: throw IOException("Cannot verify manifest")).use {
            LogicalStreamVerifier.verify(it, LogicalCopy(s.manifest.size.toLong(), digest), checkActive)
        }
        return folderName
    }
}
