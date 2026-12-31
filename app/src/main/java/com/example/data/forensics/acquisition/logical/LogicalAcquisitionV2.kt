package com.example.data.forensics.acquisition.logical

import android.content.Context
import com.example.data.forensics.acquisition.PrivateSessionPaths
import android.database.Cursor
import android.net.Uri
import android.os.StatFs
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.util.Locale
import java.util.UUID
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONArray
import org.json.JSONObject

internal data class LogicalV2Result(val id: String, val files: Int, val bytes: Long, val complete: Boolean, val skipped: Int, val firstOmission: String? = null)
internal data class LogicalV2Progress(val files: Int, val bytes: Long, val phase: String)

/** Explicit SAF grants only; destination is private internal storage, never a selected source tree. */
internal object LogicalAcquisitionV2 {
    const val MAX_FILE = 2L * 1024 * 1024 * 1024
    const val MAX_TOTAL = 8L * 1024 * 1024 * 1024
    const val MAX_FILES = 2000
    private const val MAX_DEPTH = 20
    private const val MAX_VISITS = 10000
    private const val RESERVE = 64L * 1024 * 1024
    private val running = AtomicBoolean(false)
    private data class Target(val uri: Uri, val path: String)
    private data class Metadata(val name: String?, val mime: String?, val size: Long?, val modified: Long?)

    fun acquire(context: Context, files: List<Uri>, tree: Uri?, authorized: Boolean,
                checkActive: () -> Unit, progress: (LogicalV2Progress) -> Unit): LogicalV2Result {
        require(authorized && (files.isNotEmpty() || tree != null))
        require(files.all { it.scheme == "content" } && (tree == null || tree.scheme == "content"))
        check(running.compareAndSet(false, true)) { "Another logical V2 acquisition is running" }
        try {
            val resolver = context.contentResolver
            val targets = mutableListOf<Target>()
            val seen = hashSetOf<String>()
            val folders = hashSetOf<String>()
            val omissions = JSONArray()
            var skipped = 0
            var visits = 0
            var traversalLimited = false
            fun omit(path: String, reason: String) {
                skipped++
                if (omissions.length() < MAX_FILES) omissions.put(JSONObject().put("path", path.take(4096)).put("reason", reason))
            }
            fun identity(uri: Uri): String = try {
                uri.authority.orEmpty() + ":" + DocumentsContract.getDocumentId(uri)
            } catch (_: IllegalArgumentException) { uri.toString() }
            fun add(uri: Uri, path: String) {
                if (!seen.add(identity(uri))) return
                if (targets.size >= MAX_FILES) {
                    omit(path, "FILE_LIMIT")
                    traversalLimited = true
                } else targets.add(Target(uri, path.take(4096)))
            }
            fun readMetadata(uri: Uri): Metadata {
                var name: String? = null
                var mime: String? = null
                var size: Long? = null
                var modified: Long? = null
                // Optional DocumentsContract columns are not supported by every provider.
                try {
                    resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
                        if (cursor.moveToFirst()) {
                            name = cursor.string(OpenableColumns.DISPLAY_NAME)
                            size = cursor.long(OpenableColumns.SIZE)?.takeIf { it >= 0 }
                        }
                    }
                } catch (e: CancellationException) { throw e }
                catch (e: SecurityException) { throw e }
                catch (_: IllegalArgumentException) { /* Unknown metadata; stream limits still apply. */ }
                try {
                    resolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_LAST_MODIFIED), null, null, null)?.use { cursor ->
                        if (cursor.moveToFirst()) modified = cursor.long(DocumentsContract.Document.COLUMN_LAST_MODIFIED)?.takeIf { it > 0 }
                    }
                } catch (e: CancellationException) { throw e }
                catch (e: SecurityException) { throw e }
                catch (_: IllegalArgumentException) { /* Optional metadata unavailable. */ }
                catch (_: UnsupportedOperationException) { /* Optional metadata unavailable. */ }
                try { mime = resolver.getType(uri) }
                catch (e: CancellationException) { throw e }
                catch (e: SecurityException) { throw e }
                catch (_: IllegalArgumentException) { /* Optional metadata unavailable. */ }
                return Metadata(name?.take(4096), mime?.take(256), size, modified)
            }
            fun walk(parent: String, prefix: String, depth: Int) {
                checkActive()
                if (traversalLimited) return
                if (depth > MAX_DEPTH) { omit(prefix, "DEPTH_LIMIT"); return }
                if (!folders.add(parent)) { omit(prefix, "REPEATED_DIRECTORY"); return }
                val rootTree = requireNotNull(tree)
                val children = DocumentsContract.buildChildDocumentsUriUsingTree(rootTree, parent)
                val projection = arrayOf(DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                    DocumentsContract.Document.COLUMN_DISPLAY_NAME, DocumentsContract.Document.COLUMN_MIME_TYPE,
                    DocumentsContract.Document.COLUMN_FLAGS)
                try {
                    resolver.query(children, projection, null, null, null)?.use { cursor ->
                        while (cursor.moveToNext()) {
                            checkActive()
                            if (++visits > MAX_VISITS) {
                                omit(prefix, "TRAVERSAL_LIMIT")
                                traversalLimited = true
                                break
                            }
                            val id = cursor.string(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                            if (id == null) { omit(prefix, "MISSING_DOCUMENT_ID"); continue }
                            val name = cursor.string(DocumentsContract.Document.COLUMN_DISPLAY_NAME) ?: "unnamed"
                            val path = (if (prefix.isEmpty()) name else "$prefix/$name").take(4096)
                            val mime = cursor.string(DocumentsContract.Document.COLUMN_MIME_TYPE)
                            val flags = cursor.long(DocumentsContract.Document.COLUMN_FLAGS) ?: 0
                            when {
                                mime == DocumentsContract.Document.MIME_TYPE_DIR -> walk(id, path, depth + 1)
                                flags and DocumentsContract.Document.FLAG_VIRTUAL_DOCUMENT.toLong() != 0L -> omit(path, "VIRTUAL_DOCUMENT")
                                else -> add(DocumentsContract.buildDocumentUriUsingTree(rootTree, id), path)
                            }
                            if (traversalLimited) break
                        }
                    } ?: omit(prefix, "DIRECTORY_UNAVAILABLE")
                } catch (e: CancellationException) { throw e }
                catch (_: Exception) { omit(prefix, "DIRECTORY_READ_FAILED") }
            }
            for (uri in files) {
                checkActive()
                if (traversalLimited) break
                add(uri, "selected")
            }
            if (tree != null) {
                require(DocumentsContract.isTreeUri(tree))
                walk(DocumentsContract.getTreeDocumentId(tree), "", 0)
            }
            checkActive()
            require(targets.isNotEmpty()) { "No eligible selected documents" }
            val started = System.currentTimeMillis()
            val root = PrivateSessionPaths.root(context.filesDir, "logical_v2")
            check(root.isDirectory || root.mkdirs())
            val id = UUID.randomUUID().toString()
            val folder = File(root, id)
            check(folder.mkdir())
            val payload = File(folder, "files")
            check(payload.mkdir())
            val records = JSONArray()
            var total = 0L
            var completed = 0
            var attemptedBytes = 0L
            for ((index, target) in targets.withIndex()) {
                checkActive()
                val name = String.format(Locale.US, "file-%06d.bin", index + 1)
                val part = File(payload, "$name.part")
                val final = File(payload, name)
                var observed = 0L
                var meta: Metadata? = null
                try {
                    meta = readMetadata(target.uri)
                    val before = requireNotNull(meta)
                    val limit = minOf(MAX_FILE, MAX_TOTAL - total,
                        MAX_TOTAL - attemptedBytes,
                        (StatFs(folder.absolutePath).availableBytes - RESERVE).coerceAtLeast(0))
                    if (before.size != null && before.size > limit) {
                        omit(target.path, "SIZE_OR_SPACE_LIMIT")
                        continue
                    }
                    val input = resolver.openInputStream(target.uri) ?: throw IOException("Input unavailable")
                    val copy = input.use { source ->
                        check(part.createNewFile())
                        FileOutputStream(part).use { output ->
                            val result = LogicalStreamVerifier.copy(source, output, limit, before.size, checkActive) { n ->
                                observed = n
                                progress(LogicalV2Progress(completed, total + n, "COPY"))
                            }
                            output.fd.sync()
                            result
                        }
                    }
                    progress(LogicalV2Progress(completed, total + copy.size, "VERIFY"))
                    part.inputStream().use { LogicalStreamVerifier.verify(it, copy, checkActive) }
                    val after = readMetadata(target.uri)
                    if (before.size != null && after.size != null && before.size != after.size ||
                        before.modified != null && after.modified != null && before.modified != after.modified) {
                        throw IOException("Source metadata changed during acquisition")
                    }
                    checkActive()
                    check(part.renameTo(final)) { "File finalization failed" }
                    val display = before.name ?: target.path.substringAfterLast('/')
                    records.put(JSONObject().put("storedName", "files/$name")
                        .put("originalPath", if (target.path == "selected") display else target.path)
                        .put("displayName", display)
                        .put("mimeType", before.mime ?: JSONObject.NULL)
                        .put("reportedSize", before.size ?: JSONObject.NULL)
                        .put("lastModifiedEpochMs", before.modified ?: JSONObject.NULL)
                        .put("categoryHint", LogicalStreamVerifier.category(display, before.mime))
                        .put("size", copy.size).put("sha256", copy.sha256)
                        .put("sourceMetadataRechecked", true)
                        .put("sourceSizeComparable", before.size != null && after.size != null)
                        .put("sourceModifiedComparable", before.modified != null && after.modified != null))
                    total += copy.size
                    completed++
                } catch (e: CancellationException) { throw e }
                catch (e: Exception) {
                    if (final.exists()) throw IOException("Cannot safely finalize session after a payload error")
                    omit(meta?.name ?: target.path, "READ_WRITE_OR_VERIFICATION_FAILED:" + e.javaClass.simpleName)
                } finally {
                    attemptedBytes += observed
                    if (part.exists() && !part.delete()) throw IOException("Cannot remove incomplete staging output")
                }
                progress(LogicalV2Progress(completed, total, "COPY"))
            }
            checkActive()
            val manifest = JSONObject().put("schema", "netshield-logical-directory/2")
                .put("sessionId", id).put("startedAtEpochMs", started)
                .put("finishedAtEpochMs", System.currentTimeMillis())
                .put("completeWithinSelection", skipped == 0 && completed == targets.size)
                .put("fileCount", completed).put("totalBytes", total).put("skippedCount", skipped)
                .put("omissions", omissions).put("omissionListTruncated", skipped > omissions.length())
                .put("files", records).put("sourceSnapshotGuaranteed", false)
            val raw = manifest.toString(2).toByteArray(Charsets.UTF_8)
            require(raw.size <= 32 * 1024 * 1024) { "Manifest exceeds safe size" }
            val temp = File(folder, "manifest.json.part")
            val saved = File(folder, "manifest.json")
            FileOutputStream(temp).use { it.write(raw); it.fd.sync() }
            check(temp.readBytes().contentEquals(raw))
            check(temp.renameTo(saved))
            return LogicalV2Result(id, completed, total, skipped == 0 && completed == targets.size, skipped, omissions.optJSONObject(0)?.optString("reason"))
        } finally { running.set(false) }
    }

    private fun Cursor.string(column: String): String? {
        val i = getColumnIndex(column)
        return if (i < 0 || isNull(i)) null else getString(i)
    }
    private fun Cursor.long(column: String): Long? {
        val i = getColumnIndex(column)
        return if (i < 0 || isNull(i)) null else getLong(i)
    }
}
