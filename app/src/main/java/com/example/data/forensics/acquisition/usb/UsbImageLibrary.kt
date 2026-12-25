package com.example.data.forensics.acquisition.usb

import android.content.Context
import com.example.data.forensics.acquisition.PrivateSessionPaths
import com.example.data.forensics.acquisition.VerifiedSessionManifest
import android.net.Uri
import android.provider.DocumentsContract
import com.example.data.forensics.acquisition.ImageSegmentSink
import com.example.data.forensics.acquisition.SegmentedImageExporter
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.UUID
import org.json.JSONArray
import org.json.JSONObject

internal data class SavedUsbImage(
    val id: String,
    val size: Long,
    val sha256: String?,
    val state: String,
    val eligible: Boolean,
    val full: Boolean = true,
    val sourceCapacity: Long? = null,
    val filename: String = "image.img",
    val capturedBlocks: Long? = null,
    val startLba: Long = 0L,
    val captureScope: String = if(full) "FULL" else "PREFIX"
)

/** Reads only the app-owned lab session directory; never deletes or modifies the source image. */
internal class UsbImageLibrary(private val context: Context) {
    private val root get() = PrivateSessionPaths.root(context.filesDir, "usb_lab_images")
    private val resolver = context.contentResolver

    private fun directory(id: String): File {
        require(UUID.fromString(id).toString() == id)
        val dir = File(root, id)
        require(dir.canonicalFile.parentFile == root.canonicalFile && dir.canonicalFile == dir.absoluteFile)
        return dir
    }

    fun list(): List<SavedUsbImage> = root.listFiles().orEmpty().filter { it.isDirectory }
        .mapNotNull { file ->
            runCatching { inspect(file.name) }.getOrNull()
        }.sortedByDescending { directory(it.id).lastModified() }

    private fun manifest(id: String): JSONObject {
        val file = File(directory(id), "manifest.json")
        require(file.isFile && file.canonicalFile == file.absoluteFile && file.length() in 1..262144)
        return JSONObject(file.readText())
    }

    private fun inspect(id: String): SavedUsbImage {
        val dir = directory(id)
        val m = runCatching { manifest(id) }.getOrNull()
        val size = m?.optLong("expectedBytes", -1) ?: -1
        val sha = m?.optString("verifiedSha256")?.takeIf { it.matches(Regex("[a-fA-F0-9]{64}")) }
        val legacy = m?.optString("schema") == "netshield-usb-lab/1"
        val full = legacy || m?.optString("captureScope") == "FULL"
        val name = if (full) "image.img" else "range.img"
        val img = File(dir, name)
        val partial = File(dir, "$name.part")
        val capacity = if (legacy) size else m?.optLong("sourceCapacityBytes", -1) ?: -1
        val blocks = m?.optLong("capturedBlockCount", -1) ?: -1
        val start = if(legacy) 0L else m?.optLong("startLba",-1) ?: -1
        val scope = if(legacy) "FULL" else m?.optString("captureScope").orEmpty()
        val validScope = if (legacy) size in 1L..(8L * 1024 * 1024 * 1024) else runCatching {
            require(m != null && m.getString("schema") in setOf("netshield-usb-lab/2","netshield-usb-lab/3"))
            val geometry = UsbGeometry(m.getLong("blockCount"), m.getInt("blockSize"))
            val plan = UsbCapturePlan(geometry, blocks,start)
            require(capacity == geometry.sizeBytes && size == plan.bytes)
            require(scope == plan.scope)
            require(plan.filename == name)
            if(m.getString("schema")=="netshield-usb-lab/2") {
                require(start==0L && (plan.full || UsbCaptureMode.entries.any { it.prefixBytes == size }))
            } else UsbCapturePlan.range(geometry,start,blocks)
            true
        }.getOrDefault(false)
        val eligible = m != null && validScope &&
            m.optString("sessionId") == id && m.optString("state") == "COMPLETED_VERIFIED" &&
            m.optString("imageFile") == name && size > 0 && sha != null &&
            m.optLong("bytesWritten", -1) == size && m.optLong("bytesVerified", -1) == size &&
            m.optString("writtenSha256").equals(sha, ignoreCase = true) &&
            img.isFile && img.canonicalFile == img.absoluteFile && img.length() == size &&
            dir.list()?.toSet() == setOf(name, "manifest.json")
        return SavedUsbImage(id, if (size >= 0) size else maxOf(img.length(), partial.length()), sha,
            if (eligible) "RECORDED_COMPLETE" else "INCOMPLETE_OR_INVALID", eligible, full,
            capacity.takeIf { it > 0 }, name, blocks.takeIf { it > 0 }, start.coerceAtLeast(0), scope)
    }

    fun verify(id: String, checkActive: () -> Unit): String {
        val s = inspect(id)
        require(s.eligible) { "Session is incomplete or inconsistent" }
        val actual = File(directory(id), s.filename).inputStream().use {
            SegmentedImageExporter.hashStream(it, s.size, checkActive)
        }
        check(actual.equals(s.sha256, ignoreCase = true)) { "Stored image SHA-256 mismatch" }
        return actual
    }

    fun verifiedManifest(id: String, checkActive: () -> Unit): VerifiedSessionManifest {
        val dir = directory(id)
        val file = File(dir, "manifest.json")
        require(file.isFile && file.canonicalFile == file.absoluteFile && file.length() in 1L..262144L)
        val raw = file.readBytes()
        val s = inspect(id)
        require(s.eligible && s.size in 1L..UsbImagingLab.MAX_BYTES)
        val imageHash = verify(id, checkActive)
        require(file.readBytes().contentEquals(raw))
        require(dir.list()?.toSet() == setOf(s.filename, "manifest.json"))
        val hash = java.security.MessageDigest.getInstance("SHA-256").digest(raw)
            .joinToString("") { "%02x".format(it) }
        return VerifiedSessionManifest(raw.size.toLong(), hash, s.size, 1, s.full, 0, imageHash,
            "captureScope=${s.captureScope}; sourceCapacityBytes=${s.sourceCapacity}; startLba=${s.startLba}; capturedBlockCount=${s.capturedBlocks ?: "legacy"}")
    }

    /** Restrict to Android's built-in primary shared storage, never removable USB.
     * User creates a new unique export folder; no existing document is overwritten.
     */
    fun export(id: String, tree: Uri, checkActive: () -> Unit, progress: (Long, Long) -> Unit): String {
        val s = inspect(id)
        require(s.eligible)
        require(tree.authority == "com.android.externalstorage.documents" && DocumentsContract.isTreeUri(tree))
        val treeId = DocumentsContract.getTreeDocumentId(tree)
        require(treeId.startsWith("primary:")) { "Choose a folder on primary internal shared storage" }
        checkActive()
        val free = android.os.StatFs(android.os.Environment.getExternalStorageDirectory().absolutePath).availableBytes
        require(free >= s.size + 64L * 1024 * 1024) { "Insufficient primary storage for a separate export copy" }
        val originalSha = verify(id, checkActive)
        val dir = DocumentsContract.buildDocumentUriUsingTree(tree, treeId)
        val name = (if (s.full) "NetShield-Full-" else "NetShield-Range-") + UUID.randomUUID().toString()
        val folder = DocumentsContract.createDocument(resolver, dir, DocumentsContract.Document.MIME_TYPE_DIR, name)
            ?: throw IOException("Cannot create new export folder")
        fun requireName(uri: Uri, expected: String) {
            val actual = resolver.query(uri, arrayOf(DocumentsContract.Document.COLUMN_DISPLAY_NAME), null, null, null)
                ?.use { if (it.moveToFirst()) it.getString(0) else null }
            require(actual == expected) { "Provider changed the requested document name" }
        }
        requireName(folder, name)
        val outputs = mutableMapOf<String, Uri>()
        val sink = object : ImageSegmentSink {
            override fun create(name: String): OutputStream {
                check(name !in outputs)
                val uri = DocumentsContract.createDocument(resolver, folder, "application/octet-stream", name)
                    ?: throw IOException("Cannot create segment")
                requireName(uri, name)
                outputs[name] = uri
                return resolver.openOutputStream(uri, "wt") ?: throw IOException("Cannot open segment")
            }
            override fun reopen(name: String): InputStream =
                resolver.openInputStream(outputs.getValue(name)) ?: throw IOException("Cannot read saved segment")
        }
        val result = File(directory(id), s.filename).inputStream().use {
            SegmentedImageExporter.export(it, s.size, originalSha, sink, checkActive = checkActive,
                progress = { count -> progress(count, s.size) }, baseName = s.filename)
        }
        checkActive()
        val segments = JSONArray()
        result.segments.forEach { p ->
            segments.put(JSONObject().put("name", p.name).put("offset", p.offset)
                .put("size", p.size).put("sha256", p.sha256))
        }
        val metadata = JSONObject().put("schema", "netshield-segmented-image/1")
            .put("sessionId", id).put("exportedAtEpochMs", System.currentTimeMillis())
            .put("size", result.size).put("sha256", result.sha256)
            .put("captureScope", s.captureScope)
            .put("sourceCapacityBytes", s.sourceCapacity ?: JSONObject.NULL).put("startLba", s.startLba)
            .put("segments", segments).put("originalManifest", manifest(id))
            .put("labOnly", true).toString(2).toByteArray(Charsets.UTF_8)
        // Manifest is created last. Its existence alone is not proof of completeness.
        val manifestUri = DocumentsContract.createDocument(resolver, folder, "application/json", "export-manifest.json")
            ?: throw IOException("Cannot create export manifest")
        requireName(manifestUri, "export-manifest.json")
        resolver.openOutputStream(manifestUri, "wt")?.use { it.write(metadata) }
            ?: throw IOException("Cannot save export manifest")
        val expected = java.security.MessageDigest.getInstance("SHA-256").digest(metadata)
            .joinToString("") { "%02x".format(it) }
        val actual = resolver.openInputStream(manifestUri)?.use {
            SegmentedImageExporter.hashStream(it, metadata.size.toLong(), checkActive)
        } ?: throw IOException("Cannot verify export manifest")
        check(actual == expected) { "Export manifest verification failed" }
        return name
    }
}
