package com.example.data.forensics

import android.content.Context
import android.net.Uri
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.ZipInputStream

enum class ZipEntryIntegrity(val labelAr: String) {
    VERIFIED("مطابق للبصمة"),
    MISMATCH("تباين في البصمة!"),
    UNLISTED("غير مدرج في manifest"),
    NO_MANIFEST("أرشيف ZIP عادي")
}

data class ZipManifestMeta(
    val schema: String,
    val createdAtUtc: String,
    val caseCode: String,
    val examiner: String,
    val declaredFileCount: Int,
    val warnings: List<String>
)

data class ZipEvidenceEntry(
    val rawName: String,
    val displayPath: String,
    val sizeBytes: Long,
    val lastModifiedUtc: String?,
    val computedSha256: String,
    val manifestSha256: String?,
    val integrity: ZipEntryIntegrity
)

data class ZipContainerReport(
    val hasManifest: Boolean,
    val manifestMeta: ZipManifestMeta?,
    val entries: List<ZipEvidenceEntry>,
    val missingFromArchive: List<String>,
    val verifiedCount: Int,
    val mismatchCount: Int,
    val unlistedCount: Int,
    val totalUncompressedBytes: Long,
    val warnings: List<String>,
    val scanComplete: Boolean = true,
    val manifestEncountered: Boolean = hasManifest
) {
    val contentsMatchManifest: Boolean get() = scanComplete && hasManifest &&
        entries.isNotEmpty() && verifiedCount == entries.size && missingFromArchive.isEmpty() &&
        mismatchCount == 0 && unlistedCount == 0 && warnings.isEmpty() && manifestMeta?.warnings.isNullOrEmpty()
}

/**
 * Safe, read-only forensic inspector for ZIP evidence containers
 * (including NetShield logical acquisition archives with manifest.json).
 * Enforces strict entry-count and decompression-byte caps to defend against zip bombs.
 */
object ZipEvidenceInspector {
    private const val MAX_ENTRIES = 500
    private const val MAX_ENTRY_HASH_BYTES = 64L * 1024L * 1024L   // 64 MiB per file when hashing
    private const val MAX_TOTAL_HASH_BYTES = 256L * 1024L * 1024L  // 256 MiB total streamed
    private const val MAX_MANIFEST_BYTES = 2 * 1024 * 1024         // 2 MiB
    const val MAX_EXTRACT_BYTES = 4 * 1024 * 1024                  // 4 MiB in-memory inspection cap
    private const val BUFFER_SIZE = 32 * 1024

    fun looksLikeZip(reader: EvidenceReader): Boolean {
        if (reader.totalSize < 4L) return false
        val hdr = reader.readAt(0L, 4)
        if (hdr.size < 4) return false
        val isLocal = hdr[0] == 0x50.toByte() && hdr[1] == 0x4B.toByte() && hdr[2] == 0x03.toByte() && hdr[3] == 0x04.toByte()
        val isEmpty = hdr[0] == 0x50.toByte() && hdr[1] == 0x4B.toByte() && hdr[2] == 0x05.toByte() && hdr[3] == 0x06.toByte()
        return isLocal || isEmpty
    }

    fun inspectUri(context: Context, uri: Uri): Result<ZipContainerReport> = runCatching {
        context.contentResolver.openInputStream(uri)?.use { stream ->
            inspectStream(stream)
        } ?: error("تعذّر فتح ملف ZIP للقراءة.")
    }

    fun inspectStream(rawStream: InputStream): ZipContainerReport =
        inspectBounded(rawStream, MAX_ENTRIES, MAX_ENTRY_HASH_BYTES, MAX_TOTAL_HASH_BYTES)

    internal fun inspectSelected(input: InputStream, select: (String) -> Boolean,
        onContent: (String, ByteArray?) -> Unit) =
        inspectBounded(input, MAX_ENTRIES, MAX_ENTRY_HASH_BYTES, MAX_TOTAL_HASH_BYTES, select, onContent)

    internal fun inspectBounded(rawStream: InputStream, maxFiles: Int, maxEntry: Long, maxTotal: Long,
        select: (String) -> Boolean = { false },
        onContent: (String, ByteArray?) -> Unit = { _, _ -> }
    ): ZipContainerReport {
        require(maxFiles in 1..MAX_ENTRIES && maxEntry in 0..MAX_ENTRY_HASH_BYTES && maxTotal in 0..MAX_TOTAL_HASH_BYTES)
        val warnings = mutableListOf<String>()
        val items = mutableListOf<TempZipItem>()
        val names = hashSetOf<String>()
        var manifestText: String? = null
        var manifestEncountered = false
        var complete = true
        var total = 0L
        var headers = 0
        fun stop(reason: String) { complete = false; warnings.add(reason) }
        ZipInputStream(BufferedInputStream(rawStream)).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                if (++headers > 2 * maxFiles + 1) { stop("تجاوز عدد رؤوس ZIP الحد الآمن."); break }
                val name = entry.name
                val display = sanitizeEntryPath(name)
                if (!names.add(display)) { stop("اسم مكرر أو متعارض داخل ZIP: $display"); break }
                if (entry.isDirectory) {
                    // Never implicitly drain arbitrary directory payload.
                    if (zip.read() != -1) { stop("مدخل مجلد يحتوي بيانات غير متوقعة."); break }
                    continue
                }
                if (name != display) { stop("مسار غير آمن أو غير قياسي: $name"); break }
                val isManifest = name == "manifest.json"
                if (isManifest) manifestEncountered = true
                if (!isManifest && items.size >= maxFiles) { stop("تجاوز عدد الملفات الحد الآمن."); break }
                val limit = if (isManifest) MAX_MANIFEST_BYTES.toLong() else minOf(maxEntry, maxTotal - total)
                if (entry.size > limit) { stop("تجاوز الحجم المعلن الحد الآمن: $display"); break }
                val digest = MessageDigest.getInstance("SHA-256")
                val selected = !isManifest && select(display)
                var preview = if (selected) ByteArrayOutputStream() else null
                val manifest = if (isManifest) ByteArrayOutputStream() else null
                val buffer = ByteArray(BUFFER_SIZE)
                var count = 0L
                var exceeded = false
                while (true) {
                    // One-byte EOF probe distinguishes exact limits from truncated entries.
                    val n = zip.read(buffer, 0, minOf(buffer.size.toLong(), limit - count + 1).toInt())
                    if (n == -1) break
                    if (n <= 0 || n.toLong() > limit - count) { exceeded = true; break }
                    digest.update(buffer, 0, n)
                    manifest?.write(buffer, 0, n)
                    if (count + n <= MAX_EXTRACT_BYTES) preview?.write(buffer, 0, n) else preview = null
                    count += n
                }
                if (exceeded) { stop("توقف فك الضغط عند الحد الآمن: $display"); break }
                if (isManifest) {
                    manifestText = manifest!!.toString(Charsets.UTF_8.name())
                } else {
                    if (selected) onContent(display, preview?.toByteArray())
                    total += count
                    items.add(TempZipItem(name, display, count, entry.time.takeIf { it > 0 }?.let(::formatUtc),
                        digest.digest().joinToString("") { "%02x".format(it) }))
                }
                // Entry already reached EOF. No closeEntry() on incomplete entries.
            }
        }
        val parsed = manifestText?.let { parseManifest(it, warnings) }
        val expected = parsed?.fileHashes.orEmpty()
        val seen = items.map { it.displayPath }.toSet()
        val final = items.map { item ->
            val record = expected[item.displayPath]
            val status = when {
                manifestEncountered && parsed == null -> ZipEntryIntegrity.MISMATCH
                parsed == null -> ZipEntryIntegrity.NO_MANIFEST
                record == null -> ZipEntryIntegrity.UNLISTED
                item.computedSha256.equals(record.sha256, true) && item.sizeBytes == record.sizeBytes -> ZipEntryIntegrity.VERIFIED
                else -> ZipEntryIntegrity.MISMATCH
            }
            ZipEvidenceEntry(item.rawName, item.displayPath, item.sizeBytes,
                record?.lastModifiedUtc ?: item.lastModifiedUtc, item.computedSha256, record?.sha256, status)
        }
        val missing = expected.keys.filter { it !in seen }
        if (missing.isNotEmpty()) warnings.add("ملفات مدرجة في Manifest لم تُقرأ من الأرشيف: ${missing.size}.")
        return ZipContainerReport(parsed != null, parsed?.meta, final, missing,
            final.count { it.integrity == ZipEntryIntegrity.VERIFIED },
            final.count { it.integrity == ZipEntryIntegrity.MISMATCH },
            final.count { it.integrity == ZipEntryIntegrity.UNLISTED }, total, warnings,
            complete, manifestEncountered)
    }

    fun extractEntryBytesUri(
        context: Context,
        uri: Uri,
        targetRawName: String,
        maxBytes: Int = MAX_EXTRACT_BYTES
    ): Result<Pair<ByteArray, String>> = runCatching {
        context.contentResolver.openInputStream(uri)?.use { stream ->
            extractEntryBytes(stream, targetRawName, maxBytes)
        } ?: error("تعذّر فتح ملف ZIP لاستخراج العنصر.")
    }

    fun extractEntryBytes(
        rawStream: InputStream,
        targetRawName: String,
        maxBytes: Int = MAX_EXTRACT_BYTES
    ): Pair<ByteArray, String> {
        require(maxBytes in 1..MAX_EXTRACT_BYTES)
        var total = 0L
        var headers = 0
        val buffer = ByteArray(BUFFER_SIZE)
        ZipInputStream(BufferedInputStream(rawStream)).use { zip ->
            while (true) {
                val entry = zip.nextEntry ?: break
                require(++headers <= 2 * MAX_ENTRIES + 1) { "ZIP entry limit exceeded" }
                val target = !entry.isDirectory && entry.name == targetRawName
                val out = if (target) ByteArrayOutputStream() else null
                val limit = if (target) minOf(maxBytes.toLong(), MAX_TOTAL_HASH_BYTES - total)
                    else minOf(MAX_ENTRY_HASH_BYTES, MAX_TOTAL_HASH_BYTES - total)
                var count = 0L
                while (true) {
                    val n = zip.read(buffer, 0, minOf(buffer.size.toLong(), limit - count + 1).toInt())
                    if (n == -1) break
                    if (n <= 0) error("ZIP read made no progress")
                    val accepted = minOf(n.toLong(), limit - count).toInt()
                    out?.write(buffer, 0, accepted)
                    count += accepted
                    if (n > accepted) {
                        if (target) return out!!.toByteArray() to "تم استخراج بادئة الملف فقط؛ لم تُتحقق بقية البيانات."
                        error("توقف البحث عند حد فك الضغط الآمن قبل الوصول إلى الملف.")
                    }
                }
                total += count
                if (target) return out!!.toByteArray() to "تم استخراج الملف كاملاً دون تعديل الأرشيف."
            }
        }
        error("تعذّر العثور على الملف المطلوب داخل الأرشيف: $targetRawName")
    }

    private data class TempZipItem(
        val rawName: String,
        val displayPath: String,
        val sizeBytes: Long,
        val lastModifiedUtc: String?,
        val computedSha256: String
    )

    private data class ManifestEntryRecord(
        val sha256: String,
        val sizeBytes: Long,
        val lastModifiedUtc: String?
    )

    private data class ParsedManifest(
        val meta: ZipManifestMeta,
        val fileHashes: Map<String, ManifestEntryRecord>
    )

    private fun parseManifest(jsonText: String, warnings: MutableList<String>): ParsedManifest? = runCatching {
        val obj = JSONObject(jsonText)
        val warns = mutableListOf<String>()
        val wArr = obj.optJSONArray("warnings")
        if (wArr != null) {
            for (i in 0 until wArr.length()) {
                warns.add(wArr.optString(i))
            }
        }
        val filesMap = mutableMapOf<String, ManifestEntryRecord>()
        require(obj.optString("schema") == "netshield-logical-acquisition/1.0")
        val fArr = obj.getJSONArray("files")
        require(fArr.length() <= MAX_ENTRIES)
        for (i in 0 until fArr.length()) {
            val fObj = fArr.getJSONObject(i)
            val path = fObj.getString("path")
            val sha = fObj.getString("sha256")
            val size = fObj.getLong("sizeBytes")
            val mod = fObj.optString("lastModifiedUtc").takeIf { it.isNotBlank() && it != "unknown" }
            require(path == sanitizeEntryPath(path) && path != "manifest.json" && path !in filesMap)
            require(sha.matches(Regex("[0-9a-fA-F]{64}")) && size in 0..MAX_ENTRY_HASH_BYTES)
            filesMap[path] = ManifestEntryRecord(sha, size, mod)
        }
        require(obj.getInt("fileCount") == filesMap.size)
        if (obj.has("acquisitionComplete") && !obj.getBoolean("acquisitionComplete"))
            warnings.add("سجل الاستحواذ يعلن أن الاختيار لم يكتمل.")
        val meta = ZipManifestMeta(
            schema = obj.optString("schema", "unknown"),
            createdAtUtc = obj.optString("createdAtUtc", ""),
            caseCode = obj.optString("caseCode", ""),
            examiner = obj.optString("examiner", ""),
            declaredFileCount = obj.optInt("fileCount", filesMap.size),
            warnings = warns
        )
        ParsedManifest(meta = meta, fileHashes = filesMap)
    }.onFailure {
        warnings.add("تم العثور على manifest.json لكن تعذّر تحليله: ${it.message}")
    }.getOrNull()

    fun sanitizeEntryPath(raw: String): String =
        raw.replace("\\", "/")
            .split("/")
            .filter { it.isNotBlank() && it != "." && it != ".." }
            .joinToString("/")
            .ifEmpty { "entry" }

    private fun formatUtc(ms: Long): String = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }.format(Date(ms))
}
