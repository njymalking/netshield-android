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
    val warnings: List<String>
)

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

    fun inspectStream(rawStream: InputStream): ZipContainerReport {
        val warnings = mutableListOf<String>()
        val tempEntries = mutableListOf<TempZipItem>()
        var manifestJsonText: String? = null
        var totalBytes = 0L
        val buffer = ByteArray(BUFFER_SIZE)

        ZipInputStream(BufferedInputStream(rawStream)).use { zis ->
            while (tempEntries.size < MAX_ENTRIES) {
                val entry = zis.nextEntry ?: break
                try {
                    if (entry.isDirectory) continue
                    val rawName = entry.name ?: continue
                    val displayPath = sanitizeEntryPath(rawName)
                    if (rawName != displayPath && (rawName.contains("..") || rawName.startsWith("/"))) {
                        warnings.add("تم رصد مسار غير آمن داخل الأرشيف وتم تحييده: $rawName")
                    }

                    val lastModUtc = entry.time.takeIf { it > 0L }?.let { formatUtc(it) }

                    if (displayPath == "manifest.json" && manifestJsonText == null) {
                        val bos = ByteArrayOutputStream()
                        var readManifest = 0
                        while (true) {
                            val n = zis.read(buffer)
                            if (n <= 0) break
                            if (readManifest + n > MAX_MANIFEST_BYTES) {
                                warnings.add("ملف manifest.json تجاوز الحد الآمن (2 MiB) وتم اقتطاعه.")
                                break
                            }
                            bos.write(buffer, 0, n)
                            readManifest += n
                        }
                        manifestJsonText = bos.toString(Charsets.UTF_8.name())
                        continue
                    }

                    val md = MessageDigest.getInstance("SHA-256")
                    var entryBytes = 0L
                    var truncated = false
                    while (true) {
                        val n = zis.read(buffer)
                        if (n <= 0) break
                        if (entryBytes + n > MAX_ENTRY_HASH_BYTES) {
                            warnings.add("تجاوز الملف ($displayPath) حد القراءة 64 MiB — قد تكون البصمة غير مكتملة.")
                            truncated = true
                            break
                        }
                        if (totalBytes + entryBytes + n > MAX_TOTAL_HASH_BYTES) {
                            warnings.add("تم الوصول إلى حد الأمان الإجمالي (256 MiB) لمنع استنزاف الذاكرة.")
                            truncated = true
                            break
                        }
                        md.update(buffer, 0, n)
                        entryBytes += n
                    }
                    totalBytes += entryBytes
                    val sha = if (truncated) {
                        md.digest().joinToString("") { "%02x".format(it) } + " (partial)"
                    } else {
                        md.digest().joinToString("") { "%02x".format(it) }
                    }
                    tempEntries.add(
                        TempZipItem(
                            rawName = rawName,
                            displayPath = displayPath,
                            sizeBytes = entryBytes,
                            lastModifiedUtc = lastModUtc,
                            computedSha256 = sha
                        )
                    )
                    if (totalBytes >= MAX_TOTAL_HASH_BYTES) break
                } finally {
                    runCatching { zis.closeEntry() }
                }
            }
            if (tempEntries.size >= MAX_ENTRIES) {
                warnings.add("توقف الفحص عند الحد الأقصى ($MAX_ENTRIES ملف).")
            }
        }

        val parsedManifest = manifestJsonText?.let { parseManifest(it, warnings) }
        val manifestMap = parsedManifest?.fileHashes ?: emptyMap()
        val seenPaths = mutableSetOf<String>()

        val finalEntries = tempEntries.map { item ->
            seenPaths.add(item.displayPath)
            val expected = manifestMap[item.displayPath]?.sha256?.lowercase(Locale.US)
            val actualLower = item.computedSha256.lowercase(Locale.US)
            val status = when {
                parsedManifest == null -> ZipEntryIntegrity.NO_MANIFEST
                expected == null -> ZipEntryIntegrity.UNLISTED
                actualLower == expected -> ZipEntryIntegrity.VERIFIED
                else -> ZipEntryIntegrity.MISMATCH
            }
            ZipEvidenceEntry(
                rawName = item.rawName,
                displayPath = item.displayPath,
                sizeBytes = item.sizeBytes,
                lastModifiedUtc = parsedManifest?.fileHashes?.get(item.displayPath)?.lastModifiedUtc ?: item.lastModifiedUtc,
                computedSha256 = item.computedSha256,
                manifestSha256 = expected,
                integrity = status
            )
        }

        val missing = if (parsedManifest != null) {
            manifestMap.keys.filter { it !in seenPaths }
        } else {
            emptyList()
        }
        if (missing.isNotEmpty()) {
            warnings.add("يوجد ${missing.size} ملف مدرج في manifest.json لكنه مفقود من الأرشيف.")
        }

        return ZipContainerReport(
            hasManifest = parsedManifest != null,
            manifestMeta = parsedManifest?.meta,
            entries = finalEntries,
            missingFromArchive = missing,
            verifiedCount = finalEntries.count { it.integrity == ZipEntryIntegrity.VERIFIED },
            mismatchCount = finalEntries.count { it.integrity == ZipEntryIntegrity.MISMATCH },
            unlistedCount = finalEntries.count { it.integrity == ZipEntryIntegrity.UNLISTED },
            totalUncompressedBytes = totalBytes,
            warnings = warnings
        )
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
        val buffer = ByteArray(BUFFER_SIZE)
        ZipInputStream(BufferedInputStream(rawStream)).use { zis ->
            while (true) {
                val entry = zis.nextEntry ?: break
                try {
                    if (!entry.isDirectory && entry.name == targetRawName) {
                        val bos = ByteArrayOutputStream()
                        var truncated = false
                        while (true) {
                            val n = zis.read(buffer)
                            if (n <= 0) break
                            if (bos.size() + n > maxBytes) {
                                val remain = maxBytes - bos.size()
                                if (remain > 0) bos.write(buffer, 0, remain)
                                truncated = true
                                break
                            }
                            bos.write(buffer, 0, n)
                        }
                        val note = if (truncated) {
                            "تم استخراج أول ${maxBytes / (1024 * 1024)} MiB فقط من الملف داخل حاوية ZIP لحماية الذاكرة."
                        } else {
                            "تم استخراج الملف كاملاً من حاوية ZIP للقراءة فقط دون تعديل الأرشيف الأصلي."
                        }
                        return bos.toByteArray() to note
                    }
                } finally {
                    runCatching { zis.closeEntry() }
                }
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
        val fArr = obj.optJSONArray("files")
        if (fArr != null) {
            for (i in 0 until fArr.length()) {
                val fObj = fArr.optJSONObject(i) ?: continue
                val path = sanitizeEntryPath(fObj.optString("path"))
                val sha = fObj.optString("sha256")
                val mod = fObj.optString("lastModifiedUtc").takeIf { it.isNotBlank() && it != "unknown" }
                if (path.isNotBlank() && sha.isNotBlank()) {
                    filesMap[path] = ManifestEntryRecord(sha256 = sha, lastModifiedUtc = mod)
                }
            }
        }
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
