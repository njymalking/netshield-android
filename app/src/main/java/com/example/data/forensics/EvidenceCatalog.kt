package com.example.data.forensics

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.example.forensics.core.EvidenceHasher
import com.example.forensics.core.FileSignature
import java.io.InputStream
import java.io.ByteArrayInputStream
import java.io.SequenceInputStream
import java.util.Base64
import java.util.UUID

/** Metadata-only catalog. Evidence bytes remain at their selected source URI and are never modified. */
data class EvidenceRecord(
    val id: String,
    val name: String,
    val uri: String,
    val sizeBytes: Long,
    val mimeType: String,
    val sha256: String,
    val detectedFormat: String,
    val importedAt: Long,
    val status: String = "VERIFIED"
)

class EvidenceCatalog(private val context: Context) {
    private val prefs = context.getSharedPreferences("netshield_forensics_catalog", Context.MODE_PRIVATE)

    fun list(): List<EvidenceRecord> = prefs.getStringSet("records", emptySet()).orEmpty()
        .mapNotNull(::decode).sortedByDescending { it.importedAt }

    fun add(record: EvidenceRecord) {
        val updated = prefs.getStringSet("records", emptySet()).orEmpty().toMutableSet()
        updated += encode(record)
        prefs.edit().putStringSet("records", updated).apply()
    }

    fun find(id: String): EvidenceRecord? = list().firstOrNull { it.id == id }

    fun metadata(uri: Uri): Triple<String, Long, String> {
        var name = uri.lastPathSegment?.substringAfterLast('/') ?: "evidence.bin"
        var size = -1L
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIndex = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIndex = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIndex >= 0) name = cursor.getString(nameIndex) ?: name
                if (sizeIndex >= 0 && !cursor.isNull(sizeIndex)) size = cursor.getLong(sizeIndex)
            }
        }
        return Triple(name, size, context.contentResolver.getType(uri) ?: "application/octet-stream")
    }

    fun import(uri: Uri): EvidenceRecord {
        val (name, declaredSize, mime) = metadata(uri)
        val source = context.contentResolver.openInputStream(uri) ?: error("تعذر فتح ملف الدليل")
        val header = source.readNBytesCompat(16)
        val hash = SequenceInputStream(ByteArrayInputStream(header), source).use { EvidenceHasher.calculate(it) }
        require(declaredSize < 0 || declaredSize == hash.bytesRead) { "حجم الملف تغير أثناء القراءة؛ أُوقف تسجيل الدليل" }
        val signature = FileSignature.detect(header)
        val record = EvidenceRecord(
            id = UUID.randomUUID().toString(), name = name, uri = uri.toString(),
            sizeBytes = hash.bytesRead, mimeType = mime, sha256 = hash.hex,
            detectedFormat = signature.format, importedAt = System.currentTimeMillis()
        )
        add(record)
        return record
    }

    fun verify(record: EvidenceRecord): String {
        val uri = Uri.parse(record.uri)
        val stream: InputStream = context.contentResolver.openInputStream(uri) ?: error("مصدر الدليل غير متاح")
        val result = stream.use { EvidenceHasher.calculate(it) }
        return if (result.bytesRead == record.sizeBytes && result.hex.equals(record.sha256, true)) "MATCH" else "MISMATCH"
    }

    private fun InputStream.readNBytesCompat(limit: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream(limit)
        val buffer = ByteArray(limit)
        while (out.size() < limit) {
            val count = read(buffer, 0, limit - out.size())
            if (count <= 0) break
            out.write(buffer, 0, count)
        }
        return out.toByteArray()
    }

    private fun encode(r: EvidenceRecord): String = listOf(r.id, r.name, r.uri, r.sizeBytes.toString(), r.mimeType, r.sha256, r.detectedFormat, r.importedAt.toString(), r.status)
        .joinToString("|") { Base64.getUrlEncoder().withoutPadding().encodeToString(it.toByteArray(Charsets.UTF_8)) }

    private fun decode(value: String): EvidenceRecord? = runCatching {
        val fields = value.split('|').map { String(Base64.getUrlDecoder().decode(it), Charsets.UTF_8) }
        require(fields.size == 9)
        EvidenceRecord(fields[0], fields[1], fields[2], fields[3].toLong(), fields[4], fields[5], fields[6], fields[7].toLong(), fields[8])
    }.getOrNull()
}
