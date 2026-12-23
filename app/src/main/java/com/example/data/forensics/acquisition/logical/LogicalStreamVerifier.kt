package com.example.data.forensics.acquisition.logical

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.util.Locale

internal data class LogicalCopy(val size: Long, val sha256: String)

internal object LogicalStreamVerifier {
    fun copy(input: InputStream, output: OutputStream, limit: Long,
             expected: Long?, checkActive: () -> Unit = {}, progress: (Long) -> Unit = {}): LogicalCopy {
        require(limit >= 0 && (expected == null || expected in 0..limit))
        val buffer = ByteArray(64 * 1024)
        val digest = MessageDigest.getInstance("SHA-256")
        var bytes = 0L
        while (true) {
            checkActive()
            val n = input.read(buffer)
            if (n == -1) break
            if (n <= 0 || n.toLong() > limit - bytes ||
                (expected != null && n.toLong() > expected - bytes)) throw IOException("Source length exceeds allowed size")
            output.write(buffer, 0, n)
            digest.update(buffer, 0, n)
            bytes += n
            progress(bytes)
        }
        if (expected != null && bytes != expected) throw IOException("Source ended before recorded size")
        output.flush()
        return LogicalCopy(bytes, digest.digest().joinToString("") { "%02x".format(it) })
    }

    fun verify(input: InputStream, expected: LogicalCopy, checkActive: () -> Unit = {}) {
        val sink = object : OutputStream() {
            override fun write(b: Int) {}
            override fun write(b: ByteArray, off: Int, len: Int) {}
        }
        val actual = copy(input, sink, expected.size, expected.size, checkActive)
        if (actual != expected) throw IOException("Read-back hash mismatch")
    }

    /** Classification is a name/MIME hint, not proof of actual file content. */
    fun category(name: String, mime: String?): String {
        val ext = name.substringAfterLast('.', "").lowercase(Locale.ROOT)
        val type = mime.orEmpty().lowercase(Locale.ROOT)
        return when {
            type.startsWith("image/") || ext in setOf("jpg", "jpeg", "png", "webp", "gif", "heic") -> "IMAGE"
            type.startsWith("video/") || ext in setOf("mp4", "mov", "mkv") -> "VIDEO"
            type.startsWith("audio/") || ext in setOf("mp3", "wav", "m4a", "ogg") -> "AUDIO"
            ext in setOf("zip", "7z", "rar", "tar", "gz") -> "ARCHIVE"
            ext in setOf("sqlite", "sqlite3", "db") -> "DATABASE"
            ext in setOf("txt", "log", "csv", "json", "xml") || type.startsWith("text/") -> "TEXT"
            ext in setOf("pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx") || type == "application/pdf" -> "DOCUMENT"
            else -> "OTHER"
        }
    }
}
