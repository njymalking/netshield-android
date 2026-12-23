package com.example.data.forensics.acquisition

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.util.Locale

internal data class ImageSegment(val name: String, val offset: Long, val size: Long, val sha256: String)
internal data class SegmentedImage(val size: Long, val sha256: String, val segments: List<ImageSegment>)

/** Sink must exclusively create new files. Commit metadata only after all parts verify. */
internal interface ImageSegmentSink {
    fun create(name: String): OutputStream
    fun reopen(name: String): InputStream
}

internal object SegmentedImageExporter {
    const val DEFAULT_PART_SIZE = 1024L * 1024 * 1024
    private const val MAX_PARTS = 1024
    private fun MessageDigest.hex() = digest().joinToString("") { "%02x".format(it) }
    fun export(
        input: InputStream,
        expectedSize: Long,
        expectedSha: String,
        sink: ImageSegmentSink,
        partSize: Long = DEFAULT_PART_SIZE,
        checkActive: () -> Unit = {},
        progress: (Long) -> Unit = {},
        baseName: String = "image.img"
    ): SegmentedImage {
        require(expectedSize > 0 && partSize > 0)
        require(baseName == "image.img" || baseName == "range.img")
        require(expectedSha.matches(Regex("[a-fA-F0-9]{64}")))
        val count = (expectedSize - 1) / partSize + 1
        require(count <= MAX_PARTS)
        val buffer = ByteArray(64 * 1024)
        val whole = MessageDigest.getInstance("SHA-256")
        val parts = mutableListOf<ImageSegment>()
        var total = 0L
        while (total < expectedSize) {
            checkActive()
            val name = if (count == 1L) baseName else String.format(Locale.US, "%s.%04d", baseName, parts.size + 1)
            val offset = total
            val length = minOf(partSize, expectedSize - total)
            val digest = MessageDigest.getInstance("SHA-256")
            var written = 0L
            sink.create(name).use { out ->
                while (written < length) {
                    checkActive()
                    val n = input.read(buffer, 0, minOf(buffer.size.toLong(), length - written).toInt())
                    if (n <= 0) throw IOException("Source ended before expected length")
                    out.write(buffer, 0, n)
                    digest.update(buffer, 0, n)
                    whole.update(buffer, 0, n)
                    written += n
                    total += n
                    progress(total)
                }
                out.flush()
            }
            val hash = digest.hex()
            sink.reopen(name).use { saved ->
                if (hashStream(saved, length, checkActive) != hash) throw IOException("Segment readback mismatch")
            }
            parts.add(ImageSegment(name, offset, length, hash))
        }
        checkActive()
        if (input.read() != -1) throw IOException("Source exceeds recorded size")
        val actual = whole.hex()
        if (!actual.equals(expectedSha, ignoreCase = true)) throw IOException("Original image hash mismatch")
        return SegmentedImage(total, actual, parts.toList())
    }

    fun hashStream(input: InputStream, expectedSize: Long, checkActive: () -> Unit = {}): String {
        require(expectedSize >= 0)
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            checkActive()
            val n = input.read(buffer)
            if (n == -1) break
            if (n <= 0 || n.toLong() > expectedSize - total) throw IOException("Unexpected stream length")
            digest.update(buffer, 0, n)
            total += n
        }
        if (total != expectedSize) throw IOException("Incomplete stream")
        return digest.hex()
    }
}
