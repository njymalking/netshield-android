package com.example.forensics.core

import java.io.InputStream
import com.example.forensics.core.image.RandomAccessEvidence
import java.security.MessageDigest

/** Streaming evidence hashing. The input is never closed by this function. */
object EvidenceHasher {
    const val DEFAULT_BUFFER_SIZE: Int = 1024 * 1024

    data class HashResult(val algorithm: String, val hex: String, val bytesRead: Long)

    /** Hashes a seekable evidence source using positional reads, preserving its current read position. */
    fun calculate(
        source: RandomAccessEvidence,
        algorithm: String = "SHA-256",
        bufferSize: Int = DEFAULT_BUFFER_SIZE,
        onProgress: ((Long) -> Unit)? = null
    ): HashResult {
        require(bufferSize in 4096..(8 * 1024 * 1024)) { "Buffer size must be between 4 KiB and 8 MiB" }
        val digest = MessageDigest.getInstance(algorithm)
        var offset = 0L
        while (offset < source.sizeBytes) {
            val requested = minOf(bufferSize.toLong(), source.sizeBytes - offset).toInt()
            val chunk = source.readAt(offset, requested)
            if (chunk.size != requested) {
                throw java.io.IOException("Short evidence read at offset $offset: expected $requested bytes, received ${chunk.size}")
            }
            digest.update(chunk)
            offset += chunk.size
            onProgress?.invoke(offset)
        }
        val hex = digest.digest().joinToString("") { "%02x".format(it) }
        return HashResult(algorithm, hex, offset)
    }

    fun calculate(
        input: InputStream,
        algorithm: String = "SHA-256",
        bufferSize: Int = DEFAULT_BUFFER_SIZE,
        onProgress: ((Long) -> Unit)? = null
    ): HashResult {
        require(bufferSize in 4096..(8 * 1024 * 1024)) { "Buffer size must be between 4 KiB and 8 MiB" }
        val digest = MessageDigest.getInstance(algorithm)
        val buffer = ByteArray(bufferSize)
        var total = 0L
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            if (count == 0) continue
            digest.update(buffer, 0, count)
            total += count
            onProgress?.invoke(total)
        }
        val hex = digest.digest().joinToString("") { "%02x".format(it) }
        return HashResult(algorithm, hex, total)
    }
}
