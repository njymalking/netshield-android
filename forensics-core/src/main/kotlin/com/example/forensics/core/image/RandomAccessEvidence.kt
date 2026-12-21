package com.example.forensics.core.image

import java.io.Closeable
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.FileChannel

/** Read-only, position-independent access to an evidence image. Implementations must not write. */
interface RandomAccessEvidence : Closeable {
    val sizeBytes: Long
    fun readAt(offset: Long, length: Int): ByteArray
}

/** Desktop/file implementation. Opens the image read-only and uses positional channel reads. */
class FileRandomAccessEvidence(file: File) : RandomAccessEvidence {
    private val randomAccessFile = RandomAccessFile(file, "r")
    private val channel: FileChannel = randomAccessFile.channel
    override val sizeBytes: Long = channel.size()

    init {
        require(file.isFile && file.canRead()) { "Evidence image is not a readable file" }
    }

    override fun readAt(offset: Long, length: Int): ByteArray {
        require(offset >= 0L) { "Offset cannot be negative" }
        require(length >= 0) { "Length cannot be negative" }
        require(offset <= sizeBytes) { "Offset is outside the evidence image" }
        if (length == 0 || offset == sizeBytes) return ByteArray(0)
        val requested = minOf(length.toLong(), sizeBytes - offset).toInt()
        val result = ByteArray(requested)
        val buffer = ByteBuffer.wrap(result)
        var position = offset
        while (buffer.hasRemaining()) {
            val read = channel.read(buffer, position)
            if (read < 0) break
            if (read == 0) break
            position += read
        }
        if (buffer.position() != result.size) {
            throw java.io.IOException("Short read: expected $requested bytes but received ${buffer.position()}")
        }
        return result
    }

    override fun close() {
        randomAccessFile.close()
    }
}
