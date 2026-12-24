package com.example.data.forensics

import java.io.File
import java.io.RandomAccessFile
import java.io.Closeable
import java.io.EOFException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.security.MessageDigest

interface ImageReadSource {
    fun length(): Long
    fun seek(offset: Long)
    fun readFully(bytes: ByteArray)
}
class ChannelImageSource(private val channel: FileChannel): ImageReadSource {
    override fun length() = channel.size()
    override fun seek(offset: Long) { require(offset >= 0); channel.position(offset) }
    override fun readFully(bytes: ByteArray) {
        val buffer = ByteBuffer.wrap(bytes)
        while (buffer.hasRemaining()) if (channel.read(buffer) <= 0) throw EOFException("Incomplete image read")
    }
}
fun <T> withImageFile(file: File, block: (ImageReadSource) -> T): T {
    require(file.isFile)
    return RandomAccessFile(file, "r").use { block(ChannelImageSource(it.channel)) }
}
object ImageFingerprint {
    fun sha256(source: ImageReadSource, cancelled: () -> Boolean = { false }): Pair<Long, String> {
        val size = source.length()
        require(size > 0)
        val digest = MessageDigest.getInstance("SHA-256")
        source.seek(0)
        var remaining = size
        val buffer = ByteArray(65536)
        while (remaining > 0) {
            check(!cancelled()) { "Image verification cancelled" }
            val chunk = if (remaining >= buffer.size) buffer else ByteArray(remaining.toInt())
            source.readFully(chunk)
            digest.update(chunk)
            remaining -= chunk.size
        }
        check(source.length() == size) { "Image size changed" }
        return size to digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
    }
}
