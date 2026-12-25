package com.example.data.forensics.acquisition.usb

import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Transport for the fixed, read-only command set below. No general CDB API is exposed. */
internal interface BotReadTransport {
    fun sendCommand(bytes: ByteArray): Int
    fun receive(bytes: ByteArray): Int
}

internal data class UsbGeometry(val blockCount: Long, val blockSize: Int) {
    init {
        require(blockCount in 1L..0xffffffffL)
        require(blockSize == 512 || blockSize == 4096)
    }
    val sizeBytes: Long get() = blockCount * blockSize
}

internal class ReadOnlyBot(private val transport: BotReadTransport) {
    private var tag = 0
    private var usable = true

    /** Direct-access media only. Fail closed on any transport or device error. */
    fun probe(): UsbGeometry {
        val inquiry = command(byteArrayOf(0x12, 0, 0, 0, 36, 0), 36)
        if ((inquiry[0].toInt() and 0xff) != 0) throw IOException("Not a direct-access logical unit")
        val capacity = command(byteArrayOf(0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0), 8)
        val data = ByteBuffer.wrap(capacity).order(ByteOrder.BIG_ENDIAN)
        val last = data.int.toLong() and 0xffffffffL
        val sector = data.int
        if (last == 0xffffffffL || (sector != 512 && sector != 4096)) {
            throw IOException("Unsupported media geometry")
        }
        return UsbGeometry(last + 1, sector)
    }

    fun read(geometry: UsbGeometry, lba: Long, blocks: Int): ByteArray {
        require(lba >= 0 && blocks > 0 && blocks <= 16384 / geometry.blockSize)
        require(lba < geometry.blockCount && blocks.toLong() <= geometry.blockCount - lba)
        val cdb = ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN)
            .put(0x28.toByte()).put(0.toByte()).putInt(lba.toInt())
            .put(0.toByte()).putShort(blocks.toShort()).put(0.toByte()).array()
        return command(cdb, blocks * geometry.blockSize)
    }

    private fun command(cdb: ByteArray, length: Int): ByteArray {
        check(usable) { "USB session has failed; reconnect for a new session" }
        try {
            val commandTag = ++tag
            val cbw = ByteBuffer.allocate(31).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(0x43425355).putInt(commandTag).putInt(length)
                .put(0x80.toByte()).put(0.toByte()).put(cdb.size.toByte()).put(cdb).array()
            if (transport.sendCommand(cbw) != 31) throw IOException("USB command transfer failed")
            val data = ByteArray(length)
            if (transport.receive(data) != length) throw IOException("USB data transfer incomplete")
            val status = ByteArray(13)
            if (transport.receive(status) != status.size) throw IOException("USB status transfer incomplete")
            val csw = ByteBuffer.wrap(status).order(ByteOrder.LITTLE_ENDIAN)
            if (csw.int != 0x53425355 || csw.int != commandTag || csw.int != 0 || csw.get().toInt() != 0) {
                throw IOException("USB command failed or returned invalid status")
            }
            return data
        } catch (e: Exception) {
            usable = false
            throw e
        }
    }
}

/** Sequential, bounded stream over a single explicitly opened external test medium. */
internal class UsbReadStream(
    private val bot: ReadOnlyBot,
    private val geometry: UsbGeometry,
    private val endExclusive: Long = geometry.blockCount,
    private val startLba: Long = 0L
) : InputStream() {
    init { require(startLba in 0 until geometry.blockCount && endExclusive in (startLba+1)..geometry.blockCount) }
    private var lba = startLba
    private var data = ByteArray(0)
    private var position = 0
    private var closed = false

    override fun read(): Int {
        val one = ByteArray(1)
        return if (read(one, 0, 1) == -1) -1 else one[0].toInt() and 0xff
    }

    override fun read(b: ByteArray, off: Int, len: Int): Int {
        if (closed) throw IOException("Stream closed")
        require(off >= 0 && len >= 0 && off <= b.size && len <= b.size - off)
        if (len == 0) return 0
        if (position == data.size) {
            if (lba == endExclusive) return -1
            val blocks = minOf((16384 / geometry.blockSize).toLong(), endExclusive - lba).toInt()
            data = bot.read(geometry, lba, blocks)
            lba += blocks
            position = 0
        }
        val count = minOf(len, data.size - position)
        data.copyInto(b, off, position, position + count)
        position += count
        return count
    }

    override fun close() { closed = true }
}
