package com.example.data.forensics.acquisition.usb

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.*
import org.junit.Test

class ReadOnlyBotTest {
    private class FakeTransport(
        private val last: Int = 2,
        private val sector: Int = 512,
        private val badStatus: Boolean = false,
        private val shortData: Boolean = false
    ) : BotReadTransport {
        val commands = mutableListOf<ByteArray>()
        private var status = false
        override fun sendCommand(bytes: ByteArray): Int {
            commands.add(bytes.copyOf())
            status = false
            return bytes.size
        }
        override fun receive(bytes: ByteArray): Int {
            val command = commands.last()
            val buffer = ByteBuffer.wrap(bytes)
            if (status) {
                buffer.order(ByteOrder.LITTLE_ENDIAN).putInt(0x53425355)
                    .putInt(ByteBuffer.wrap(command).order(ByteOrder.LITTLE_ENDIAN).getInt(4))
                    .putInt(if (badStatus) 1 else 0).put(0.toByte())
            } else {
                when (command[15].toInt() and 0xff) {
                    0x12 -> bytes.fill(0)
                    0x25 -> buffer.order(ByteOrder.BIG_ENDIAN).putInt(last).putInt(sector)
                    0x28 -> bytes.fill(0x5a.toByte())
                    else -> error("Unexpected command")
                }
                status = true
                if (shortData) return bytes.size - 1
            }
            return bytes.size
        }
    }

    @Test fun geometryAndSequentialReadHaveExactSize() {
        val transport = FakeTransport()
        val bot = ReadOnlyBot(transport)
        val geometry = bot.probe()
        assertEquals(1536L, geometry.sizeBytes)
        val output = UsbReadStream(bot, geometry).use { it.readBytes() }
        assertEquals(1536, output.size)
        assertTrue(output.all { it == 0x5a.toByte() })
        assertEquals(listOf(0x12, 0x25, 0x28), transport.commands.map { it[15].toInt() and 0xff })
        assertTrue(transport.commands.all { it.size == 31 && (it[12].toInt() and 0xff) == 0x80 && it[13].toInt() == 0 })
    }

    @Test fun supports4096ByteLogicalBlocksAndMultipleChunks() {
        val bot = ReadOnlyBot(FakeTransport(last = 4, sector = 4096))
        val geometry = bot.probe()
        assertEquals(20480L, geometry.sizeBytes)
        assertEquals(20480, UsbReadStream(bot, geometry).use { it.readBytes().size })
    }

    @Test fun rejectsUnsupportedGeometry() {
        assertThrows(IOException::class.java) { ReadOnlyBot(FakeTransport(last = -1)).probe() }
        assertThrows(IOException::class.java) { ReadOnlyBot(FakeTransport(sector = 2048)).probe() }
    }

    @Test fun badStatusInvalidatesSession() {
        val bot = ReadOnlyBot(FakeTransport(badStatus = true))
        assertThrows(IOException::class.java) { bot.probe() }
        assertThrows(IllegalStateException::class.java) { bot.probe() }
    }

    @Test fun shortTransferFailsClosed() {
        assertThrows(IOException::class.java) { ReadOnlyBot(FakeTransport(shortData = true)).probe() }
    }

    @Test fun rejectsOutOfBoundsAndOversizedReadsBeforeTransport() {
        val transport = FakeTransport()
        val bot = ReadOnlyBot(transport)
        val geometry = bot.probe()
        assertThrows(IllegalArgumentException::class.java) { bot.read(geometry, 3, 1) }
        assertThrows(IllegalArgumentException::class.java) { bot.read(geometry, 0, 33) }
        assertEquals(2, transport.commands.size)
    }
    @Test fun nonzeroRangeReadsOnlyRequestedSectors() {
        val transport=FakeTransport(last=100)
        val bot=ReadOnlyBot(transport)
        val geometry=bot.probe()
        assertEquals(33*512,UsbReadStream(bot,geometry,73,40).use { it.readBytes().size })
        val reads=transport.commands.filter { (it[15].toInt() and 255)==0x28 }.map { ByteBuffer.wrap(it).order(ByteOrder.BIG_ENDIAN) }
        assertEquals(listOf(40,72),reads.map { it.getInt(17) })
        assertEquals(listOf(32,1),reads.map { it.getShort(22).toInt() })
        assertThrows(IllegalArgumentException::class.java) { UsbReadStream(bot,geometry,40,40) }
    }
    @Test fun boundedPrefixDoesNotReadBeyondSelectedLba() {
        val transport = FakeTransport(last = 100)
        val bot = ReadOnlyBot(transport)
        val geometry = bot.probe()
        val stream = UsbReadStream(bot, geometry, 33)
        stream.use {
            assertEquals(33 * 512, it.readBytes().size)
            assertEquals(-1, it.read())
        }
        val reads = transport.commands.filter { (it[15].toInt() and 0xff) == 0x28 }
        assertEquals(2, reads.size)
        val first = ByteBuffer.wrap(reads[0]).order(ByteOrder.BIG_ENDIAN)
        val second = ByteBuffer.wrap(reads[1]).order(ByteOrder.BIG_ENDIAN)
        assertEquals(0, first.getInt(17))
        assertEquals(32, first.getShort(22).toInt())
        assertEquals(32, second.getInt(17))
        assertEquals(1, second.getShort(22).toInt())
        assertThrows(IllegalArgumentException::class.java) { UsbReadStream(bot, geometry, 102) }
    }
}
