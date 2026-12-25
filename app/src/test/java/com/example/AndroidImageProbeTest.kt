package com.example

import com.example.data.forensics.AndroidImageProbe
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder

class AndroidImageProbeTest {
    @get:Rule val folder = TemporaryFolder()
    @Test fun detectsAtPartitionOffsetWithoutChangingImage() {
        val bytes = ByteArray(8192)
        bytes[2048 + 1080] = 0x53
        bytes[2048 + 1081] = 0xef.toByte()
        val file = folder.newFile().apply { writeBytes(bytes) }
        assertEquals("ext-family", AndroidImageProbe.inspect(file, 2048).single().filesystem)
        assertTrue(AndroidImageProbe.inspect(file).isEmpty())
        assertTrue(AndroidImageProbe.inspect(file, 2048, 1081).isEmpty())
        assertEquals(1, AndroidImageProbe.inspect(file, 2048, 1082).size)
        assertArrayEquals(bytes, file.readBytes())
    }
    @Test fun detectsF2fsAndHandlesTruncation() {
        val bytes = ByteArray(1028)
        byteArrayOf(0x10, 0x20, 0xf5.toByte(), 0xf2.toByte()).copyInto(bytes, 1024)
        val file = folder.newFile().apply { writeBytes(bytes) }
        assertEquals("F2FS", AndroidImageProbe.inspect(file).single().filesystem)
        file.writeBytes(bytes.copyOf(1027))
        assertTrue(AndroidImageProbe.inspect(file).isEmpty())
        assertTrue(runCatching { AndroidImageProbe.inspect(file, Long.MAX_VALUE) }.isFailure)
    }
}
