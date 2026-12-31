package com.example

import com.example.data.forensics.GptImageInspector
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32

class GptMalformedGeometryTest {
    @get:Rule val folder = TemporaryFolder()
    @Test fun rejectsEntryArrayOverlappingUsableSpace() {
        val raw = ByteArray(8192)
        val h = ByteArray(512)
        "EFI PART".toByteArray().copyInto(h)
        val b = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(8, 0x10000)
        b.putInt(12, 92)
        b.putLong(24, 1)
        b.putLong(32, 15)
        b.putLong(40, 3)
        b.putLong(48, 13)
        b.putLong(72, 3)
        b.putInt(80, 4)
        b.putInt(84, 128)
        b.putInt(88, CRC32().apply { update(ByteArray(512)) }.value.toInt())
        b.putInt(16, CRC32().apply { update(h.copyOf(92)) }.value.toInt())
        h.copyInto(raw, 512)
        val file = folder.newFile().apply { writeBytes(raw) }
        assertNull(GptImageInspector.inspect(file).primary)
        assertArrayEquals(raw, file.readBytes())
    }
}
