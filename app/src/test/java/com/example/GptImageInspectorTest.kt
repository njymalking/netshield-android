package com.example

import com.example.data.forensics.GptImageInspector
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32

class GptImageInspectorTest {
    @get:Rule val folder = TemporaryFolder()
    @Test fun validatesHeaderAndArrayAndDetectsTampering() {
        val raw = ByteArray(512 * 16)
        fun crc(data: ByteArray) = CRC32().apply { update(data) }.value.toInt()
        val entry = ByteArray(512)
        entry[0] = 1
        val e = ByteBuffer.wrap(entry).order(ByteOrder.LITTLE_ENDIAN)
        e.putLong(32, 3)
        e.putLong(40, 13)
        "userdata".toByteArray(Charsets.UTF_16LE).copyInto(entry, 56)
        entry.copyInto(raw, 1024)
        entry.copyInto(raw, 14 * 512)
        for ((lba, alt, entries) in listOf(Triple(1,15,2), Triple(15,1,14))) {
            val h = ByteArray(512)
            "EFI PART".toByteArray().copyInto(h)
            val b = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN)
            b.putInt(8, 0x10000)
            b.putInt(12, 92)
            b.putLong(24,lba.toLong())
            b.putLong(32,alt.toLong())
            b.putLong(40,3)
            b.putLong(48,13)
            b.putLong(72,entries.toLong())
            b.putInt(80,4)
            b.putInt(84,128)
            b.putInt(88,crc(entry))
            b.putInt(16,crc(h.copyOf(92)))
            h.copyInto(raw,lba*512)
        }
        val file = folder.newFile().apply { writeBytes(raw) }
        val result = GptImageInspector.inspect(file)
        assertEquals(true,result.primary!!.headerCrcValid)
        assertEquals(true,result.primary!!.entriesCrcValid)
        assertEquals(true,result.backup!!.entriesCrcValid)
        assertArrayEquals(raw,file.readBytes())
        assertEquals("userdata", result.partitions.single().name)
        assertEquals(3L, result.partitions.single().firstLba)
        assertTrue(result.partitions.single().withinImage)
        raw[1024] = 2
        file.writeBytes(raw)
        assertEquals(false,GptImageInspector.inspect(file).primary!!.entriesCrcValid)
        file.writeBytes(raw.copyOf(1024))
        assertNull(GptImageInspector.inspect(file).primary!!.entriesCrcValid)
        assertNull(GptImageInspector.inspect(file).backup)
    }
}
