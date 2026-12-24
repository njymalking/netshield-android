package com.example

import com.example.data.forensics.ExtSuperblockInspector
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.nio.ByteBuffer
import java.nio.ByteOrder

class ExtSuperblockInspectorTest {
    @get:Rule val folder = TemporaryFolder()
    @Test fun geometryAndTruncation() {
        val raw = ByteArray(4096)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        b.putShort(1080, 0xef53.toShort())
        b.putInt(1028, 10)
        b.putInt(1056, 8)
        b.putInt(1064, 8)
        b.putInt(1100, 1)
        b.putShort(1112, 256.toShort())
        b.putInt(1120, 0x40)
        val file = folder.newFile().apply { writeBytes(raw) }
        val result = ExtSuperblockInspector.inspect(file)
        assertEquals(1024L, result.blockSize)
        assertEquals(256, result.inodeSize)
        assertEquals(10L, result.blocks)
        assertTrue(result.extents)
        assertTrue(result.exceedsImage)
        assertArrayEquals(raw, file.readBytes())
        assertTrue(runCatching { ExtSuperblockInspector.inspect(file, 0, 2047) }.isFailure)
        assertTrue(ExtSuperblockInspector.inspect(file, 0, 2048).exceedsImage)
        file.writeBytes(raw.copyOf(2047))
        assertTrue(runCatching { ExtSuperblockInspector.inspect(file) }.isFailure)
    }
}
