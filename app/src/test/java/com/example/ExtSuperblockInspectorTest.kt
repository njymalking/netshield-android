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
    @Test fun checksumVectorAndCorruption() {
        assertEquals(0x1cf96d7cL,com.example.data.forensics.ExtMetadataChecksum.crc32c("123456789".toByteArray()))
        val raw=ByteArray(8192)
        val b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        b.putShort(1080,0xef53.toShort()); b.putInt(1028,8)
        b.putInt(1056,8); b.putInt(1064,16); b.putInt(1100,1); b.putShort(1112,128)
        b.putInt(1124,0x400); raw[1024+373]=1
        b.putInt(2044,com.example.data.forensics.ExtMetadataChecksum.crc32c(raw.copyOfRange(1024,2044)).toInt())
        val file=folder.newFile().apply { writeBytes(raw) }
        assertEquals("VALID",ExtSuperblockInspector.inspect(file).checksum)
        raw[1500]=1; file.writeBytes(raw)
        assertEquals("INVALID",ExtSuperblockInspector.inspect(file).checksum)
        assertTrue(runCatching { com.example.data.forensics.withImageFile(file) {
            com.example.data.forensics.ExtDeletedInodeInspector.inspect(it,0,8192)
        } }.isFailure)
        raw[1024+373]=2; file.writeBytes(raw)
        assertEquals("UNSUPPORTED",ExtSuperblockInspector.inspect(file).checksum)
    }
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
