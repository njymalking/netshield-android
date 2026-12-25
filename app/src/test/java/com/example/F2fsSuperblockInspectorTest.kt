package com.example

import com.example.data.forensics.F2fsSuperblockInspector
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.nio.ByteBuffer
import java.nio.ByteOrder

class F2fsSuperblockInspectorTest {
    @get:Rule val folder = TemporaryFolder()
    @Test fun redundantCopiesAndTruncation() {
        val raw = ByteArray(8192)
        for (offset in listOf(1024, 5120)) {
            val b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
            b.putInt(offset, 0xf2f52010.toInt())
            b.putInt(offset + 8, 9)
            b.putInt(offset + 12, 3)
            b.putInt(offset + 16, 12)
            b.putInt(offset + 20, 9)
            b.putLong(offset + 36, 4096)
            b.putInt(offset + 48, 8)
        }
        val file = folder.newFile().apply { writeBytes(raw) }
        val result = F2fsSuperblockInspector.inspect(file)
        assertEquals(true, result.copiesAgree)
        assertEquals(4096L, result.primary!!.blockSize)
        assertTrue(result.primary!!.exceedsImage)
        assertArrayEquals(raw, file.readBytes())
        raw[5120] = 0
        file.writeBytes(raw)
        assertNull(F2fsSuperblockInspector.inspect(file).secondary)
        file.writeBytes(raw.copyOf(1027))
        assertNull(F2fsSuperblockInspector.inspect(file).primary)
    }
}
