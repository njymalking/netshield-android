package com.example
import com.example.data.forensics.ExtExtentMap
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Test
import org.junit.Assert.*
class ExtExtentMapTest {
    @Test fun rejectsHolesUnwrittenAndOutOfRange() {
        val b=ByteBuffer.allocate(128).order(ByteOrder.LITTLE_ENDIAN)
        b.putShort(40,0xf30a.toShort()); b.putShort(42,1); b.putShort(44,4)
        b.putShort(56,2); b.putInt(60,5)
        assertEquals(listOf(5L,6L),ExtExtentMap.directoryBlocks(b,2,8))
        assertTrue(runCatching { ExtExtentMap.directoryBlocks(b,2,6) }.isFailure)
        b.putInt(52,1)
        assertTrue(runCatching { ExtExtentMap.directoryBlocks(b,2,8) }.isFailure)
        b.putInt(52,0); b.putShort(56,0x8002.toShort())
        assertTrue(runCatching { ExtExtentMap.directoryBlocks(b,2,8) }.isFailure)
    }
}
