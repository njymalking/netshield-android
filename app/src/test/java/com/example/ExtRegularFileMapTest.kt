package com.example
import com.example.data.forensics.ExtRegularFileMap
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Test
import org.junit.Assert.*

class ExtRegularFileMapTest {
    private fun inode(entries: Int): ByteBuffer = ByteBuffer.allocate(128).order(ByteOrder.LITTLE_ENDIAN).apply {
        putShort(40,0xf30a.toShort()); putShort(42,entries.toShort()); putShort(44,4)
    }
    private fun extent(b: ByteBuffer, index: Int, logical: Int, length: Int, physical: Int) {
        val p=52+index*12
        b.putInt(p,logical); b.putShort(p+4,length.toShort()); b.putInt(p+8,physical)
    }
    @Test fun holesAndUnwrittenHaveLogicalZeroSemantics() {
        val b=inode(2)
        extent(b,0,1,1,5); extent(b,1,3,0x8001,6)
        val result=ExtRegularFileMap.map(b,5,16) { error("Unexpected external node") }
        assertEquals(listOf(null,5L,null,6L,null),result.map { it.physical })
        assertEquals(listOf(true,false,true,true,true),result.map { it.zero })
    }
    @Test fun acceptsLargerAndEntirelySparseFiles() {
        val b=inode(1)
        extent(b,0,0,1024,32)
        assertEquals(1024,ExtRegularFileMap.map(b,1024,2048) { error("Unexpected node") }.size)
        assertTrue(ExtRegularFileMap.map(inode(0),8192,32) { error("Unexpected node") }.all { it.zero && it.physical==null })
    }
    @Test fun rejectsOverlapBoundsAndOrdering() {
        val b=inode(2)
        extent(b,0,0,2,5); extent(b,1,1,1,8)
        assertTrue(runCatching { ExtRegularFileMap.map(b,4,16) { error("Unexpected node") } }.isFailure)
        extent(b,1,2,1,6)
        assertTrue(runCatching { ExtRegularFileMap.map(b,4,16) { error("Unexpected node") } }.isFailure)
        extent(b,1,2,3,8)
        assertTrue(runCatching { ExtRegularFileMap.map(b,4,16) { error("Unexpected node") } }.isFailure)
        extent(b,1,2,1,16)
        assertTrue(runCatching { ExtRegularFileMap.map(b,4,16) { error("Unexpected node") } }.isFailure)
    }
}
