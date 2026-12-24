package com.example
import com.example.data.forensics.ExtExtentMap
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.*
import org.junit.Test

class ExtExtentTreeTest {
    private fun header(b: ByteBuffer, p: Int, depth: Int, max: Int) {
        b.putShort(p,0xf30a.toShort()); b.putShort(p+2,1); b.putShort(p+4,max.toShort()); b.putShort(p+6,depth.toShort())
    }
    private fun buffer(n: Int) = ByteBuffer.allocate(n).order(ByteOrder.LITTLE_ENDIAN)
    @Test fun readsTwoLevelsAndRejectsCorruption() {
        val inode=buffer(128); header(inode,40,2,4); inode.putInt(56,3)
        val index=buffer(1024); header(index,0,1,84); index.putInt(16,4)
        val leaf=buffer(1024); header(leaf,0,0,84); leaf.putShort(16,2); leaf.putInt(20,5)
        fun read(n: Long): ByteArray = when(n) { 3L -> index.array(); 4L -> leaf.array(); else -> error("unexpected") }
        assertEquals(listOf(5L,6L),ExtExtentMap.directoryBlocks(inode,2,10,::read))
        index.putInt(16,3)
        assertTrue(runCatching { ExtExtentMap.directoryBlocks(inode,2,10,::read) }.isFailure)
        index.putInt(16,4); leaf.putInt(20,9)
        assertTrue(runCatching { ExtExtentMap.directoryBlocks(inode,2,10,::read) }.isFailure)
        leaf.putInt(20,4)
        assertTrue(runCatching { ExtExtentMap.directoryBlocks(inode,2,10,::read) }.isFailure)
    }
}
