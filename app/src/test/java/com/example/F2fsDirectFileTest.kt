package com.example
import com.example.data.forensics.*
import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class F2fsDirectFileTest {
    @Test fun directContentAndOwnershipRejection() {
        val g=F2fsCheckpointInspector.Layout(8192,15,512,1536,2560,3584,4096,8,3,1,2,"test",0,0,"NOT_PRESENT")
        val header=ByteArray(4096)
        ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN).putInt(132,1)
        val inode=ByteArray(4096); val n=ByteBuffer.wrap(inode).order(ByteOrder.LITTLE_ENDIAN)
        n.putShort(0,0x8000.toShort()); n.putInt(12,1); n.putLong(16,3); n.putLong(24,2)
        n.putInt(360,4608); n.putInt(4072,5); n.putInt(4076,5)
        val summary=ByteArray(4096); val s=ByteBuffer.wrap(summary).order(ByteOrder.LITTLE_ENDIAN)
        s.putInt(0,5); summary[4]=7
        val payload=ByteArray(4096); "abc".toByteArray().copyInto(payload)
        val read:(Long)->ByteArray={ block -> when(block) { 3585L -> summary; 4608L -> payload; else -> error("Unexpected read") } }
        val content=F2fsDirectFile.inspect(inode,5,7,4096,g,header,{true},read)
        assertEquals(listOf(4608L),content.blocks)
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",content.sha256)
        assertTrue(runCatching { F2fsDirectFile.inspect(inode,5,7,4096,g,header,{false},read) }.isFailure)
        assertTrue(runCatching { F2fsDirectFile.inspect(inode,5,7,4096,g,header,{it!=4096L},read) }.isFailure)
        n.putLong(24,3)
        assertTrue(runCatching { F2fsDirectFile.inspect(inode,5,7,4096,g,header,{true},read) }.isFailure)
        n.putLong(24,2)
        ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN).putInt(132,0x201)
        assertTrue(runCatching { F2fsDirectFile.inspect(inode,5,7,4096,g,header,{true},read) }.isFailure)
        ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN).putInt(132,1)
        summary[4]=8
        assertTrue(runCatching { F2fsDirectFile.inspect(inode,5,7,4096,g,header,{true},read) }.isFailure)
        summary[4]=7
        ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN).putInt(84,1)
        assertTrue(runCatching { F2fsDirectFile.inspect(inode,5,7,4096,g,header,{true},read) }.isFailure)
    }
}
