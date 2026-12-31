package com.example
import com.example.data.forensics.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.nio.ByteBuffer
import java.nio.ByteOrder

class ExtDeletedInodeInspectorTest {
    @get:Rule val folder=TemporaryFolder()
    private fun fixture(): ByteArray {
        val raw=ByteArray(8192)
        val b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(1024,16); b.putInt(1028,8); b.putInt(1056,8); b.putInt(1064,16)
        b.putShort(1080,0xef53.toShort()); b.putInt(1100,1); b.putShort(1112,128); b.putInt(1120,0x42)
        b.putInt(2052,7); b.putInt(2056,3)
        fun stale(n: Int, links: Short, deletion: Int) {
            val i=3072+(n-1)*128
            b.putShort(i,0x8000.toShort()); b.putInt(i+4,123)
            b.putInt(i+20,deletion); b.putShort(i+26,links); b.putInt(i+32,0x80000)
            b.putShort(i+40,0xf30a.toShort())
        }
        stale(11,0,100); stale(12,0,101); stale(13,1,102); stale(14,0,0)
        raw[7169]=8 // inode 12 allocated
        return raw
    }
    @Test fun independentScanFindsOnlyFreeUnlinkedStaleRecord() {
        val raw=fixture()
        val file=folder.newFile().apply { writeBytes(raw) }
        withImageFile(file) {
            val result=ExtDeletedInodeInspector.inspect(it,0,8192)
            assertEquals(6,result.scanned)
            assertEquals(5,result.free)
            assertEquals(0,result.unavailable)
            assertNull(result.nextInode)
            val c=result.candidates.single()
            assertEquals(11L,c.inode); assertEquals(123L,c.size)
            assertEquals(100L,c.deletionEpoch); assertTrue(c.extentHeaderPresent)
            assertEquals(4352L,c.inodeByteOffset)
            val page=ExtDeletedInodeInspector.inspect(it,0,8192,maxScan=2)
            assertEquals(13L,page.nextInode)
        }
        assertArrayEquals(raw,file.readBytes())
    }
    @Test fun unavailableBitmapAndDirtyJournalAreNotFreeEvidence() {
        val raw=fixture()
        val b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        b.putShort(2066,1)
        val file=folder.newFile().apply { writeBytes(raw) }
        withImageFile(file) {
            val result=ExtDeletedInodeInspector.inspect(it,0,8192)
            assertEquals(6,result.unavailable); assertTrue(result.candidates.isEmpty())
        }
        b.putInt(1120,0x46); file.writeBytes(raw)
        withImageFile(file) {
            assertTrue(runCatching { ExtDeletedInodeInspector.inspect(it,0,8192) }.isFailure)
        }
    }
}
