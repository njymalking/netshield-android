package com.example
import com.example.data.forensics.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.nio.ByteBuffer
import java.nio.ByteOrder

class ExtRootDirectoryInspectorTest {
    @get:Rule val folder = TemporaryFolder()
    private fun fixture(): ByteArray {
        val raw = ByteArray(8192)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(1024, 16); b.putInt(1028, 8); b.putInt(1056, 8); b.putInt(1064, 16)
        b.putShort(1080, 0xef53.toShort()); b.putInt(1100, 1); b.putShort(1112, 128); b.putInt(1120, 0x42)
        b.putInt(2056, 3)
        val i = 3072 + 128
        b.putShort(i, 0x4000); b.putInt(i+4, 1024); b.putInt(i+32, 0x80000)
        b.putShort(i+40, 0xf30a.toShort()); b.putShort(i+42, 1); b.putShort(i+44, 4)
        b.putShort(i+56, 1); b.putInt(i+60, 5)
        b.putInt(5120, 2); b.putShort(5124, 12); raw[5126]=1; raw[5127]=2; raw[5128]=46
        b.putInt(5132, 3); b.putShort(5136, 1012); raw[5138]=4; raw[5139]=1
        "test".toByteArray().copyInto(raw,5140)
        return raw
    }
    @Test fun readsBoundedDirectoryWithoutWriting() {
        val raw=fixture()
        val file=folder.newFile().apply { writeBytes(raw) }
        withImageFile(file) { source ->
            assertEquals(listOf(".", "test"), ExtRootDirectoryInspector.inspect(source,0,8192).entries.map { it.name })
            assertTrue(runCatching { ExtRootDirectoryInspector.inspect(source,0,5120) }.isFailure)
        }
        assertArrayEquals(raw,file.readBytes())
    }
    @Test fun readsMultipleBlocksAndRejectsOverlap() {
        val raw = fixture()
        val b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val i = 3072 + 128
        b.putInt(i+4,2048)
        b.putShort(i+42,2)
        b.putInt(i+64,1)
        b.putShort(i+68,1)
        b.putInt(i+72,6)
        b.putInt(6144,4); b.putShort(6148,1024); raw[6150]=1; raw[6151]=1; raw[6152]=120
        val file=folder.newFile().apply { writeBytes(raw) }
        withImageFile(file) { assertEquals(listOf(".", "test", "x"), ExtRootDirectoryInspector.inspect(it,0,8192).entries.map { e -> e.name }) }
        b.putInt(i+72,5); file.writeBytes(raw)
        withImageFile(file) { assertTrue(runCatching { ExtRootDirectoryInspector.inspect(it,0,8192) }.isFailure) }
    }
    @Test fun readsExternalExtentLeaf() {
        val raw=fixture()
        val b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val i=3072+128
        b.putShort(i+46,1); b.putInt(i+56,4); b.putInt(i+60,0)
        b.putShort(4096,0xf30a.toShort()); b.putShort(4098,1); b.putShort(4100,84)
        b.putShort(4112,1); b.putInt(4116,5)
        val file=folder.newFile().apply { writeBytes(raw) }
        withImageFile(file) { assertEquals(listOf(".", "test"),ExtRootDirectoryInspector.inspect(it,0,8192).entries.map { e -> e.name }) }
        assertArrayEquals(raw,file.readBytes())
    }
    @Test fun fingerprintsSupportedFileWithoutExtraction() {
        val raw=fixture()
        val b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val i=3072+256
        b.putShort(i,0x8000.toShort()); b.putInt(i+4,3); b.putInt(i+32,0x80000)
        b.putShort(i+40,0xf30a.toShort()); b.putShort(i+42,1); b.putShort(i+44,4)
        b.putShort(i+56,1); b.putInt(i+60,6)
        "abc".toByteArray().copyInto(raw,6144)
        val file=folder.newFile().apply { writeBytes(raw) }
        withImageFile(file) {
            val entry=ExtRootDirectoryInspector.inspect(it,0,8192,true).entries.single()
            assertEquals("/test",entry.path)
            assertEquals(3L,entry.size)
            assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",entry.sha256)
        }
        assertArrayEquals(raw,file.readBytes())
    }
    @Test fun freeInodeIsNotFingerprinted() {
        val raw=fixture()
        val b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(2052,7)
        raw[7168]=2
        val file=folder.newFile().apply { writeBytes(raw) }
        withImageFile(file) {
            val entry=ExtRootDirectoryInspector.inspect(it,0,8192,true).entries.single()
            assertEquals("FREE",entry.inodeAllocation)
            assertNull(entry.sha256)
            assertTrue(entry.warning!!.contains("Unallocated"))
        }
    }
    @Test fun cancellationStopsRead() {
        val file=folder.newFile().apply { writeBytes(fixture()) }
        withImageFile(file) {
            assertTrue(runCatching { ExtRootDirectoryInspector.inspect(it,0,8192,true, cancelled = { true }) }.exceptionOrNull() is java.util.concurrent.CancellationException)
        }
    }
    @Test fun verifiedExtractionRequiresAllocationAndMatchingImage() {
        val raw=fixture()
        val b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(2048,7); b.putInt(2052,7); raw[7168]=0x66
        val i=3072+256
        b.putShort(i,0x8000.toShort()); b.putInt(i+4,3); b.putInt(i+32,0x80000)
        b.putShort(i+40,0xf30a.toShort()); b.putShort(i+42,1); b.putShort(i+44,4)
        b.putShort(i+56,1); b.putInt(i+60,6)
        "abc".toByteArray().copyInto(raw,6144)
        val file=folder.newFile().apply { writeBytes(raw) }
        val output=java.io.File(folder.root,"extracted.bin")
        withImageFile(file) {
            val entry=ExtRootDirectoryInspector.inspect(it,0,8192,true).entries.single()
            val imageHash=ImageFingerprint.sha256(it).second
            assertTrue(runCatching { ExtVerifiedExtraction.extract(it,0,8192,"0".repeat(64),entry,output) }.isFailure)
            assertFalse(output.exists())
            val receipt=ExtVerifiedExtraction.extract(it,0,8192,imageHash,entry,output)
            assertEquals(entry.sha256,receipt.sha256)
            assertArrayEquals("abc".toByteArray(),output.readBytes())
            assertTrue(runCatching { ExtVerifiedExtraction.extract(it,0,8192,imageHash,entry,output) }.isFailure)
        }
        assertArrayEquals(raw,file.readBytes())
    }
    @Test fun sparseFileExtractionZeroFillsAndNeverReadsUnwrittenContents() {
        val raw=fixture()
        val b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(2048,7); b.putInt(2052,7); raw[7168]=0x76
        val i=3072+256
        b.putShort(i,0x8000.toShort()); b.putInt(i+4,3072); b.putInt(i+32,0x80000)
        b.putShort(i+40,0xf30a.toShort()); b.putShort(i+42,2); b.putShort(i+44,4)
        b.putInt(i+52,1); b.putShort(i+56,1); b.putInt(i+60,6)
        b.putInt(i+64,2); b.putShort(i+68,0x8001.toShort()); b.putInt(i+72,4)
        raw.fill(65,6144,7168); raw.fill(90,4096,5120)
        val expected=ByteArray(3072).apply { fill(65,1024,2048) }
        val file=folder.newFile().apply { writeBytes(raw) }
        val output=java.io.File(folder.root,"sparse.bin")
        withImageFile(file) {
            val entry=ExtRootDirectoryInspector.inspect(it,0,8192,true).entries.single()
            assertEquals(1,entry.holeBlocks); assertEquals(1,entry.unwrittenBlocks)
            assertEquals("ALLOCATED",entry.dataAllocation)
            ExtVerifiedExtraction.extract(it,0,8192,ImageFingerprint.sha256(it).second,entry,output)
            assertArrayEquals(expected,output.readBytes())
        }
        assertArrayEquals(raw,file.readBytes())
    }
    @Test fun rejectsMalformedRecord() {
        val raw=fixture(); raw[5124]=0
        val file=folder.newFile().apply { writeBytes(raw) }
        withImageFile(file) { assertTrue(runCatching { ExtRootDirectoryInspector.inspect(it,0,8192) }.isFailure) }
    }
}
