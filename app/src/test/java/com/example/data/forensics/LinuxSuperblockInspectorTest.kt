package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.*
import org.junit.Test

class LinuxSuperblockInspectorTest {
    private fun ext(): ByteArray = ByteArray(64 * 1024).also { data ->
        val b = ByteBuffer.wrap(data, 1024, 1024).slice().order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(0, 16).putInt(4, 64).putInt(12, 20).putInt(16, 8)
        b.putInt(20, 1).putInt(24, 0).putInt(32, 64).putInt(40, 16)
        b.putShort(56, 0xef53.toShort()).putShort(58, 1).putInt(76, 1)
        b.putShort(88, 256).putInt(96, 0x40)
        "TEST_EXT".toByteArray().copyInto(data, 1024 + 120)
    }

    private fun f2fs(): ByteArray = ByteArray(64 * 4096).also { data ->
        val b = ByteBuffer.wrap(data, 1024, 1148).slice().order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(0, 0xf2f52010.toInt()).putShort(4, 1).putShort(6, 15)
        b.putInt(8, 9).putInt(12, 3).putInt(16, 12).putInt(20, 2)
        b.putLong(36, 64).putInt(44, 8).putInt(48, 12)
        listOf(1,1,1,1,8).forEachIndexed { i, n -> b.putInt(52+i*4, n) }
        listOf(4,4,8,12,16,20).forEachIndexed { i, n -> b.putInt(72+i*4, n) }
        b.putInt(96, 3)
        "TEST_F2FS".toByteArray(Charsets.UTF_16LE).copyInto(data, 1024 + 124)
        data.copyOfRange(1024, 1024+1148).copyInto(data, 5120)
    }

    @Test fun ext4DetectedInRawDiskReport() {
        val result = DiskImageAnalyzer.analyze(ByteArrayEvidenceReader(ext()), signatureScanLimit = 0)
        val fs = result.filesystems.single()
        assertEquals("EXT4", fs.fsType)
        assertEquals("TEST_EXT", fs.volumeLabel)
        assertTrue(fs.detail.contains("Blocks=64"))
        assertEquals(2, fs.sectorsPerCluster)
    }
    @Test fun extMagicAloneDoesNotProveExt4() {
        val data = ext()
        ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).putInt(1024+96, 0)
        assertEquals("EXT2/3/4", LinuxSuperblockInspector.inspect(ByteArrayEvidenceReader(data),0,0,data.size.toLong())?.fsType)
    }
    @Test fun detectsExtTruncationWithinPartition() {
        val data = ext()
        val r = LinuxSuperblockInspector.inspect(ByteArrayEvidenceReader(data),1,0,1200)!!
        assertTrue(r.warning!!.contains("مقطوع"))
    }
    @Test fun invalidExtGeometryAndSizeWarn() {
        val data = ext()
        ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).putInt(1024+4, Int.MAX_VALUE).putInt(1024+88, 0)
        val r = LinuxSuperblockInspector.inspect(ByteArrayEvidenceReader(data),1,0,data.size.toLong())!!
        assertTrue(r.warning!!.contains("يتجاوز"))
        assertTrue(r.warning!!.contains("inode"))
    }
    @Test fun f2fsPrimaryAndBackupDetected() {
        val data = f2fs()
        val r = DiskImageAnalyzer.analyze(ByteArrayEvidenceReader(data),signatureScanLimit=0).filesystems.single()
        assertEquals("F2FS", r.fsType)
        assertEquals("TEST_F2FS", r.volumeLabel)
        assertTrue(r.detail.contains("RootInode=3"))
        assertFalse(r.warning!!.contains("اختلاف"))
    }
    @Test fun f2fsBackupOnlyAndDisagreementWarn() {
        val data = f2fs()
        data[1024] = 0
        val r = LinuxSuperblockInspector.inspect(ByteArrayEvidenceReader(data),0,0,data.size.toLong())!!
        assertTrue(r.warning!!.contains("النسخة الثانية فقط"))
        val other = f2fs()
        other[5120+96] = 4
        val d = LinuxSuperblockInspector.inspect(ByteArrayEvidenceReader(other),0,0,other.size.toLong())!!
        assertTrue(d.warning!!.contains("اختلاف"))
    }
    @Test fun neverReadsPastPartitionOrOverflowingOffset() {
        val data = ext()
        val reader = object : EvidenceReader {
            override val totalSize = data.size.toLong()
            override val isSeekable = true
            override fun readAt(offset: Long, length: Int): ByteArray {
                assertTrue(offset >= 0 && offset + length <= 1100)
                return data.copyOfRange(offset.toInt(), offset.toInt()+length)
            }
            override fun close() {}
        }
        assertNotNull(LinuxSuperblockInspector.inspect(reader,1,0,1100))
        assertNull(LinuxSuperblockInspector.inspect(reader,1,Long.MAX_VALUE,Long.MAX_VALUE))
    }
    @Test fun unknownImageIsNotClassified() {
        assertNull(LinuxSuperblockInspector.inspect(ByteArrayEvidenceReader(ByteArray(8192)),0,0,8192))
    }
}
