package com.example

import com.example.data.forensics.*
import org.junit.Test
import org.junit.Assert.*
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.io.File
import org.json.JSONObject

@org.junit.runner.RunWith(org.robolectric.RobolectricTestRunner::class)
@org.robolectric.annotation.Config(sdk = [33])
class ExtDeletedRecoveryTest {
    @get:Rule val folder=TemporaryFolder()
    private fun fixture(reallocated: Boolean): ByteArray {
        val raw=ByteArray(65*1024)
        val b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        fun crc(data: ByteArray,seed: Long=0xffffffffL)=ExtMetadataChecksum.crc32c(data,seed=seed)
        fun le32(v: Int)=ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(v).array()
        b.putInt(1024,16); b.putInt(1028,65); b.putInt(1044,1); b.putInt(1056,64); b.putInt(1064,16)
        b.putShort(1080,0xef53.toShort()); b.putInt(1100,1); b.putShort(1112,128); b.putInt(1120,0x42)
        b.putInt(1124,0x400); raw[1024+373]=1
        val seed=crc(raw.copyOfRange(1128,1144))
        b.putInt(2048,3); b.putInt(2052,4); b.putInt(2056,5)
        raw[3072]=0x3f
        if(reallocated) raw[3074]=8
        raw[4096]=2
        b.putShort(2072,crc(raw.copyOfRange(3072,3080),seed).toShort())
        b.putShort(2074,crc(raw.copyOfRange(4096,4098),seed).toShort())
        b.putShort(2078,crc(raw.copyOfRange(2048,2080),crc(le32(0),seed)).toShort())
        val i=5120+10*128
        b.putShort(i,0x8000.toShort()); b.putInt(i+4,3); b.putInt(i+20,123)
        b.putInt(i+32,0x80000); b.putInt(i+100,7)
        b.putShort(i+40,0xf30a.toShort()); b.putShort(i+42,1); b.putShort(i+44,4)
        b.putShort(i+56,1); b.putInt(i+60,20)
        b.putShort(i+124,crc(raw.copyOfRange(i,i+128),crc(le32(7),crc(le32(11),seed))).toShort())
        b.putInt(2044,crc(raw.copyOfRange(1024,2044)).toInt())
        "abc".toByteArray().copyInto(raw,20*1024)
        return raw
    }
    @Test fun recoversCandidateAndRejectsReallocatedBlock() {
        for(reallocated in listOf(false,true)) {
            val raw=fixture(reallocated)
            val image=folder.newFile().apply { writeBytes(raw) }
            val root=folder.newFolder()
            withImageFile(image) { source ->
                val c=ExtDeletedInodeInspector.inspect(source,0,raw.size.toLong()).candidates.single()
                val selected=ExtDeletedRecovery.Selection(null,0,raw.size.toLong(),ImageFingerprint.sha256(source).second,c)
                assertTrue(runCatching { ExtDeletedRecovery.acquire(root,source,selected.copy(imageSha256="0".repeat(64)),"LAB") }.isFailure)
                if(reallocated) {
                    assertTrue(runCatching { ExtDeletedRecovery.acquire(root,source,selected,"LAB") }.isFailure)
                    assertTrue(root.listFiles()!!.isEmpty())
                } else {
                    val record=ExtDeletedRecovery.acquire(root,source,selected,"LAB")
                    assertEquals("abc",File(root,record.id+"/evidence.bin").readText())
                    assertEquals(record,ExternalAcquisitionArchive.verify(root,record.id))
                    val meta=JSONObject(File(root,record.id+"/acquisition.json").readText())
                    assertEquals("EXT_IMAGE_DELETED_CANDIDATE",meta.getString("method"))
                    assertEquals(selected.imageSha256,meta.getString("imageSha256"))
                }
            }
            assertArrayEquals(raw,image.readBytes())
        }
    }
}
