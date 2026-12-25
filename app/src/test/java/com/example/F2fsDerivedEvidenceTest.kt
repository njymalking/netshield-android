package com.example

import com.example.data.forensics.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.RandomAccessFile
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.io.ByteArrayOutputStream
import org.json.JSONObject

@RunWith(RobolectricTestRunner::class)
@Config(sdk=[33])
class F2fsDerivedEvidenceTest {
    @get:Rule val folder=TemporaryFolder()
    private fun view(bytes: ByteArray)=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
    private val sha="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    private fun fixture(): File {
        val file=folder.newFile()
        RandomAccessFile(file,"rw").use { f ->
            f.setLength(8192L*4096)
            fun put(block: Long,raw: ByteArray) { f.seek(block*4096); f.write(raw) }
            val sb=ByteArray(3072); val b=view(sb)
            b.putInt(0,0xf2f52010.toInt()); b.putInt(8,9); b.putInt(12,3); b.putInt(16,12); b.putInt(20,9)
            b.putLong(36,8192); b.putInt(48,15)
            listOf(2,2,2,1,8).forEachIndexed { i,v -> b.putInt(52+i*4,v) }
            b.putInt(72,512); listOf(512,1536,2560,3584,4096).forEachIndexed { i,v -> b.putInt(76+i*4,v) }
            b.putInt(96,3); b.putInt(100,1); b.putInt(104,2)
            f.seek(1024); f.write(sb); f.seek(5120); f.write(sb)
            for(index in 1..2) {
                val cp=ByteArray(4096); val h=view(cp)
                h.putLong(0,index.toLong()); h.putLong(8,3000); h.putLong(16,2)
                h.putInt(32,4); h.putInt(132,5); h.putInt(136,6); h.putInt(140,1)
                h.putInt(144,1); h.putInt(148,1); h.putInt(152,6)
                h.putInt(156,64); h.putInt(160,64); h.putInt(164,4092)
                h.putInt(4092,F2fsCheckpointInspector.checkpointCrc(cp,4092).toInt())
                val start=512L+(index-1)*512
                put(start,cp); put(start+5,cp)
                put(start+1,ByteArray(4096))
            }
            val nat=ByteArray(4096); val n=view(nat)
            nat[45]=7; n.putInt(46,5); n.putInt(50,4096)
            put(2560,nat)
            val sit=ByteArray(4096); val t=view(sit)
            t.putShort(0,1); sit[2]=0x80.toByte()
            t.putShort(74,1); sit[76]=0x80.toByte()
            put(1536,sit)
            val node=ByteArray(4096); val i=view(node)
            i.putShort(0,0x8000.toShort()); i.putInt(12,1); i.putLong(16,3)
            i.putLong(24,2); i.putInt(360,4608); i.putInt(4072,5); i.putInt(4076,5)
            put(4096,node)
            val summary=ByteArray(4096); view(summary).putInt(0,5); summary[4]=7
            put(3585,summary)
            val payload=ByteArray(4096); "abc".toByteArray().copyInto(payload)
            put(4608,payload)
        }
        return file
    }
    @Test fun imageToArchiveAndOriginalBundleRoundTrip() {
        val image=fixture()
        val root=folder.newFolder()
        withImageFile(image) { source ->
            val before=ImageFingerprint.sha256(source)
            val result=F2fsCheckpointInspector.inspect(source)
            val node=requireNotNull(result.tables).nodes.single()
            assertEquals(sha,node.directSha256)
            val selected=F2fsDerivedEvidence.Selection(null,0,before.first,before.second,
                requireNotNull(result.packs.single { it.index==result.selectedPack }.version),node)
            assertTrue(runCatching { F2fsDerivedEvidence.acquire(root,source,selected.copy(imageSha256="0".repeat(64)),"LAB") }.isFailure)
            assertTrue(root.listFiles()!!.isEmpty())
            val record=F2fsDerivedEvidence.acquire(root,source,selected,"LAB")
            assertEquals(sha,record.sha256)
            assertEquals("abc",File(root,record.id+"/evidence.bin").readText())
            val metadata=JSONObject(File(root,record.id+"/acquisition.json").readText())
            assertEquals("F2FS_IMAGE_DIRECT_CANDIDATE",metadata.getString("method"))
            assertEquals(before.second,metadata.getString("imageSha256"))
            val out=ByteArrayOutputStream()
            ExternalAcquisitionArchive.export(root,record.id,out)
            val zip=folder.newFile().apply { writeBytes(out.toByteArray()) }
            assertEquals(sha,ExternalBundleVerifier.verify(zip,sha).sha256)
            assertEquals(before,ImageFingerprint.sha256(source))
        }
    }
    @Test fun mismatchedVersionBitmapWithValidCrcRejected() {
        val image=fixture()
        RandomAccessFile(image,"rw").use { f ->
            val tail=ByteArray(4096)
            f.seek(1029L*4096); f.readFully(tail)
            tail[192]=0x80.toByte()
            view(tail).putInt(4092,F2fsCheckpointInspector.checkpointCrc(tail,4092).toInt())
            f.seek(1029L*4096); f.write(tail)
        }
        withImageFile(image) {
            val r=F2fsCheckpointInspector.inspect(it)
            assertEquals(1,r.selectedPack)
            assertEquals("UNAVAILABLE_OR_INVALID",r.packs.last().status)
        }
    }
    @Test fun mismatchedCheckpointEndpointWithValidCrcRejected() {
        val image=fixture()
        RandomAccessFile(image,"rw").use { f ->
            val tail=ByteArray(4096)
            f.seek(1029L*4096); f.readFully(tail)
            view(tail).putInt(152,7)
            view(tail).putInt(4092,F2fsCheckpointInspector.checkpointCrc(tail,4092).toInt())
            f.seek(1029L*4096); f.write(tail)
        }
        withImageFile(image) {
            val r=F2fsCheckpointInspector.inspect(it)
            assertEquals(1,r.selectedPack)
            assertEquals("UNAVAILABLE_OR_INVALID",r.packs.last().status)
        }
    }
}
