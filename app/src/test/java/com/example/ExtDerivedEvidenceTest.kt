package com.example
import com.example.data.forensics.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.io.File
import org.json.JSONObject

@org.junit.runner.RunWith(org.robolectric.RobolectricTestRunner::class)
@org.robolectric.annotation.Config(sdk = [33])
class ExtDerivedEvidenceTest {
    @get:Rule val folder = TemporaryFolder()
    @Test fun archiveRoundTripAndSourceMismatch() {
        val raw=ByteArray(8192)
        val b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        b.putInt(1024,16); b.putInt(1028,8); b.putInt(1056,8); b.putInt(1064,16)
        b.putShort(1080,0xef53.toShort()); b.putInt(1100,1); b.putShort(1112,128); b.putInt(1120,0x42)
        b.putInt(2048,7); b.putInt(2052,7); b.putInt(2056,3); raw[7168]=0x66
        fun inode(i: Int, mode: Int, size: Int, block: Int) {
            b.putShort(i,mode.toShort()); b.putInt(i+4,size); b.putInt(i+32,0x80000)
            b.putShort(i+40,0xf30a.toShort()); b.putShort(i+42,1); b.putShort(i+44,4)
            b.putShort(i+56,1); b.putInt(i+60,block)
        }
        inode(3200,0x4000,1024,5); inode(3328,0x8000,3,6)
        b.putInt(5120,3); b.putShort(5124,1024); raw[5126]=4; raw[5127]=1
        "test".toByteArray().copyInto(raw,5128); "abc".toByteArray().copyInto(raw,6144)
        val image=folder.newFile().apply { writeBytes(raw) }
        val root=folder.newFolder()
        withImageFile(image) { source ->
            val entry=ExtRootDirectoryInspector.inspect(source,0,8192,true).entries.single()
            assertTrue(ExtDerivedEvidence.eligible(entry))
            assertFalse(ExtDerivedEvidence.eligible(entry.copy(inodeAllocation="UNKNOWN")))
            val candidate=ExtDerivedEvidence.Candidate(null,0,8192,ImageFingerprint.sha256(source).second,entry)
            assertTrue(runCatching { ExtDerivedEvidence.acquire(root,source,candidate.copy(imageSha256="0".repeat(64)),"LAB") }.isFailure)
            assertEquals(0,root.listFiles()!!.size)
            val record=ExtDerivedEvidence.acquire(root,source,candidate,"LAB")
            assertEquals(record,ExternalAcquisitionArchive.verify(root,record.id))
            val meta=JSONObject(File(root,record.id+"/acquisition.json").readText())
            assertEquals(candidate.imageSha256,meta.getString("imageSha256"))
            val zip=java.io.ByteArrayOutputStream()
            ExternalAcquisitionArchive.export(root,record.id,zip)
            val names=mutableSetOf<String>()
            java.util.zip.ZipInputStream(zip.toByteArray().inputStream()).use { z ->
                while (true) {
                    val member=z.nextEntry ?: break
                    names.add(member.name)
                    if(member.name=="evidence.bin") assertArrayEquals("abc".toByteArray(),z.readBytes())
                    z.closeEntry()
                }
            }
            assertEquals(setOf("evidence.bin","acquisition.json","SHA256SUMS.txt"),names)
        }
        assertArrayEquals(raw,image.readBytes())
    }
}
