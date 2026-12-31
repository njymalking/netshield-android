package com.example

import com.example.data.forensics.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.io.File

@org.junit.runner.RunWith(org.robolectric.RobolectricTestRunner::class)
@org.robolectric.annotation.Config(sdk=[33])
class AdbReadScopeTest {
    @get:Rule val folder=TemporaryFolder()
    @Test fun listingBoundariesAndNulFraming() {
        val root="/storage/emulated/0/Documents"
        assertEquals(listOf(AdbReadScope.Entry("$root/test.txt",false)),AdbReadScope.parseListing("$root/test.txt\u0000".toByteArray(),root,root,false))
        for(path in listOf("$root/../secret","$root-other/test","$root/sub/child")) {
            assertTrue(runCatching { AdbReadScope.parseListing("$path\u0000".toByteArray(),root,root,false) }.isFailure)
        }
        assertTrue(runCatching { AdbReadScope.parseListing("$root/test.txt".toByteArray(),root,root,false) }.isFailure)
    }
    @Test fun rawGeometryAndPlan() {
        val g=AdbReadScope.geometry("/dev/block/sda1\n1024\n512\n1")
        assertTrue(AdbReadScope.plan(g,0).full)
        assertFalse(AdbReadScope.plan(g,512).full)
        assertTrue(runCatching { AdbReadScope.plan(g,513) }.isFailure)
        assertTrue(runCatching { AdbReadScope.plan(g.copy(readOnly=false),512) }.isFailure)
        assertTrue(runCatching { AdbReadScope.geometry("/dev/block/../secret\n1024\n512\n1") }.isFailure)
    }
    @Test fun rawDoubleReadAndCleanup() {
        val g=AdbReadScope.RawGeometry("/dev/block/sda1",1024,512,true)
        val root=folder.newFolder()
        val data=ByteArray(512){7}
        val record=AdbRawRead.acquire(root,"LAB","LAB-1","recorded",g,512,{g},{ n,accept ->
            assertEquals(512L,n); accept(data,data.size); n
        },{false},{_,_->})
        assertArrayEquals(data,File(root,record.id+"/evidence.bin").readBytes())
        assertEquals(record,ExternalAcquisitionArchive.verify(root,record.id))
        val zip=folder.newFile()
        zip.outputStream().use { ExternalAcquisitionArchive.export(root,record.id,it) }
        assertEquals(record.sha256,ExternalBundleVerifier.verify(zip).sha256)
        val meta=File(root,record.id+"/acquisition.json")
        val obj=org.json.JSONObject(meta.readText()).put("captureScope","FULL_PARTITION")
        meta.writeText(obj.toString())
        zip.outputStream().use { ExternalAcquisitionArchive.export(root,record.id,it) }
        assertTrue(runCatching { ExternalBundleVerifier.verify(zip) }.isFailure)
        val failed=folder.newFolder(); var iteration=0
        assertTrue(runCatching { AdbRawRead.acquire(failed,"LAB","LAB-1","recorded",g,512,{g},{ n,accept ->
            val value=(++iteration).toByte(); accept(ByteArray(512){value},512); n
        },{false},{_,_->}) }.isFailure)
        assertTrue(failed.listFiles()!!.isEmpty())
    }
}
