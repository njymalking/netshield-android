package com.example

import com.example.data.forensics.*
import org.junit.Test
import org.junit.Assert.*
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@org.junit.runner.RunWith(org.robolectric.RobolectricTestRunner::class)
@org.robolectric.annotation.Config(sdk=[33])
class ExternalBundleImportTest {
    @get:Rule val folder=TemporaryFolder()
    private val sha="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    private fun hash(raw: ByteArray)=MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") { "%02x".format(it.toInt() and 255) }
    private fun bundle(payload: String="abc",extra: Boolean=false,metadata: String?=null): ByteArray {
        val meta=(metadata ?: """{"method":"ADB_USB_LOGICAL","bytes":3,"sha256":"$sha","sourceSha256Before":"$sha","sourceSha256After":"$sha"}""").toByteArray()
        val out=ByteArrayOutputStream()
        ZipOutputStream(out).use { zip ->
            fun add(name: String,raw: ByteArray) {
                zip.putNextEntry(ZipEntry(name)); zip.write(raw); zip.closeEntry()
            }
            add("evidence.bin",payload.toByteArray()); add("acquisition.json",meta)
            add("SHA256SUMS.txt",("$sha  evidence.bin\n"+hash(meta)+"  acquisition.json\n").toByteArray())
            if(extra) add("../unexpected",byteArrayOf(1))
        }
        return out.toByteArray()
    }
    private fun policy(raw: ByteArray)=ExternalAcquisitionPolicy.Context("LAB","local",true,true,100000,raw.size.toLong(),true,true)
    @Test fun originalZipRetainedAndExportedExactly() {
        val raw=bundle()
        val record=ExternalBundleImport.acquire(folder.root,"source.zip","recorded",policy(raw),sha,{raw.inputStream()})
        assertTrue(record.originalBundle)
        assertEquals(hash(raw),record.sha256)
        assertEquals(record,ExternalAcquisitionArchive.verify(folder.root,record.id))
        val out=ByteArrayOutputStream()
        ExternalAcquisitionArchive.export(folder.root,record.id,out)
        assertArrayEquals(raw,out.toByteArray())
        File(folder.root,record.id+"/evidence.bin").appendBytes(byteArrayOf(0))
        assertTrue(runCatching { ExternalAcquisitionArchive.verify(folder.root,record.id) }.isFailure)
    }
    @Test fun invalidBundlesAndTrustedDigestLeaveNoRecord() {
        val cases=listOf(bundle("xyz"),bundle(extra=true),bundle(metadata="""{"bytes":3,"bytes":3,"sha256":"$sha"}"""),
            bundle(metadata="""{"bytes":3,"sha256":"$sha","method":"ADB_USB_LOGICAL"}"""))
        cases.forEach { raw ->
            assertTrue(runCatching { ExternalBundleImport.acquire(folder.root,"bad.zip","recorded",policy(raw),null,{raw.inputStream()}) }.isFailure)
        }
        val raw=bundle()
        assertTrue(runCatching { ExternalBundleImport.acquire(folder.root,"bad.zip","recorded",policy(raw),"0".repeat(64),{raw.inputStream()}) }.isFailure)
        assertTrue(folder.root.listFiles()!!.isEmpty())
    }
}
