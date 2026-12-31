package com.example
import com.example.data.forensics.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder

@org.junit.runner.RunWith(org.robolectric.RobolectricTestRunner::class)
@org.robolectric.annotation.Config(sdk = [33])
class LocalEvidenceImportTest {
    @get:Rule val folder = TemporaryFolder()
    private val policy = ExternalAcquisitionPolicy.Context("LAB", "local", true, true, 1000, 3, true, true)
    @Test fun importsAndVerifies() {
        val r = LocalEvidenceImport.acquire(folder.root, "test.txt", "recorded", policy, { "abc".byteInputStream() })
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", r.sha256)
        assertEquals(r, ExternalAcquisitionArchive.verify(folder.root, r.id))
    }
    @Test fun savedRecordCanBeReopenedAndTamperingRejected() {
        val r = LocalEvidenceImport.acquire(folder.root, "test.txt", "recorded", policy, { "abc".byteInputStream() })
        assertEquals(listOf(r), ExternalAcquisitionArchive.list(folder.root))
        assertTrue(runCatching { ExternalAcquisitionArchive.verify(folder.root, r.id) { true } }.isFailure)
        assertEquals(r, ExternalAcquisitionArchive.verify(folder.root, r.id))
        java.io.File(folder.root, r.id + "/evidence.bin").writeText("xyz")
        assertTrue(runCatching { ExternalAcquisitionArchive.verify(folder.root, r.id) }.isFailure)
    }
    @Test fun incompleteImportLeavesNoRecord() {
        assertTrue(runCatching { LocalEvidenceImport.acquire(folder.root, "test", "recorded", policy, { "ab".byteInputStream() }) }.isFailure)
        assertEquals(0, folder.root.listFiles()!!.size)
    }
}
