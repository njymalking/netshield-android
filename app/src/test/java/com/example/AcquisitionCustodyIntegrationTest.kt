package com.example

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.forensics.acquisition.SessionEvidenceRef
import com.example.data.forensics.acquisition.SessionKind
import com.example.data.local.*
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.json.JSONArray
import org.json.JSONObject
import org.junit.*
import org.junit.Assert.*
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.MessageDigest
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class AcquisitionCustodyIntegrationTest {
    private lateinit var context: Context
    private lateinit var db: NetShieldDatabase
    private lateinit var repo: CaseRepository
    private val roots = mutableListOf<File>()

    @Before fun setup() {
        context = ApplicationProvider.getApplicationContext()
        db = Room.inMemoryDatabaseBuilder(context, NetShieldDatabase::class.java).allowMainThreadQueries().build()
        repo = CaseRepository(db)
    }
    @After fun cleanup() { db.close(); roots.forEach { it.deleteRecursively() } }

    private fun sha(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    private fun fixture(partial: Boolean = false, usb: Boolean = false): Pair<SessionEvidenceRef, File> {
        val ref = SessionEvidenceRef(if (usb) SessionKind.USB else SessionKind.LOGICAL, UUID.randomUUID().toString())
        val folder = File(File(context.filesDir, if (usb) "usb_lab_images" else "logical_v2"), ref.id)
        check(folder.mkdirs())
        roots.add(folder)
        val bytes = byteArrayOf(1, 2, 3)
        val file = if (usb) File(folder, "image.img") else File(folder, "files/file-000001.bin").also { it.parentFile!!.mkdir() }
        file.writeBytes(bytes)
        val manifest = if (usb) JSONObject().put("schema", "netshield-usb-lab/1")
            .put("sessionId", ref.id).put("state", "COMPLETED_VERIFIED").put("imageFile", "image.img")
            .put("expectedBytes", 3).put("bytesWritten", 3).put("bytesVerified", 3)
            .put("writtenSha256", sha(bytes)).put("verifiedSha256", sha(bytes))
        else JSONObject().put("schema", "netshield-logical-directory/2").put("sessionId", ref.id)
            .put("fileCount", 1).put("totalBytes", 3).put("skippedCount", if (partial) 1 else 0)
            .put("completeWithinSelection", !partial).put("files", JSONArray().put(JSONObject()
                .put("storedName", "files/file-000001.bin").put("size", 3).put("sha256", sha(bytes))))
        File(folder, "manifest.json").writeText(manifest.toString())
        return ref to file
    }
    private suspend fun case() = repo.createCase("CASE-001", "Synthetic case", "", "Tester", "LAB", CaseStatus.OPEN, CasePriority.MEDIUM).getOrThrow()
    @Test fun registrationAndReverificationAreChained() = runTest {
        val c = case()
        val (ref, file) = fixture()
        val e = repo.registerAcquisitionSession(context, c.id, ref, "EV-001", "Tester", false).getOrThrow()
        assertEquals(sha(File(file.parentFile!!.parentFile!!, "manifest.json").readBytes()), e.sha256)
        assertEquals(EvidenceIntegrity.VERIFIED.name, e.integrityStatus)
        assertEquals(2, repo.verifyCustodyChain().totalEvents)
        assertEquals(EvidenceIntegrity.VERIFIED, repo.verifyEvidenceIntegrity(context, e.id).getOrThrow())
        assertTrue(repo.verifyCustodyChain().isValid)
        assertEquals(3, repo.verifyCustodyChain().totalEvents)
    }
    @Test fun duplicateRegistrationRejected() = runTest {
        val c = case()
        val (ref, _) = fixture()
        repo.registerAcquisitionSession(context, c.id, ref, "EV-001", "Tester", false).getOrThrow()
        assertTrue(repo.registerAcquisitionSession(context, c.id, ref, "EV-002", "Tester", false).isFailure)
        assertEquals(1, repo.allEvidence.first().size)
        assertEquals(2, repo.verifyCustodyChain().totalEvents)
    }
    @Test fun partialRequiresExplicitAcceptance() = runTest {
        val c = case()
        val (ref, _) = fixture(partial = true)
        assertTrue(repo.registerAcquisitionSession(context, c.id, ref, "EV-001", "Tester", false).isFailure)
        val e = repo.registerAcquisitionSession(context, c.id, ref, "EV-001", "Tester", true).getOrThrow()
        assertTrue(e.notes.contains("completeWithinScope=false"))
    }
    @Test fun payloadCorruptionDetectedDespiteUnchangedManifest() = runTest {
        val c = case()
        val (ref, file) = fixture()
        val e = repo.registerAcquisitionSession(context, c.id, ref, "EV-001", "Tester", false).getOrThrow()
        file.writeBytes(byteArrayOf(3, 2, 1))
        assertEquals(EvidenceIntegrity.MISMATCH, repo.verifyEvidenceIntegrity(context, e.id).getOrThrow())
        assertTrue(repo.verifyCustodyChain().isValid)
    }
    @Test fun usbRawHashIsPreservedSeparately() = runTest {
        val c = case()
        val (ref, file) = fixture(usb = true)
        val e = repo.registerAcquisitionSession(context, c.id, ref, "EV-001", "Tester", false).getOrThrow()
        assertTrue(e.notes.contains("RAW SHA-256=" + sha(file.readBytes())))
        assertNotEquals(sha(file.readBytes()), e.sha256)
        file.writeBytes(byteArrayOf(1, 2, 4))
        assertEquals(EvidenceIntegrity.MISMATCH, repo.verifyEvidenceIntegrity(context, e.id).getOrThrow())
    }
    @Test fun archivedCaseAndInvalidReferenceRefused() = runTest {
        val c = case()
        val (ref, _) = fixture()
        repo.setCaseArchived(c.id, true).getOrThrow()
        assertTrue(repo.registerAcquisitionSession(context, c.id, ref, "EV-001", "Tester", false).isFailure)
        assertThrows(IllegalArgumentException::class.java) { SessionEvidenceRef.parse("netshield-session://logical/../../a") }
    }
    @Test fun missingManifestAndChangedManifestAreDistinguished() = runTest {
        val c = case()
        val (ref, file) = fixture()
        val e = repo.registerAcquisitionSession(context, c.id, ref, "EV-001", "Tester", false).getOrThrow()
        val manifest = File(file.parentFile!!.parentFile!!, "manifest.json")
        manifest.appendText(" ")
        assertEquals(EvidenceIntegrity.MISMATCH, repo.verifyEvidenceIntegrity(context, e.id).getOrThrow())
        manifest.delete()
        assertEquals(EvidenceIntegrity.MISSING_SOURCE, repo.verifyEvidenceIntegrity(context, e.id).getOrThrow())
    }
}
