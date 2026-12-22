package com.example

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.defense.VaultLockManager
import com.example.data.forensics.AcquisitionTargetType
import com.example.data.forensics.ByteArrayEvidenceReader
import com.example.data.forensics.CaseReportExporter
import com.example.data.forensics.DeepFilesystemAnalyzer
import com.example.data.forensics.DeepFilesystemReport
import com.example.data.forensics.DiskImageAnalyzer
import com.example.data.forensics.ExtractedFileAnalyzer
import com.example.data.forensics.Fat32ForensicExtractor
import com.example.data.forensics.ForensicCorrelationEngine
import com.example.data.forensics.LogicalAcquisitionEngine
import com.example.data.forensics.NtfsStreamReport
import com.example.data.forensics.NtfsTimelineItem
import com.example.data.forensics.SignatureHit
import com.example.data.local.CasePriority
import com.example.data.local.CaseRepository
import com.example.data.local.CaseStatus
import com.example.data.local.CustodyAction
import com.example.data.local.CustodyVerificationResult
import com.example.data.local.EvidenceEntity
import com.example.data.local.EvidenceIntegrity
import com.example.data.local.EvidenceType
import com.example.data.local.FindingEntity
import com.example.data.local.NetShieldDatabase
import com.example.data.recon.ScopeGuard
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.CRC32

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class NetShieldForensicsTest {

    private lateinit var context: Context
    private lateinit var db: NetShieldDatabase
    private lateinit var repo: CaseRepository

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        context.getSharedPreferences("netshield_scope", Context.MODE_PRIVATE).edit().clear().commit()
        db = Room.inMemoryDatabaseBuilder(context, NetShieldDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        repo = CaseRepository(db)
    }

    @After
    fun tearDown() {
        db.close()
    }

    // ── ScopeGuard Stage 01 Fail-Closed Tests ──

    @Test
    fun `scope guard is fail-closed empty by default and rejects disabling`() {
        val guard = ScopeGuard(context)
        assertTrue(guard.isEnforced())
        assertTrue(guard.getAllowlist().isEmpty())
        assertFalse(guard.isAllowed("example.com"))
        assertFalse(guard.isAllowed("cloudflare.com"))

        guard.setEnforced(false)
        assertTrue(guard.isEnforced())
        assertFalse(guard.isAllowed("example.com"))
    }

    @Test
    fun `scope guard enforces exact matching and rejects malformed targets`() {
        val guard = ScopeGuard(context)
        assertTrue(guard.addTarget("lab.example.com").isSuccess)
        assertTrue(guard.addTarget("192.168.10.5").isSuccess)

        assertTrue(guard.isAllowed("LAB.EXAMPLE.COM"))
        assertTrue(guard.isAllowed("192.168.10.5"))
        // No suffix/wildcard matching
        assertFalse(guard.isAllowed("sub.lab.example.com"))
        assertFalse(guard.isAllowed("example.com"))

        // Reject malformed inputs
        listOf(
            "https://lab.example.com",
            "http://lab.example.com/path",
            "lab.example.com:443",
            "user@lab.example.com",
            "*.example.com",
            "lab.example.com?q=1",
            "999.1.1.1",
            "01.2.3.4",
            "192.168.1"
        ).forEach { bad ->
            assertFalse("Expected rejection for: $bad", guard.addTarget(bad).isSuccess)
        }
    }

    // ── CaseRepository Controlled Delete & SHA-256 Chain Tests ──

    @Test
    fun `controlled delete blocks linked records and allows deleting unlinked case`() = runTest {
        val unlinked = repo.createCase(
            caseCode = "CASE-2026-001",
            title = "قضية اختبارية فارغة",
            description = "",
            investigatorName = "أحمد",
            authorizationRef = "",
            status = CaseStatus.OPEN,
            priority = CasePriority.LOW
        ).getOrThrow()
        assertTrue(repo.deleteCaseControlled(unlinked.id).isSuccess)

        val linked = repo.createCase(
            caseCode = "CASE-2026-002",
            title = "قضية مرتبطة بدليل",
            description = "اختبار الحذف المنضبط",
            investigatorName = "فاحص أ",
            authorizationRef = "AUTH-12",
            status = CaseStatus.ACTIVE,
            priority = CasePriority.HIGH
        ).getOrThrow()

        val fakeSha = "a".repeat(64)
        val ev = repo.registerEvidence(
            caseId = linked.id,
            evidenceCode = "EV-2026-001",
            label = "صورة قرص اختبارية",
            type = EvidenceType.DISK_IMAGE,
            sourceUri = "",
            fileName = "disk.img",
            fileSizeBytes = 1024L,
            sha256 = fakeSha,
            headerSignature = "FAT32",
            collectedBy = "فاحص أ",
            notes = "",
            logCollectionCustody = true
        ).getOrThrow()

        // Must refuse deleting case or evidence while linked to custody events
        assertTrue(repo.deleteCaseControlled(linked.id).isFailure)
        assertTrue(repo.deleteEvidenceControlled(ev.id).isFailure)

        val verifyOk = repo.verifyCustodyChain()
        assertTrue(verifyOk.isValid)
        assertEquals(1, verifyOk.totalEvents)
    }

    @Test
    fun `custody chain detects tampering and refuses JSON export`() = runTest {
        val c = repo.createCase(
            caseCode = "CASE-2026-010",
            title = "اختبار كشف التلاعب",
            description = "",
            investigatorName = "سالم",
            authorizationRef = "",
            status = CaseStatus.ACTIVE,
            priority = CasePriority.CRITICAL
        ).getOrThrow()

        repo.appendCustodyEvent(c.id, null, CustodyAction.COLLECTED, "سالم", "", "سالم", "جمع", "ختم سليم").getOrThrow()
        repo.appendCustodyEvent(c.id, null, CustodyAction.TRANSFERRED, "سالم", "سالم", "المختبر", "تحليل", "مغلف").getOrThrow()

        assertTrue(repo.verifyCustodyChain().isValid)
        assertTrue(repo.exportCustodyJson().isSuccess)

        // Simulate out-of-band tampering in SQLite
        db.openHelper.writableDatabase.execSQL("UPDATE custody_events SET actor = 'معدّل' WHERE sequence = 1")

        val broken = repo.verifyCustodyChain()
        assertFalse(broken.isValid)
        assertEquals(1L, broken.brokenAtSequence)
        assertTrue(repo.exportCustodyJson().isFailure)
    }

    // ── DiskImageAnalyzer MBR / GPT / FAT32 / Cross-Chunk Signature Tests ──

    @Test
    fun `disk analyzer parses synthetic MBR and FAT32 boot sector`() {
        val sector = 512
        val startLba = 2
        val partSectors = 16
        val image = ByteArray((startLba + partSectors) * sector)

        // MBR partition 1: FAT32 LBA (0x0C)
        val mbrBuf = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN)
        image[446] = 0x80.toByte()
        image[446 + 4] = 0x0C.toByte()
        mbrBuf.putInt(446 + 8, startLba)
        mbrBuf.putInt(446 + 12, partSectors)
        image[510] = 0x55.toByte()
        image[511] = 0xAA.toByte()

        // FAT32 BPB at partition offset
        val volOff = startLba * sector
        val vb = ByteBuffer.wrap(image, volOff, sector).slice().order(ByteOrder.LITTLE_ENDIAN)
        vb.putShort(11, 512)
        image[volOff + 13] = 8
        vb.putShort(14, 32)
        image[volOff + 16] = 2
        vb.putInt(36, 100)
        vb.putInt(44, 2)
        "TESTFAT    ".toByteArray(Charsets.US_ASCII).copyInto(image, volOff + 71)
        "FAT32   ".toByteArray(Charsets.US_ASCII).copyInto(image, volOff + 82)

        val report = DiskImageAnalyzer.analyze(ByteArrayEvidenceReader(image), 512)
        assertEquals("MBR", report.detectedScheme)
        assertTrue(report.hasMbrSignature)
        assertEquals(1, report.partitions.size)
        assertEquals("FAT32", report.partitions.first().typeName)
        assertEquals(1, report.filesystems.size)
        assertEquals("FAT32", report.filesystems.first().fsType)
        assertEquals("TESTFAT", report.filesystems.first().volumeLabel)
    }

    @Test
    fun `disk analyzer validates GPT CRC32 and finds PDF signature across chunk boundary`() {
        val sector = 512
        val totalBytes = 70_000
        val image = ByteArray(totalBytes)
        val bb = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN)

        // Protective MBR
        image[510] = 0x55.toByte()
        image[511] = 0xAA.toByte()

        // GPT partition entry at LBA 2 (offset 1024), 1 entry of 128 bytes
        val partArrOff = 2 * sector
        // Microsoft Basic Data GUID bytes (little endian mixed)
        image[partArrOff] = 0xA2.toByte()
        image[partArrOff + 1] = 0xA0.toByte()
        image[partArrOff + 2] = 0xD0.toByte()
        image[partArrOff + 3] = 0xEB.toByte()
        bb.putLong(partArrOff + 32, 4L)
        bb.putLong(partArrOff + 40, 20L)
        "Data".toByteArray(Charsets.UTF_16LE).copyInto(image, partArrOff + 56)

        val arrayCrc = CRC32().apply { update(image, partArrOff, 128) }.value.toInt()

        // GPT Header at LBA 1 (offset 512)
        val hdrOff = sector
        "EFI PART".toByteArray(Charsets.US_ASCII).copyInto(image, hdrOff)
        bb.putInt(hdrOff + 12, 92)
        bb.putLong(hdrOff + 24, 1L)
        bb.putLong(hdrOff + 32, 100L)
        bb.putLong(hdrOff + 40, 4L)
        bb.putLong(hdrOff + 48, 99L)
        bb.putLong(hdrOff + 72, 2L)
        bb.putInt(hdrOff + 80, 1)
        bb.putInt(hdrOff + 84, 128)
        bb.putInt(hdrOff + 88, arrayCrc)
        val hdrCrc = CRC32().apply { update(image, hdrOff, 92) }.value.toInt()
        bb.putInt(hdrOff + 16, hdrCrc)

        // Place %PDF- straddling the 64 KiB (65536) chunk boundary
        "%PDF-".toByteArray(Charsets.US_ASCII).copyInto(image, 65534)

        val reader = ByteArrayEvidenceReader(image)
        val report = DiskImageAnalyzer.analyze(reader, 512)
        assertEquals("GPT", report.detectedScheme)
        val gpt = requireNotNull(report.gptHeader)
        assertTrue(gpt.headerCrcValid)
        assertTrue(gpt.partitionArrayCrcValid)
        assertEquals("Data", report.partitions.first().name)
        assertTrue(report.signatureHits.any { it.signatureName == "PDF" && it.offset == 65534L })

        val hex = DiskImageAnalyzer.readHexDump(reader, 512L, 32)
        assertEquals(2, hex.size)
        assertTrue(hex.first().ascii.startsWith("EFI PART"))
    }

    @Test
    fun `case report exporter escapes HTML injection cleanly`() = runTest {
        val c = repo.createCase(
            caseCode = "CASE-2026-099",
            title = "<script>alert(1)</script>",
            description = "desc & \"quotes\"",
            investigatorName = "Examiner",
            authorizationRef = "",
            status = CaseStatus.OPEN,
            priority = CasePriority.LOW
        ).getOrThrow()
        val html = CaseReportExporter.buildHtmlDossier(c, emptyList(), emptyList(), repo.verifyCustodyChain())
        assertFalse(html.contains("<script>alert(1)</script>"))
        assertTrue(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"))
    }

    // ── DeepFilesystemAnalyzer FAT32 & NTFS Timeline Tests ──

    @Test
    fun `deep analyzer parses FAT32 root directory and detects cluster cycles`() {
        val bps = 512
        val reserved = 2
        val fatCount = 1
        val fatSize = 1
        val dataOff = (reserved + fatCount * fatSize) * bps
        val image = ByteArray(dataOff + bps * 2)
        val bb = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN)

        // FAT32 BPB
        bb.putShort(11, bps.toShort())
        image[13] = 1 // sectors per cluster
        bb.putShort(14, reserved.toShort())
        image[16] = fatCount.toByte()
        bb.putInt(36, fatSize)
        bb.putInt(44, 2) // root cluster = 2

        // FAT1[2] = EOC (0x0FFFFFFF)
        bb.putInt(reserved * bps + 2 * 4, 0x0FFFFFFF)

        // Entry 0: deleted (0xE5)
        image[dataOff] = 0xE5.toByte()
        // Entry 1: "REPORT  TXT", attr 0x20 (Archive), cluster 5, size 128
        val e1 = dataOff + 32
        "REPORT  TXT".toByteArray(Charsets.US_ASCII).copyInto(image, e1)
        image[e1 + 11] = 0x20
        bb.putShort(e1 + 26, 5)
        bb.putInt(e1 + 28, 128)
        // Entry 2: end of directory (0x00)
        image[dataOff + 64] = 0x00

        val okReport = DeepFilesystemAnalyzer.parseFat32Root(ByteArrayEvidenceReader(image), 0L, image.size.toLong())
        assertFalse(okReport.cycleDetected)
        assertEquals(1, okReport.entries.size)
        assertEquals("REPORT.TXT", okReport.entries.first().shortName)
        assertEquals(128L, okReport.entries.first().sizeBytes)
        assertEquals(5L, okReport.entries.first().firstCluster)

        // Now force a self-loop cycle: fill directory slots with deleted entries and set FAT1[2] = 2
        for (slot in 0 until 16) {
            image[dataOff + slot * 32] = 0xE5.toByte()
        }
        bb.putInt(reserved * bps + 2 * 4, 2)
        val cycleReport = DeepFilesystemAnalyzer.parseFat32Root(ByteArrayEvidenceReader(image), 0L, image.size.toLong())
        assertTrue(cycleReport.cycleDetected)
    }

    @Test
    fun `deep analyzer applies NTFS USA fixup in memory and detects SI vs FN timestamp disagreement`() {
        val bps = 512
        val spc = 2 // 1024-byte cluster
        val clusterSize = bps * spc
        val mftLcn = 1L
        val recordSize = 1024
        val image = ByteArray(clusterSize * 3)
        val boot = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN)

        // NTFS Boot Sector
        "NTFS    ".toByteArray(Charsets.US_ASCII).copyInto(image, 3)
        boot.putShort(11, bps.toShort())
        image[13] = spc.toByte()
        boot.putLong(48, mftLcn)
        image[64] = (-10).toByte() // 2^10 = 1024-byte MFT record

        val recOff = (mftLcn * clusterSize).toInt()
        val rec = ByteArray(recordSize)
        val rb = ByteBuffer.wrap(rec).order(ByteOrder.LITTLE_ENDIAN)
        "FILE".toByteArray(Charsets.US_ASCII).copyInto(rec, 0)
        rb.putShort(4, 48) // USA offset
        rb.putShort(6, 3)  // USA count (USN + 2 sectors)
        rb.putShort(16, 1) // sequence number
        rb.putShort(20, 56) // first attribute offset
        rb.putShort(22, 1)  // flags: IN_USE

        // USA array at offset 48: USN = 0x0007, original sector end words = 0x1122, 0x3344
        rb.putShort(48, 0x0007)
        rb.putShort(50, 0x1122)
        rb.putShort(52, 0x3344)

        val epochDiff = 116444736000000000L
        val t1 = epochDiff + 1_768_000_000_000L * 10_000L // 2026-01-10 approx
        val t2 = t1 + 5L * 86_400L * 10_000_000L          // +5 days later

        // Attribute 1: $STANDARD_INFORMATION (0x10), resident, len = 72
        var off = 56
        rb.putInt(off, 0x10)
        rb.putInt(off + 4, 72)
        rec[off + 8] = 0
        rb.putInt(off + 16, 48)
        rb.putShort(off + 20, 24)
        rb.putLong(off + 24, t1)     // SI created
        rb.putLong(off + 24 + 8, t1) // SI modified
        off += 72

        // Attribute 2: $FILE_NAME (0x30), resident, "secret.pdf" (10 UTF-16LE chars = 20 bytes)
        val fnName = "secret.pdf".toByteArray(Charsets.UTF_16LE)
        val fnContentLen = 66 + fnName.size
        val fnAttrLen = ((24 + fnContentLen) + 7) and 7.inv()
        rb.putInt(off, 0x30)
        rb.putInt(off + 4, fnAttrLen)
        rec[off + 8] = 0
        rb.putInt(off + 16, fnContentLen)
        rb.putShort(off + 20, 24)
        rb.putLong(off + 24, 5L)      // parent ref
        rb.putLong(off + 24 + 8, t2)  // FN created
        rb.putLong(off + 24 + 16, t2) // FN modified
        rec[off + 24 + 64] = 10       // name length in chars
        rec[off + 24 + 65] = 1        // Win32 namespace
        fnName.copyInto(rec, off + 24 + 66)
        off += fnAttrLen

        // Attribute 3: unnamed non-resident $DATA (0x80) runlist -> LCN 1, len 1 cluster
        rb.putInt(off, 0x80)
        rb.putInt(off + 4, 48)
        rec[off + 8] = 1
        rec[off + 9] = 0
        rb.putShort(off + 32, 34)
        rec[off + 34] = 0x11 // 1-byte len, 1-byte LCN delta
        rec[off + 35] = 0x01 // length = 1 cluster
        rec[off + 36] = 0x01 // LCN = 1
        rec[off + 37] = 0x00 // end of runlist
        off += 48

        // End marker
        rb.putInt(off, -1)

        // Write USN at the end of both 512-byte sectors
        rb.putShort(510, 0x0007)
        rb.putShort(1022, 0x0007)

        // Verify non-mutating USA fixup copy
        val originalLast = rec[1022]
        val fixedCopy = requireNotNull(DeepFilesystemAnalyzer.applyUsaFixupCopy(rec, bps))
        assertEquals(originalLast, rec[1022]) // original untouched
        assertEquals(0x22.toByte(), fixedCopy[510])
        assertEquals(0x44.toByte(), fixedCopy[1022])

        rec.copyInto(image, recOff)

        val stream = DeepFilesystemAnalyzer.parseNtfsMftTimeline(
            ByteArrayEvidenceReader(image),
            0L,
            image.size.toLong()
        )
        assertEquals(1, stream.validRecords)
        assertEquals(1, stream.mftDataRunsCount)
        assertEquals(1, stream.timeline.size)
        val item = stream.timeline.first()
        assertEquals("secret.pdf", item.fileName)
        assertTrue(item.inUse)
        assertTrue(item.timestampDisagreement)
    }

    // ── ForensicCorrelationEngine & VaultLockManager Tests ──

    @Test
    fun `correlation engine links broken custody, evidence mismatch, NTFS disagreement, and exports JSON`() {
        val evidence = listOf(
            EvidenceEntity(
                id = 1L,
                caseId = 1L,
                evidenceCode = "EV-1",
                label = "ملف تالف",
                type = EvidenceType.DISK_IMAGE.name,
                sourceUri = "",
                fileName = "img.dd",
                fileSizeBytes = 1024L,
                sha256 = "b".repeat(64),
                headerSignature = "NTFS",
                integrityStatus = EvidenceIntegrity.MISMATCH.name,
                lastVerifiedAt = 0L,
                collectedBy = "Analyst",
                notes = "",
                createdAt = 0L
            )
        )
        val brokenChain = CustodyVerificationResult(
            isValid = false,
            totalEvents = 2,
            brokenAtSequence = 2L,
            reason = "تلاعب في الحدث #2",
            verifiedAtUtc = "2026-01-10T00:00:00Z"
        )
        val findings = listOf(
            FindingEntity(
                id = "finding-1",
                host = "192.168.1.1",
                port = 22,
                source = "port-scan",
                title = "منفذ إدارة مكشوف",
                description = "22/tcp open",
                severity = "CRITICAL",
                remediation = "أغلق المنفذ",
                status = "open",
                priorityTier = "P1"
            )
        )
        val deep = DeepFilesystemReport(
            fat32Roots = emptyList(),
            ntfsStreams = listOf(
                NtfsStreamReport(
                    volumeOffset = 1024L,
                    recordSize = 1024,
                    scannedRecords = 1,
                    validRecords = 1,
                    mftDataRunsCount = 1,
                    timeline = listOf(
                        NtfsTimelineItem(
                            mftRecordNumber = 5L,
                            sequenceNumber = 1,
                            inUse = true,
                            fileName = "suspicious.bin",
                            parentRecordNumber = 5L,
                            siCreatedUtc = "2026-01-01T00:00:00Z",
                            siModifiedUtc = "2026-01-01T00:00:00Z",
                            fnCreatedUtc = "2026-01-10T00:00:00Z",
                            fnModifiedUtc = "2026-01-10T00:00:00Z",
                            timestampDisagreement = true,
                            note = "diff"
                        )
                    ),
                    warnings = emptyList()
                )
            ),
            warnings = emptyList()
        )

        val report = ForensicCorrelationEngine.correlate(
            evidence = evidence,
            custodyEvents = emptyList(),
            chainVerification = brokenChain,
            findings = findings,
            diskReport = null,
            deepReport = deep
        )
        assertEquals(2, report.criticalCount)
        assertEquals(2, report.highCount)
        assertEquals(1, report.mediumCount)

        val json = ForensicCorrelationEngine.toJson(report)
        assertTrue(json.contains("\"schema\": \"netshield-correlation/1.0\""))
        assertTrue(json.contains("custody:broken"))
        assertTrue(json.contains("ev:mismatch:1"))
        assertTrue(json.contains("ntfs:timestomp:1024"))
    }

    @Test
    fun `vault lock manager persists toggle and stays safe without device credential`() {
        val manager = VaultLockManager(context)
        assertFalse(manager.isLockEnabled())
        manager.setLockEnabled(true)
        assertTrue(manager.isLockEnabled())
        manager.setLockEnabled(false)
        assertFalse(manager.isLockEnabled())
        if (!manager.isDeviceSecure()) {
            assertEquals(null, manager.createUnlockIntent("Title", "Desc"))
        }
    }

    // ── Fat32ForensicExtractor & ExtractedFileAnalyzer Tests ──

    @Test
    fun `fat32 forensic extractor reconstructs LFN, finds deleted entries, detects MAC anomaly, and recovers bytes`() {
        val bps = 512
        val reserved = 2
        val fatCount = 1
        val fatSize = 1
        val dataOff = (reserved + fatCount * fatSize) * bps
        val image = ByteArray(dataOff + bps * 6)
        val bb = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN)

        bb.putShort(11, bps.toShort())
        image[13] = 1
        bb.putShort(14, reserved.toShort())
        image[16] = fatCount.toByte()
        bb.putInt(36, fatSize)
        bb.putInt(44, 2)

        // FAT chain: root cluster 2 = EOC, file cluster 3 = EOC
        bb.putInt(reserved * bps + 2 * 4, 0x0FFFFFFF)
        bb.putInt(reserved * bps + 3 * 4, 0x0FFFFFFF)

        // Helper to pack DOS date: ((year-1980) << 9) | (month << 5) | day
        fun dosDate(y: Int, m: Int, d: Int): Short = (((y - 1980) shl 9) or (m shl 5) or d).toShort()
        fun dosTime(h: Int, m: Int, s: Int): Short = ((h shl 11) or (m shl 5) or (s / 2)).toShort()

        // Entry 0: LFN fragment for "MyReport.txt" (last/single entry => 0x41)
        val lfnOff = dataOff
        image[lfnOff] = 0x41
        image[lfnOff + 11] = 0x0F
        val lfnName = "MyReport.txt".toCharArray()
        val lfnOffsets = listOf(1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30)
        lfnOffsets.forEachIndexed { idx, rel ->
            val code = when {
                idx < lfnName.size -> lfnName[idx].code
                idx == lfnName.size -> 0x0000
                else -> 0xFFFF
            }
            image[lfnOff + rel] = (code and 0xFF).toByte()
            image[lfnOff + rel + 1] = ((code shr 8) and 0xFF).toByte()
        }

        // Entry 1: Active file pointing to cluster 3 with MAC anomaly (Modified 2025 < Created 2026)
        val activePayload = "Hello Forensic World!".toByteArray(Charsets.US_ASCII)
        val e1 = dataOff + 32
        "MYREPO~1TXT".toByteArray(Charsets.US_ASCII).copyInto(image, e1)
        image[e1 + 11] = 0x20
        bb.putShort(e1 + 14, dosTime(12, 0, 0))
        bb.putShort(e1 + 16, dosDate(2026, 5, 10)) // Created 2026
        bb.putShort(e1 + 18, dosDate(2026, 5, 11)) // Accessed
        bb.putShort(e1 + 22, dosTime(9, 0, 0))
        bb.putShort(e1 + 24, dosDate(2025, 1, 1))  // Modified 2025 (anomaly!)
        bb.putShort(e1 + 26, 3)                    // Cluster 3
        bb.putInt(e1 + 28, activePayload.size)
        activePayload.copyInto(image, dataOff + (3 - 2) * bps)

        // Entry 2: Deleted file (0xE5) pointing to cluster 4
        val deletedPayload = "DELETED_SECRET_DATA".toByteArray(Charsets.US_ASCII)
        val e2 = dataOff + 64
        "SECRET  TXT".toByteArray(Charsets.US_ASCII).copyInto(image, e2)
        image[e2] = 0xE5.toByte()
        image[e2 + 11] = 0x20
        bb.putShort(e2 + 26, 4) // Cluster 4 (FAT left zeroed as after delete)
        bb.putInt(e2 + 28, deletedPayload.size)
        deletedPayload.copyInto(image, dataOff + (4 - 2) * bps)

        // End of directory
        image[dataOff + 96] = 0x00

        val reader = ByteArrayEvidenceReader(image)
        val report = Fat32ForensicExtractor.scanVolume(reader, 0L, image.size.toLong())
        assertEquals(1, report.activeCount)
        assertEquals(1, report.deletedCount)
        assertEquals(1, report.anomalyCount)

        val active = report.entries.first { !it.isDeleted }
        assertEquals("MyReport.txt", active.displayName)
        assertTrue(active.timestampAnomaly)
        val extractedActive = Fat32ForensicExtractor.extractEntryBytes(reader, active)
        assertEquals("Hello Forensic World!", String(extractedActive.bytes, Charsets.US_ASCII))

        val deleted = report.entries.first { it.isDeleted }
        assertTrue(deleted.isDeleted)
        val recovered = Fat32ForensicExtractor.extractEntryBytes(reader, deleted)
        assertEquals("DELETED_SECRET_DATA", String(recovered.bytes, Charsets.US_ASCII))

        // Verify correlation engine emits both deleted-file and MAC-anomaly alerts
        val fatSummary = com.example.data.forensics.Fat32ForensicReport(listOf(report), 1, 1, 1)
        val corr = ForensicCorrelationEngine.correlate(emptyList(), emptyList(), null, emptyList(), null, null, fatSummary)
        assertTrue(corr.alerts.any { it.id == "fat32:deleted" })
        assertTrue(corr.alerts.any { it.id == "fat32:mac_anomaly" })
    }

    @Test
    fun `extracted file analyzer detects magic mismatch, computes entropy, parses JPEG EXIF, and carves PNG`() {
        // 1. Disguised PDF named "notes.txt"
        val fakePdf = "%PDF-1.7\n1 0 obj\n<< /Title (Hidden) >>\n%%EOF\n".toByteArray(Charsets.US_ASCII)
        val pdfAnalysis = ExtractedFileAnalyzer.analyze("notes.txt", "test", fakePdf, false, "ok")
        assertEquals("PDF", pdfAnalysis.detectedMagic)
        assertTrue(pdfAnalysis.extensionMismatch)
        assertEquals(64, pdfAnalysis.sha256.length)
        assertEquals(32, pdfAnalysis.md5.length)
        assertTrue(pdfAnalysis.stringsPreview.any { it.contains("Hidden") })
        assertTrue(pdfAnalysis.entropy < 5.5)

        // 2. Minimal JPEG with APP1 EXIF IFD (Make = "NetCam")
        val makeBytes = "NetCam\u0000".toByteArray(Charsets.US_ASCII)
        val tiffLen = 8 + 2 + 12 + 4 + makeBytes.size
        val segLen = 2 + 6 + tiffLen
        val jpeg = ByteArray(2 + 2 + segLen + 2)
        val jb = ByteBuffer.wrap(jpeg).order(ByteOrder.LITTLE_ENDIAN)
        jpeg[0] = 0xFF.toByte(); jpeg[1] = 0xD8.toByte()
        jpeg[2] = 0xFF.toByte(); jpeg[3] = 0xE1.toByte()
        jpeg[4] = ((segLen shr 8) and 0xFF).toByte(); jpeg[5] = (segLen and 0xFF).toByte()
        "Exif\u0000\u0000".toByteArray(Charsets.US_ASCII).copyInto(jpeg, 6)
        val tiff = 12
        "II".toByteArray(Charsets.US_ASCII).copyInto(jpeg, tiff)
        jb.putShort(tiff + 2, 42)
        jb.putInt(tiff + 4, 8)
        jb.putShort(tiff + 8, 1) // 1 entry
        jb.putShort(tiff + 10, 0x010F) // Make tag
        jb.putShort(tiff + 12, 2)      // ASCII
        jb.putInt(tiff + 14, makeBytes.size)
        jb.putInt(tiff + 18, 8 + 2 + 12 + 4)
        makeBytes.copyInto(jpeg, tiff + 8 + 2 + 12 + 4)
        jpeg[jpeg.size - 2] = 0xFF.toByte(); jpeg[jpeg.size - 1] = 0xD9.toByte()
        val exif = ExtractedFileAnalyzer.parseJpegExifBasic(jpeg)
        assertEquals("NetCam", exif["Make"])

        // 3. Footer-aware PNG carving
        val pngHdr = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)
        val pngEnd = byteArrayOf(0x49, 0x45, 0x4E, 0x44, 0xAE.toByte(), 0x42, 0x60, 0x82.toByte())
        val blob = ByteArray(10) + pngHdr + ByteArray(20) + pngEnd + ByteArray(40)
        val carved = ExtractedFileAnalyzer.carveSignatureHit(
            ByteArrayEvidenceReader(blob),
            SignatureHit("PNG", 10L, "89 50 4E 47")
        )
        assertEquals("PNG", carved.detectedMagic)
        assertEquals((pngHdr.size + 20 + pngEnd.size).toLong(), carved.sizeBytes)
        assertTrue(carved.recoveryNote.contains("IEND"))
    }

    // ── LogicalAcquisitionEngine Security & Script Builder Tests ──

    @Test
    fun `logical acquisition engine quotes shell args safely, blocks bad paths, and generates all scripts`() {
        // Shell quoting prevents injection of quotes/command substitution
        val quoted = LogicalAcquisitionEngine.shellQuote("/tmp/my 'dir'; \$(id)")
        assertEquals("'/tmp/my '\"'\"'dir'\"'\"'; \\\$(id)'".replace("\\$", "$"), quoted)

        // Output filename strips path traversal & enforces extension
        assertEquals("evil.img", LogicalAcquisitionEngine.sanitizeOutputName("../../etc/evil", ".img"))
        assertEquals("case_dump.tar.gz", LogicalAcquisitionEngine.sanitizeOutputName("case dump", ".tar.gz"))

        // Logical script
        val logical = LogicalAcquisitionEngine.buildTermuxScript(
            AcquisitionTargetType.LOGICAL_FILES,
            "/storage/emulated/0/My Folder",
            "phone_backup"
        ).getOrThrow()
        assertTrue(logical.startsWith("#!/usr/bin/env bash"))
        assertFalse(logical.contains("set -euo pipefail"))
        assertTrue(logical.contains("tar -czf"))
        assertTrue(logical.contains("sha256sum"))
        assertTrue(logical.contains("'/storage/emulated/0/My Folder'"))

        // Physical rejects non-block device paths
        assertTrue(
            LogicalAcquisitionEngine.buildTermuxScript(
                AcquisitionTargetType.PHYSICAL_DEVICE,
                "/storage/emulated/0/Download",
                "bad.img"
            ).isFailure
        )

        // Physical accepts /dev/block/* and includes root/existence checks + confirmation + SHA-256 + read-only dd
        val physical = LogicalAcquisitionEngine.buildTermuxScript(
            AcquisitionTargetType.PHYSICAL_DEVICE,
            "/dev/block/mmcblk1",
            "sd_card.img"
        ).getOrThrow()
        assertTrue(physical.contains("id -u"))
        assertTrue(physical.contains("dd if=\"\$SRC\" of=\"\$OUT_PATH\" bs=4M conv=sync,noerror"))
        assertTrue(physical.contains("Confirm READ-ONLY dd"))
        assertTrue(physical.contains("sha256sum"))

        // FAT32 lab script clamps volume label, supports pkg & apt-get, and creates clean image
        val lab = LogicalAcquisitionEngine.buildTermuxScript(
            AcquisitionTargetType.FAT32_LAB,
            "",
            "lab_test",
            fat32SizeMb = 64,
            volumeLabel = "my lab!@#"
        ).getOrThrow()
        assertTrue(lab.contains("command -v apt-get"))
        assertTrue(lab.contains("mkfs.vfat -F 32 -n 'MYLAB'"))
        assertTrue(lab.contains("mcopy -i"))
        assertTrue(lab.contains("sha256sum"))
    }

    // ── ZipEvidenceInspector Tests ──

    @Test
    fun `zip evidence inspector verifies manifest hashes, flags tampered unlisted and missing files, and extracts safely`() {
        fun sha256(bytes: ByteArray): String = java.security.MessageDigest.getInstance("SHA-256")
            .digest(bytes).joinToString("") { "%02x".format(it) }

        val okBytes = "%PDF-1.7\nSecret report\n%%EOF".toByteArray(Charsets.US_ASCII)
        val origTamperedBytes = "original".toByteArray(Charsets.US_ASCII)
        val actualTamperedBytes = "TAMPERED!".toByteArray(Charsets.US_ASCII)
        val unlistedBytes = "sneaky extra file".toByteArray(Charsets.US_ASCII)

        val manifestJson = """
            {
              "schema": "netshield-logical-acquisition/1.0",
              "createdAtUtc": "2026-12-22T20:00:00Z",
              "caseCode": "CASE-2026-001",
              "examiner": "Najm",
              "fileCount": 3,
              "files": [
                {"path":"docs/notes.txt","sizeBytes":${okBytes.size},"lastModifiedUtc":"2026-12-22T19:00:00Z","sha256":"${sha256(okBytes)}"},
                {"path":"data/config.ini","sizeBytes":${origTamperedBytes.size},"lastModifiedUtc":"2026-12-22T19:00:00Z","sha256":"${sha256(origTamperedBytes)}"},
                {"path":"missing.log","sizeBytes":10,"lastModifiedUtc":"2026-12-22T19:00:00Z","sha256":"${"c".repeat(64)}"}
              ],
              "warnings": []
            }
        """.trimIndent()

        val zipBytes = java.io.ByteArrayOutputStream().use { bos ->
            java.util.zip.ZipOutputStream(bos).use { zos ->
                fun put(name: String, data: ByteArray) {
                    zos.putNextEntry(java.util.zip.ZipEntry(name))
                    zos.write(data)
                    zos.closeEntry()
                }
                put("docs/notes.txt", okBytes)
                put("data/config.ini", actualTamperedBytes)
                put("extra/unlisted.bin", unlistedBytes)
                put("manifest.json", manifestJson.toByteArray(Charsets.UTF_8))
            }
            bos.toByteArray()
        }

        assertTrue(com.example.data.forensics.ZipEvidenceInspector.looksLikeZip(ByteArrayEvidenceReader(zipBytes)))
        val report = com.example.data.forensics.ZipEvidenceInspector.inspectStream(java.io.ByteArrayInputStream(zipBytes))
        assertTrue(report.hasManifest)
        assertEquals("CASE-2026-001", report.manifestMeta?.caseCode)
        assertEquals(3, report.entries.size)
        assertEquals(1, report.verifiedCount)
        assertEquals(1, report.mismatchCount)
        assertEquals(1, report.unlistedCount)
        assertEquals(listOf("missing.log"), report.missingFromArchive)

        val (extracted, _) = com.example.data.forensics.ZipEvidenceInspector.extractEntryBytes(
            java.io.ByteArrayInputStream(zipBytes),
            "docs/notes.txt"
        )
        val analysis = ExtractedFileAnalyzer.analyze("notes.txt", "ZIP • docs/notes.txt", extracted, false, "ok")
        assertEquals("PDF", analysis.detectedMagic)
        assertTrue(analysis.extensionMismatch)
        assertEquals(sha256(okBytes), analysis.sha256)
    }

    // ── exFAT, NTFS Recovery, Enhanced Carving & Correlation Tests ──

    @Test
    fun `exfat extractor detects boot sector, recovers active and deleted files, and correlates anomalies`() {
        val bps = 512
        val fatOffSec = 2
        val heapOffSec = 4
        val clusterCount = 16
        val image = ByteArray((heapOffSec + clusterCount) * bps)
        val bb = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN)

        // exFAT Boot Sector
        "EXFAT   ".toByteArray(Charsets.US_ASCII).copyInto(image, 3)
        bb.putLong(72, (heapOffSec + clusterCount).toLong())
        bb.putInt(80, fatOffSec)
        bb.putInt(84, 2)
        bb.putInt(88, heapOffSec)
        bb.putInt(92, clusterCount)
        bb.putInt(96, 2) // Root cluster = 2
        bb.putInt(100, 0x12345678)
        image[108] = 9 // 2^9 = 512 B/sec
        image[109] = 0 // 2^0 = 1 sec/cluster

        // FAT[2] = EOC (0xFFFFFFFF)
        bb.putInt(fatOffSec * bps + 2 * 4, -1)

        fun exfatTs(y: Int, m: Int, d: Int, h: Int): Int =
            ((y - 1980) shl 25) or (m shl 21) or (d shl 16) or (h shl 11)

        val rootOff = heapOffSec * bps
        // Entry set 1 (Active): "usb_doc.txt" at cluster 3, NoFatChain, Modified 2024 < Created 2026 (anomaly)
        val activePayload = "EXFAT_ACTIVE_PAYLOAD".toByteArray(Charsets.US_ASCII)
        val aName = "usb_doc.txt"
        image[rootOff] = 0x85.toByte()
        image[rootOff + 1] = 2 // Stream + 1 Name
        bb.putShort(rootOff + 4, 0x20)
        bb.putInt(rootOff + 8, exfatTs(2026, 6, 1, 12))  // Created
        bb.putInt(rootOff + 12, exfatTs(2024, 1, 1, 8))  // Modified (older!)
        image[rootOff + 32] = 0xC0.toByte()
        image[rootOff + 33] = 0x02 // NoFatChain
        image[rootOff + 35] = aName.length.toByte()
        bb.putInt(rootOff + 52, 3) // FirstCluster = 3
        bb.putLong(rootOff + 56, activePayload.size.toLong())
        image[rootOff + 64] = 0xC1.toByte()
        aName.toByteArray(Charsets.UTF_16LE).copyInto(image, rootOff + 66)
        activePayload.copyInto(image, (heapOffSec + (3 - 2)) * bps)

        // Entry set 2 (Deleted): "gone.txt" at cluster 4
        val delPayload = "EXFAT_DELETED_SECRET".toByteArray(Charsets.US_ASCII)
        val dOff = rootOff + 96
        val dName = "gone.txt"
        image[dOff] = 0x05.toByte() // Deleted File Entry
        image[dOff + 1] = 2
        bb.putShort(dOff + 4, 0x20)
        image[dOff + 32] = 0x40.toByte() // Deleted Stream Ext
        image[dOff + 33] = 0x02
        image[dOff + 35] = dName.length.toByte()
        bb.putInt(dOff + 52, 4) // FirstCluster = 4
        bb.putLong(dOff + 56, delPayload.size.toLong())
        image[dOff + 64] = 0x41.toByte() // Deleted Name Ext
        dName.toByteArray(Charsets.UTF_16LE).copyInto(image, dOff + 66)
        delPayload.copyInto(image, (heapOffSec + (4 - 2)) * bps)

        val reader = ByteArrayEvidenceReader(image)
        val disk = DiskImageAnalyzer.analyze(reader, 512)
        assertTrue(disk.filesystems.any { it.fsType == "exFAT" })

        val exReport = com.example.data.forensics.ExFatForensicExtractor.scanAllExFat(reader, disk)
        assertEquals(1, exReport.totalActive)
        assertEquals(1, exReport.totalDeleted)
        assertEquals(1, exReport.totalAnomalies)

        val allEntries = exReport.volumes.flatMap { it.entries }
        val activeExtracted = com.example.data.forensics.ExFatForensicExtractor.extractEntryBytes(
            reader, allEntries.first { !it.isDeleted }
        )
        assertEquals("EXFAT_ACTIVE_PAYLOAD", String(activeExtracted.bytes, Charsets.US_ASCII))

        val deletedExtracted = com.example.data.forensics.ExFatForensicExtractor.extractEntryBytes(
            reader, allEntries.first { it.isDeleted }
        )
        assertEquals("EXFAT_DELETED_SECRET", String(deletedExtracted.bytes, Charsets.US_ASCII))

        val corr = ForensicCorrelationEngine.correlate(
            emptyList(), emptyList(), null, emptyList(), disk, null, null, exReport, null, null
        )
        assertTrue(corr.alerts.any { it.id == "exfat:deleted" })
        assertTrue(corr.alerts.any { it.id == "exfat:mac_anomaly" })
    }

    @Test
    fun `ntfs forensic extractor recovers deleted resident data and active non-resident data runs`() {
        val bps = 512
        val spc = 2 // 1024 B clusters
        val clusterSize = bps * spc
        val mftLcn = 1L
        val recordSize = 1024
        val image = ByteArray(clusterSize * 6)
        val boot = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN)

        // NTFS Boot Sector
        "NTFS    ".toByteArray(Charsets.US_ASCII).copyInto(image, 3)
        boot.putShort(11, bps.toShort())
        image[13] = spc.toByte()
        boot.putLong(48, mftLcn)
        image[64] = (-10).toByte() // 1024 B MFT records

        fun buildMftRecord(
            inUse: Boolean,
            name: String,
            residentPayload: ByteArray?,
            nonResidentRun: Pair<Long, Long>?,
            logicalSize: Long
        ): ByteArray {
            val rec = ByteArray(recordSize)
            val rb = ByteBuffer.wrap(rec).order(ByteOrder.LITTLE_ENDIAN)
            "FILE".toByteArray(Charsets.US_ASCII).copyInto(rec, 0)
            rb.putShort(4, 48) // USA off
            rb.putShort(6, 3)  // USA count (USN + 2 sectors)
            rb.putShort(16, 1)
            rb.putShort(20, 56) // first attr
            rb.putShort(22, if (inUse) 1 else 0)
            rb.putShort(48, 0x0005)
            rb.putShort(50, 0x0000)
            rb.putShort(52, 0x0000)
            var off = 56
            // $FILE_NAME (0x30)
            val nBytes = name.toByteArray(Charsets.UTF_16LE)
            val fnLen = 66 + nBytes.size
            val fnAttrLen = ((24 + fnLen) + 7) and 7.inv()
            rb.putInt(off, 0x30)
            rb.putInt(off + 4, fnAttrLen)
            rb.putInt(off + 16, fnLen)
            rb.putShort(off + 20, 24)
            rec[off + 24 + 64] = name.length.toByte()
            rec[off + 24 + 65] = 1 // Win32
            nBytes.copyInto(rec, off + 24 + 66)
            off += fnAttrLen

            if (residentPayload != null) {
                val dAttrLen = ((24 + residentPayload.size) + 7) and 7.inv()
                rb.putInt(off, 0x80)
                rb.putInt(off + 4, dAttrLen)
                rb.putInt(off + 16, residentPayload.size)
                rb.putShort(off + 20, 24)
                residentPayload.copyInto(rec, off + 24)
                off += dAttrLen
            } else if (nonResidentRun != null) {
                val dAttrLen = 64
                rb.putInt(off, 0x80)
                rb.putInt(off + 4, dAttrLen)
                rec[off + 8] = 1 // non-resident
                rb.putShort(off + 32, 56) // runlist offset
                rb.putLong(off + 48, logicalSize)
                rec[off + 56] = 0x11 // 1-byte len, 1-byte LCN delta
                rec[off + 57] = nonResidentRun.second.toByte()
                rec[off + 58] = nonResidentRun.first.toByte()
                rec[off + 59] = 0x00
                off += dAttrLen
            }
            rb.putInt(off, -1)
            rb.putShort(510, 0x0005)
            rb.putShort(1022, 0x0005)
            return rec
        }

        // Record #0: $MFT spanning 2 records at LCN 1 (1 cluster = 1024 B, so make run length 2 clusters!)
        val rec0 = buildMftRecord(true, "\$MFT", null, 1L to 2L, (recordSize * 2).toLong())
        val deletedPayload = "NTFS_DELETED_RESIDENT_OK".toByteArray(Charsets.US_ASCII)
        val rec1 = buildMftRecord(false, "secret.txt", deletedPayload, null, deletedPayload.size.toLong())
        val nonResPayload = "NTFS_NONRES_RUN_DATA!".toByteArray(Charsets.US_ASCII)
        nonResPayload.copyInto(image, 4 * clusterSize)
        val rec2 = buildMftRecord(true, "report.log", null, 4L to 1L, nonResPayload.size.toLong())
        // Re-emit rec0 with 3 clusters run length
        val rec0Full = buildMftRecord(true, "\$MFT", null, 1L to 3L, (recordSize * 3).toLong())
        rec0Full.copyInto(image, 1 * clusterSize)
        rec1.copyInto(image, 1 * clusterSize + recordSize)
        rec2.copyInto(image, 1 * clusterSize + recordSize * 2)

        val reader = ByteArrayEvidenceReader(image)
        val report = com.example.data.forensics.NtfsForensicExtractor.scanVolume(reader, 0L, image.size.toLong())
        assertEquals(1, report.deletedCount)
        assertEquals(1, report.activeCount)

        val delRes = com.example.data.forensics.NtfsForensicExtractor.extractEntryBytes(
            reader, report.entries.first { it.isDeleted }
        )
        assertEquals("NTFS_DELETED_RESIDENT_OK", String(delRes.bytes, Charsets.US_ASCII))

        val actRes = com.example.data.forensics.NtfsForensicExtractor.extractEntryBytes(
            reader, report.entries.first { !it.isDeleted }
        )
        assertEquals("NTFS_NONRES_RUN_DATA!", String(actRes.bytes, Charsets.US_ASCII))

        // Verify EOCD-aware ZIP carving + SQLite 3 page-size carving
        val zipBlob = ByteArray(8) + byteArrayOf(0x50, 0x4B, 0x03, 0x04) + ByteArray(10) +
            byteArrayOf(0x50, 0x4B, 0x05, 0x06) + ByteArray(18) + ByteArray(40)
        val carvedZip = ExtractedFileAnalyzer.carveSignatureHit(
            ByteArrayEvidenceReader(zipBlob),
            SignatureHit("ZIP/DOCX/APK", 8L, "50 4B 03 04")
        )
        assertTrue(carvedZip.recoveryNote.contains("EOCD"))
        assertEquals(36L, carvedZip.sizeBytes)

        val sqliteHdr = ByteArray(64)
        "SQLite format 3\u0000".toByteArray(Charsets.US_ASCII).copyInto(sqliteHdr, 0)
        ByteBuffer.wrap(sqliteHdr).order(ByteOrder.BIG_ENDIAN).apply {
            putShort(16, 512)
            putInt(28, 2) // 2 pages * 512 = 1024
        }
        val carvedDb = ExtractedFileAnalyzer.carveSignatureHit(
            ByteArrayEvidenceReader(ByteArray(4) + sqliteHdr),
            SignatureHit("SQLite 3", 4L, "53 51 4C 69")
        )
        assertTrue(carvedDb.recoveryNote.contains("SQLite 3"))
    }

    @Test
    fun `diagnostic snapshot collector builds sealed zip compatible with zip evidence inspector`() {
        val snapshot = com.example.data.network.NetworkSnapshot(
            capturedAtMillis = 1_766_433_600_000L,
            isConnected = true,
            transportLabel = "Wi-Fi",
            isVpnActive = false,
            isValidated = true,
            isCaptivePortal = false,
            isMetered = false,
            isPrivateDnsActive = true,
            privateDnsServer = "dns.quad9.net",
            interfaceName = "wlan0",
            ipv4Address = "192.168.1.42",
            ipv6Address = "fe80::1",
            gatewayIp = "192.168.1.1",
            dnsServers = listOf("192.168.1.1"),
            mtu = 1500,
            downstreamKbps = 50_000,
            upstreamKbps = 15_000,
            securityPatch = "2026-11-05",
            securityScore = 88,
            scoreSummary = "جيد",
            deviceChecks = emptyList()
        )
        val scopeState = com.example.ui.state.ScopeUiState(
            enforced = true,
            allowedTargets = listOf("lab.example.com", "192.168.1.1")
        )
        val finding = FindingEntity(
            id = "f-snap-1",
            host = "192.168.1.1",
            port = 80,
            source = "http-check",
            title = "HTTP بدون تشفير",
            description = "ينصح بتفعيل HTTPS",
            severity = "MEDIUM",
            remediation = "تفعيل TLS",
            status = "open",
            priorityTier = "P2"
        )
        val scan = com.example.data.local.ScanRecord(
            id = 1L,
            timestamp = 1_766_433_500_000L,
            type = "PING",
            target = "192.168.1.1",
            riskLevel = "LOW",
            latencyMs = 12L,
            summary = "متاح",
            details = "ICMP/TCP ok"
        )

        val artifacts = com.example.data.forensics.DiagnosticSnapshotCollector.buildArtifacts(
            nowUtc = "2026-12-22T20:00:00Z",
            snapshot = snapshot,
            scopeState = scopeState,
            findings = listOf(finding),
            scanHistory = listOf(scan),
            caseCode = "CASE-2026-077",
            examiner = "نجم الدين الشعبي"
        )
        val names = artifacts.map { it.first }
        assertTrue(names.contains("summary_ar.txt"))
        assertTrue(names.contains("device_info.json"))
        assertTrue(names.contains("network_snapshot.json"))
        assertTrue(names.contains("scope_allowlist.json"))
        assertTrue(names.contains("findings_report.json"))
        assertTrue(names.contains("scan_history.json"))

        val map = artifacts.associate { it.first to String(it.second, Charsets.UTF_8) }
        assertTrue(map.getValue("network_snapshot.json").contains("192.168.1.42"))
        assertTrue(map.getValue("scope_allowlist.json").contains("lab.example.com"))
        assertTrue(map.getValue("findings_report.json").contains("HTTP بدون تشفير"))
        assertTrue(map.getValue("scan_history.json").contains("PING"))
        assertTrue(map.getValue("summary_ar.txt").contains("CASE-2026-077"))

        // Seal into a ZIP with manifest.json exactly as collectAndSaveZip does, and verify with ZipEvidenceInspector
        fun sha256(bytes: ByteArray): String = java.security.MessageDigest.getInstance("SHA-256")
            .digest(bytes).joinToString("") { "%02x".format(it) }

        val filesJson = org.json.JSONArray()
        val zipBytes = java.io.ByteArrayOutputStream().use { bos ->
            java.util.zip.ZipOutputStream(bos).use { zos ->
                for ((path, data) in artifacts) {
                    zos.putNextEntry(java.util.zip.ZipEntry(path))
                    zos.write(data)
                    zos.closeEntry()
                    filesJson.put(org.json.JSONObject().apply {
                        put("path", path)
                        put("sizeBytes", data.size)
                        put("lastModifiedUtc", "2026-12-22T20:00:00Z")
                        put("sha256", sha256(data))
                    })
                }
                val manifest = org.json.JSONObject().apply {
                    put("schema", "netshield-logical-acquisition/1.0")
                    put("source", "in-app-diagnostic-collector")
                    put("createdAtUtc", "2026-12-22T20:00:00Z")
                    put("caseCode", "CASE-2026-077")
                    put("examiner", "نجم الدين الشعبي")
                    put("fileCount", artifacts.size)
                    put("files", filesJson)
                    put("warnings", org.json.JSONArray())
                }.toString(2)
                zos.putNextEntry(java.util.zip.ZipEntry("manifest.json"))
                zos.write(manifest.toByteArray(Charsets.UTF_8))
                zos.closeEntry()
            }
            bos.toByteArray()
        }

        val inspected = com.example.data.forensics.ZipEvidenceInspector.inspectStream(
            java.io.ByteArrayInputStream(zipBytes)
        )
        assertTrue(inspected.hasManifest)
        assertEquals(artifacts.size, inspected.verifiedCount)
        assertEquals(0, inspected.mismatchCount)
        assertEquals(0, inspected.unlistedCount)
        assertTrue(inspected.missingFromArchive.isEmpty())
    }
}

