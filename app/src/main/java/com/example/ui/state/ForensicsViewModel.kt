package com.example.ui.state

import android.app.Application
import android.content.Intent
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.forensics.CasePdfExporter
import com.example.data.forensics.CaseReportExporter
import com.example.data.forensics.CorrelationReport
import com.example.data.forensics.CustodyHeadSignature
import com.example.data.forensics.CustodySigner
import com.example.data.forensics.DeepFilesystemAnalyzer
import com.example.data.forensics.DeepFilesystemReport
import com.example.data.forensics.DiagnosticSnapshotCollector
import com.example.data.forensics.DiskImageAnalysisReport
import com.example.data.forensics.DiskImageAnalyzer
import com.example.data.forensics.ExtractedFileAnalysis
import com.example.data.forensics.ExtractedFileAnalyzer
import com.example.data.forensics.Fat32ForensicEntry
import com.example.data.forensics.Fat32ForensicExtractor
import com.example.data.forensics.Fat32ForensicReport
import com.example.data.forensics.ForensicCorrelationEngine
import com.example.data.forensics.HexDumpLine
import com.example.data.forensics.LogicalAcquisitionEngine
import com.example.data.forensics.LogicalArchiveResult
import com.example.data.local.ScanRecord
import com.example.data.network.NetworkSnapshot
import com.example.data.forensics.ExFatForensicEntry
import com.example.data.forensics.ExFatForensicExtractor
import com.example.data.forensics.ExFatForensicReport
import com.example.data.forensics.NtfsForensicExtractor
import com.example.data.forensics.NtfsRecoverableEntry
import com.example.data.forensics.NtfsRecoveryReport
import com.example.data.forensics.SignatureHit
import com.example.data.forensics.ZipContainerReport
import com.example.data.forensics.ZipEvidenceEntry
import com.example.data.forensics.ZipEvidenceInspector
import com.example.data.local.FindingEntity
import com.example.data.local.CaseEntity
import com.example.data.local.CasePriority
import com.example.data.local.CaseRepository
import com.example.data.local.CaseStatus
import com.example.data.local.CaseWithCounts
import com.example.data.local.CustodyAction
import com.example.data.local.CustodyEventEntity
import com.example.data.local.CustodyVerificationResult
import com.example.data.local.EvidenceEntity
import com.example.data.local.EvidenceType
import com.example.data.local.NetShieldDatabase
import com.example.data.local.SafEvidenceInspection
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class ExportedPayload(
    val content: String,
    val mimeType: String,
    val subject: String
)

data class ForensicsUiState(
    val isInspectingFile: Boolean = false,
    val isAnalyzingImage: Boolean = false,
    val isExtractingFile: Boolean = false,
    val isAcquiring: Boolean = false,
    val verifyingEvidenceId: Long? = null,
    val pendingSafInspection: SafEvidenceInspection? = null,
    val activeImageUri: String? = null,
    val diskReport: DiskImageAnalysisReport? = null,
    val deepReport: DeepFilesystemReport? = null,
    val fat32ForensicReport: Fat32ForensicReport? = null,
    val exFatForensicReport: ExFatForensicReport? = null,
    val ntfsRecoveryReport: NtfsRecoveryReport? = null,
    val zipReport: ZipContainerReport? = null,
    val inspectedFile: ExtractedFileAnalysis? = null,
    val lastAcquisition: LogicalArchiveResult? = null,
    val correlationReport: CorrelationReport? = null,
    val hexLines: List<HexDumpLine> = emptyList(),
    val selectedCaseFilterId: Long? = null,
    val selectedEvidenceFilterId: Long? = null,
    val chainVerification: CustodyVerificationResult? = null,
    val headSignature: CustodyHeadSignature? = null,
    val isVerifyingChain: Boolean = false,
    val exportedJson: String? = null,
    val exportedDossier: ExportedPayload? = null,
    val message: String? = null,
    val error: String? = null
)

private data class ImageAnalysisBundle(
    val report: DiskImageAnalysisReport,
    val deep: DeepFilesystemReport,
    val fat32: Fat32ForensicReport,
    val exfat: ExFatForensicReport,
    val ntfsRecovery: NtfsRecoveryReport,
    val zip: ZipContainerReport?,
    val hex: List<HexDumpLine>
)

class ForensicsViewModel(application: Application) : AndroidViewModel(application) {

    private val db = NetShieldDatabase.getInstance(application.applicationContext)
    private val repository = CaseRepository(db)

    val casesWithCounts: StateFlow<List<CaseWithCounts>> = repository.allCasesWithCounts.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    val allCases: StateFlow<List<CaseEntity>> = repository.allCases.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    val evidenceList: StateFlow<List<EvidenceEntity>> = repository.allEvidence.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    val custodyEvents: StateFlow<List<CustodyEventEntity>> = repository.allCustodyEvents.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    private val _uiState = MutableStateFlow(ForensicsUiState())
    val uiState: StateFlow<ForensicsUiState> = _uiState.asStateFlow()

    init {
        verifyChain()
    }

    fun clearFeedback() {
        _uiState.update { it.copy(message = null, error = null) }
    }

    fun clearExportedJson() {
        _uiState.update { it.copy(exportedJson = null) }
    }

    fun clearPendingInspection() {
        _uiState.update { it.copy(pendingSafInspection = null) }
    }

    fun setCaseFilter(caseId: Long?) {
        _uiState.update { it.copy(selectedCaseFilterId = caseId, selectedEvidenceFilterId = null) }
    }

    fun setEvidenceFilter(caseId: Long?, evidenceId: Long?) {
        _uiState.update { it.copy(selectedCaseFilterId = caseId, selectedEvidenceFilterId = evidenceId) }
    }

    // ── Cases ──

    fun createCase(
        caseCode: String,
        title: String,
        description: String,
        investigatorName: String,
        authorizationRef: String,
        status: CaseStatus,
        priority: CasePriority,
        onSuccess: () -> Unit = {}
    ) {
        viewModelScope.launch {
            repository.createCase(
                caseCode = caseCode,
                title = title,
                description = description,
                investigatorName = investigatorName,
                authorizationRef = authorizationRef,
                status = status,
                priority = priority
            ).onSuccess { created ->
                _uiState.update { it.copy(message = "تم تسجيل القضية ${created.caseCode} بنجاح.", error = null) }
                onSuccess()
            }.onFailure { err ->
                _uiState.update { it.copy(error = err.message ?: "تعذّر إنشاء القضية.", message = null) }
            }
        }
    }

    fun updateCase(
        existing: CaseEntity,
        title: String,
        description: String,
        investigatorName: String,
        authorizationRef: String,
        status: CaseStatus,
        priority: CasePriority,
        onSuccess: () -> Unit = {}
    ) {
        viewModelScope.launch {
            repository.updateCase(
                existing = existing,
                title = title,
                description = description,
                investigatorName = investigatorName,
                authorizationRef = authorizationRef,
                status = status,
                priority = priority
            ).onSuccess { updated ->
                _uiState.update { it.copy(message = "تم تحديث بيانات القضية ${updated.caseCode}.", error = null) }
                onSuccess()
            }.onFailure { err ->
                _uiState.update { it.copy(error = err.message ?: "تعذّر تحديث القضية.", message = null) }
            }
        }
    }

    fun setCaseArchived(caseId: Long, archived: Boolean) {
        viewModelScope.launch {
            repository.setCaseArchived(caseId, archived)
                .onSuccess {
                    val msg = if (archived) "تمت أرشفة القضية وحفظ سجلاتها." else "تمت استعادة القضية من الأرشيف."
                    _uiState.update { it.copy(message = msg, error = null) }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(error = err.message ?: "تعذّر تغيير حالة الأرشفة.", message = null) }
                }
        }
    }

    fun deleteCaseControlled(caseId: Long) {
        viewModelScope.launch {
            repository.deleteCaseControlled(caseId)
                .onSuccess {
                    _uiState.update {
                        it.copy(
                            selectedCaseFilterId = if (it.selectedCaseFilterId == caseId) null else it.selectedCaseFilterId,
                            message = "تم حذف القضية غير المرتبطة بأي أدلة أو أحداث حيازة.",
                            error = null
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(error = err.message ?: "رُفض حذف القضية.", message = null) }
                }
        }
    }

    // ── Evidence ──

    fun inspectPickedFile(uri: Uri) {
        val ctx = getApplication<Application>().applicationContext
        // Persist read-only SAF permission if provider allows it (no broad storage permissions)
        runCatching {
            ctx.contentResolver.takePersistableUriPermission(
                uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION
            )
        }
        _uiState.update { it.copy(isInspectingFile = true, error = null) }
        viewModelScope.launch {
            repository.inspectSafDocument(ctx, uri)
                .onSuccess { info ->
                    _uiState.update {
                        it.copy(
                            isInspectingFile = false,
                            pendingSafInspection = info,
                            message = "تمت قراءة الملف وحساب SHA-256 بنجاح (${info.headerSignature})."
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(
                            isInspectingFile = false,
                            error = err.message ?: "تعذّر فحص الملف المختار."
                        )
                    }
                }
        }
    }

    fun registerEvidence(
        caseId: Long,
        evidenceCode: String,
        label: String,
        type: EvidenceType,
        sourceUri: String,
        fileName: String,
        fileSizeBytes: Long,
        sha256: String,
        headerSignature: String,
        collectedBy: String,
        notes: String,
        logCollectionCustody: Boolean,
        onSuccess: () -> Unit = {}
    ) {
        viewModelScope.launch {
            repository.registerEvidence(
                caseId = caseId,
                evidenceCode = evidenceCode,
                label = label,
                type = type,
                sourceUri = sourceUri,
                fileName = fileName,
                fileSizeBytes = fileSizeBytes,
                sha256 = sha256,
                headerSignature = headerSignature,
                collectedBy = collectedBy,
                notes = notes,
                logCollectionCustody = logCollectionCustody
            ).onSuccess { saved ->
                _uiState.update {
                    it.copy(
                        pendingSafInspection = null,
                        message = "تم تسجيل الدليل ${saved.evidenceCode} وربطه بالقضية.",
                        error = null
                    )
                }
                verifyChain()
                onSuccess()
            }.onFailure { err ->
                _uiState.update { it.copy(error = err.message ?: "تعذّر تسجيل الدليل.", message = null) }
            }
        }
    }

    fun updateEvidence(
        existing: EvidenceEntity,
        label: String,
        type: EvidenceType,
        collectedBy: String,
        notes: String,
        onSuccess: () -> Unit = {}
    ) {
        viewModelScope.launch {
            repository.updateEvidence(
                existing = existing,
                label = label,
                type = type,
                collectedBy = collectedBy,
                notes = notes
            ).onSuccess { updated ->
                _uiState.update { it.copy(message = "تم تحديث بيانات الدليل ${updated.evidenceCode}.", error = null) }
                onSuccess()
            }.onFailure { err ->
                _uiState.update { it.copy(error = err.message ?: "تعذّر تحديث الدليل.", message = null) }
            }
        }
    }

    fun verifyEvidenceIntegrity(evidenceId: Long) {
        if (_uiState.value.verifyingEvidenceId != null) return
        val ctx = getApplication<Application>().applicationContext
        _uiState.update { it.copy(verifyingEvidenceId = evidenceId, error = null) }
        viewModelScope.launch {
            repository.verifyEvidenceIntegrity(ctx, evidenceId)
                .onSuccess { status ->
                    _uiState.update {
                        it.copy(
                            verifyingEvidenceId = null,
                            message = "نتيجة التحقق من البصمة: ${status.labelAr}"
                        )
                    }
                    verifyChain()
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(
                            verifyingEvidenceId = null,
                            error = err.message ?: "تعذّر التحقق من الدليل."
                        )
                    }
                }
        }
    }

    fun deleteEvidenceControlled(evidenceId: Long) {
        viewModelScope.launch {
            repository.deleteEvidenceControlled(evidenceId)
                .onSuccess {
                    _uiState.update {
                        it.copy(
                            message = "تم حذف الدليل بنجاح (لم يكن مرتبطاً بأحداث حيازة).",
                            error = null
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(error = err.message ?: "رُفض حذف الدليل.", message = null) }
                }
        }
    }

    // ── Chain of Custody ──

    fun appendCustodyEvent(
        caseId: Long,
        evidenceId: Long?,
        action: CustodyAction,
        actor: String,
        fromHolder: String,
        toHolder: String,
        purpose: String,
        notes: String,
        onSuccess: () -> Unit = {}
    ) {
        viewModelScope.launch {
            repository.appendCustodyEvent(
                caseId = caseId,
                evidenceId = evidenceId,
                action = action,
                actor = actor,
                fromHolder = fromHolder,
                toHolder = toHolder,
                purpose = purpose,
                notes = notes
            ).onSuccess { event ->
                _uiState.update {
                    it.copy(
                        message = "تمت إضافة الحدث #${event.sequence} إلى سلسلة الحيازة.",
                        error = null
                    )
                }
                verifyChain()
                onSuccess()
            }.onFailure { err ->
                _uiState.update { it.copy(error = err.message ?: "تعذّر تسجيل حدث الحيازة.", message = null) }
            }
        }
    }

    fun verifyChain() {
        if (_uiState.value.isVerifyingChain) return
        _uiState.update { it.copy(isVerifyingChain = true) }
        viewModelScope.launch {
            val res = repository.verifyCustodyChain()
            _uiState.update { it.copy(isVerifyingChain = false, chainVerification = res) }
        }
    }

    fun clearExportedDossier() {
        _uiState.update { it.copy(exportedDossier = null) }
    }

    fun exportCustodyJson(caseIdFilter: Long? = null) {
        viewModelScope.launch {
            repository.exportCustodyJson(caseIdFilter)
                .onSuccess { json ->
                    _uiState.update { it.copy(exportedJson = json, error = null) }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(error = err.message ?: "تعذّر تصدير السجل.", exportedJson = null) }
                }
        }
    }

    fun signChainHead() {
        viewModelScope.launch {
            val events = custodyEvents.value
            val latest = events.maxByOrNull { it.sequence }
            if (latest == null) {
                _uiState.update { it.copy(error = "لا توجد أحداث حيازة لتوقيعها بعد.") }
                return@launch
            }
            val result = withContext(Dispatchers.IO) {
                CustodySigner.signChainHead(latest.eventHash, latest.sequence)
            }
            result.onSuccess { sig ->
                _uiState.update {
                    it.copy(
                        headSignature = sig,
                        message = "تم توقيع رأس السلسلة #${latest.sequence} عبر Android Keystore (${sig.algorithm}).",
                        error = null
                    )
                }
            }.onFailure { err ->
                _uiState.update { it.copy(error = "تعذّر التوقيع عبر Keystore: ${err.message}") }
            }
        }
    }

    fun exportCaseDossier(caseId: Long, asHtml: Boolean) {
        viewModelScope.launch {
            val targetCase = allCases.value.firstOrNull { it.id == caseId }
            if (targetCase == null) {
                _uiState.update { it.copy(error = "القضية غير موجودة.") }
                return@launch
            }
            val verification = repository.verifyCustodyChain()
            val caseEvidence = evidenceList.value.filter { it.caseId == caseId }
            val caseEvents = custodyEvents.value.filter { it.caseId == caseId }
            val headSig = custodyEvents.value.maxByOrNull { it.sequence }?.let { latest ->
                withContext(Dispatchers.IO) {
                    CustodySigner.signChainHead(latest.eventHash, latest.sequence).getOrNull()
                }
            }
            val content = if (asHtml) {
                CaseReportExporter.buildHtmlDossier(targetCase, caseEvidence, caseEvents, verification, headSig)
            } else {
                CaseReportExporter.buildJsonDossier(targetCase, caseEvidence, caseEvents, verification, headSig)
            }
            _uiState.update {
                it.copy(
                    headSignature = headSig ?: it.headSignature,
                    chainVerification = verification,
                    exportedDossier = ExportedPayload(
                        content = content,
                        mimeType = if (asHtml) "text/html" else "application/json",
                        subject = "NetShield Case Dossier ${targetCase.caseCode}"
                    ),
                    error = null
                )
            }
        }
    }

    fun exportCasePdf(caseId: Long, destUri: Uri) {
        val ctx = getApplication<Application>().applicationContext
        viewModelScope.launch {
            val targetCase = allCases.value.firstOrNull { it.id == caseId }
            if (targetCase == null) {
                _uiState.update { it.copy(error = "القضية غير موجودة.") }
                return@launch
            }
            val verification = repository.verifyCustodyChain()
            val caseEvidence = evidenceList.value.filter { it.caseId == caseId }
            val caseEvents = custodyEvents.value.filter { it.caseId == caseId }
            val headSig = custodyEvents.value.maxByOrNull { it.sequence }?.let { latest ->
                withContext(Dispatchers.IO) {
                    CustodySigner.signChainHead(latest.eventHash, latest.sequence).getOrNull()
                }
            }
            val cur = _uiState.value
            val res = withContext(Dispatchers.IO) {
                CasePdfExporter.exportToUri(
                    context = ctx,
                    destUri = destUri,
                    forensicCase = targetCase,
                    evidence = caseEvidence,
                    custodyEvents = caseEvents,
                    verification = verification,
                    signature = headSig,
                    diskReport = cur.diskReport,
                    fat32Report = cur.fat32ForensicReport,
                    exFatReport = cur.exFatForensicReport,
                    ntfsRecoveryReport = cur.ntfsRecoveryReport,
                    zipReport = cur.zipReport,
                    correlationReport = cur.correlationReport
                )
            }
            res.onSuccess {
                _uiState.update {
                    it.copy(
                        headSignature = headSig ?: it.headSignature,
                        chainVerification = verification,
                        message = "تم تصدير تقرير PDF الشامل للقضية ${targetCase.caseCode} بنجاح.",
                        error = null
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(error = err.message ?: "تعذّر تصدير تقرير PDF.")
                }
            }
        }
    }

    fun collectDiagnosticSnapshotZip(
        destZipUri: Uri,
        archiveFileName: String,
        snapshot: NetworkSnapshot,
        scopeState: ScopeUiState,
        findings: List<FindingEntity>,
        scanHistory: List<ScanRecord>
    ) {
        if (_uiState.value.isAcquiring) return
        val ctx = getApplication<Application>().applicationContext
        val selectedCase = _uiState.value.selectedCaseFilterId?.let { id ->
            allCases.value.firstOrNull { it.id == id }
        }
        _uiState.update { it.copy(isAcquiring = true, error = null) }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                DiagnosticSnapshotCollector.collectAndSaveZip(
                    context = ctx,
                    destZipUri = destZipUri,
                    archiveFileName = archiveFileName,
                    snapshot = snapshot,
                    scopeState = scopeState,
                    findings = findings,
                    scanHistory = scanHistory,
                    caseCode = selectedCase?.caseCode ?: "",
                    examiner = selectedCase?.investigatorName ?: ""
                )
            }
            res.onSuccess { result ->
                _uiState.update {
                    it.copy(
                        isAcquiring = false,
                        lastAcquisition = result,
                        message = "تم جمع لقطة الشبكة والنطاق والجهاز (${result.fileName} — ${result.entryCount} ملف) وحساب SHA-256."
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isAcquiring = false,
                        error = err.message ?: "تعذّر جمع لقطة البيانات."
                    )
                }
            }
        }
    }

    // ── Read-Only Disk Image & Hex Lab ──

    fun analyzeDiskImage(uri: Uri, sectorSize: Int) {
        if (_uiState.value.isAnalyzingImage) return
        val ctx = getApplication<Application>().applicationContext
        runCatching {
            ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        // Never leave an earlier image visible after a failed source change.
        _uiState.update { it.copy(
            isAnalyzingImage = true, error = null, activeImageUri = null,
            diskReport = null, deepReport = null, fat32ForensicReport = null,
            exFatForensicReport = null, ntfsRecoveryReport = null, zipReport = null,
            inspectedFile = null, hexLines = emptyList(), correlationReport = null
        ) }
        viewModelScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                DiskImageAnalyzer.openSeekableReader(ctx, uri).map { reader ->
                    reader.use {
                        val isZip = ZipEvidenceInspector.looksLikeZip(it)
                        val report = DiskImageAnalyzer.analyze(it, sectorSize)
                        val deep = DeepFilesystemAnalyzer.analyzeFilesystems(it, report)
                        val fat32 = Fat32ForensicExtractor.scanAllFat32(it, report)
                        val exfat = ExFatForensicExtractor.scanAllExFat(it, report)
                        val ntfsRec = NtfsForensicExtractor.scanAllNtfs(it, report)
                        val zip = if (isZip) ZipEvidenceInspector.inspectUri(ctx, uri).getOrNull() else null
                        val hex = DiskImageAnalyzer.readHexDump(it, 0L, 256)
                        ImageAnalysisBundle(report, deep, fat32, exfat, ntfsRec, zip, hex)
                    }
                }
            }
            outcome.onSuccess { bundle ->
                val totalActive = bundle.fat32.totalActive + bundle.exfat.totalActive + bundle.ntfsRecovery.totalActive
                val totalDeleted = bundle.fat32.totalDeleted + bundle.exfat.totalDeleted + bundle.ntfsRecovery.totalDeleted
                val summaryMsg = if (bundle.zip != null) {
                    val z = bundle.zip
                    if (z.hasManifest) {
                        "تم فحص حاوية ZIP: ${z.entries.size} ملف • مطابق: ${z.verifiedCount} • تباين: ${z.mismatchCount} • مفقود: ${z.missingFromArchive.size}."
                    } else {
                        "تم فحص أرشيف ZIP: ${z.entries.size} ملف (بدون manifest.json)."
                    }
                } else {
                    "اكتمل التحليل: ${bundle.report.detectedScheme} • نشط: $totalActive • محذوف: $totalDeleted • تواقيع: ${bundle.report.signatureHits.size}."
                }
                _uiState.update {
                    it.copy(
                        isAnalyzingImage = false,
                        activeImageUri = uri.toString(),
                        diskReport = bundle.report,
                        deepReport = bundle.deep,
                        fat32ForensicReport = bundle.fat32,
                        exFatForensicReport = bundle.exfat,
                        ntfsRecoveryReport = bundle.ntfsRecovery,
                        zipReport = bundle.zip,
                        inspectedFile = null,
                        hexLines = bundle.hex,
                        message = summaryMsg
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isAnalyzingImage = false,
                        error = err.message ?: "تعذّر تحليل الصورة المختارة."
                    )
                }
            }
        }
    }

    fun inspectExFatEntry(entry: ExFatForensicEntry) {
        val uriStr = _uiState.value.activeImageUri ?: return
        if (_uiState.value.isExtractingFile) return
        val ctx = getApplication<Application>().applicationContext
        _uiState.update { it.copy(isExtractingFile = true, error = null) }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                DiskImageAnalyzer.openSeekableReader(ctx, Uri.parse(uriStr)).map { reader ->
                    reader.use {
                        val extracted = ExFatForensicExtractor.extractEntryBytes(it, entry)
                        ExtractedFileAnalyzer.analyze(
                            fileName = entry.displayName.substringAfterLast('/'),
                            sourceLabel = if (entry.isDeleted) "exFAT محذوف (0x05) • Cluster #${entry.firstCluster}" else "exFAT • Cluster #${entry.firstCluster}",
                            bytes = extracted.bytes,
                            isDeletedOrCarved = entry.isDeleted,
                            recoveryNote = extracted.recoveryNote,
                            createdUtc = entry.createdUtc,
                            modifiedUtc = entry.modifiedUtc,
                            accessedDateUtc = entry.accessedUtc
                        )
                    }
                }
            }
            res.onSuccess { analysis ->
                _uiState.update { it.copy(isExtractingFile = false, inspectedFile = analysis) }
            }.onFailure { err ->
                _uiState.update { it.copy(isExtractingFile = false, error = err.message ?: "تعذّر استخراج ملف exFAT.") }
            }
        }
    }

    fun inspectNtfsEntry(entry: NtfsRecoverableEntry) {
        val uriStr = _uiState.value.activeImageUri ?: return
        if (_uiState.value.isExtractingFile) return
        val ctx = getApplication<Application>().applicationContext
        _uiState.update { it.copy(isExtractingFile = true, error = null) }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                DiskImageAnalyzer.openSeekableReader(ctx, Uri.parse(uriStr)).map { reader ->
                    reader.use {
                        val extracted = NtfsForensicExtractor.extractEntryBytes(it, entry)
                        ExtractedFileAnalyzer.analyze(
                            fileName = entry.fileName,
                            sourceLabel = if (entry.isDeleted) "NTFS محذوف • MFT #${entry.mftRecordNumber}" else "NTFS • MFT #${entry.mftRecordNumber}",
                            bytes = extracted.bytes,
                            isDeletedOrCarved = entry.isDeleted,
                            recoveryNote = extracted.recoveryNote,
                            createdUtc = entry.siCreatedUtc ?: entry.fnCreatedUtc,
                            modifiedUtc = entry.siModifiedUtc ?: entry.fnModifiedUtc
                        )
                    }
                }
            }
            res.onSuccess { analysis ->
                _uiState.update { it.copy(isExtractingFile = false, inspectedFile = analysis) }
            }.onFailure { err ->
                _uiState.update { it.copy(isExtractingFile = false, error = err.message ?: "تعذّر استخراج ملف NTFS.") }
            }
        }
    }

    fun inspectZipEntry(entry: ZipEvidenceEntry) {
        val uriStr = _uiState.value.activeImageUri ?: return
        if (_uiState.value.isExtractingFile) return
        val ctx = getApplication<Application>().applicationContext
        _uiState.update { it.copy(isExtractingFile = true, error = null) }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                ZipEvidenceInspector.extractEntryBytesUri(ctx, Uri.parse(uriStr), entry.rawName).map { (bytes, note) ->
                    val statusNote = when (entry.integrity) {
                        com.example.data.forensics.ZipEntryIntegrity.VERIFIED -> {
                            val hash = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
                                .joinToString("") { "%02x".format(it) }
                            if (bytes.size.toLong() == entry.sizeBytes && hash.equals(entry.manifestSha256, true))
                                "$note (بصمة المحتوى المستخرج مطابقة للسجل)"
                            else "$note — لم يثبت تطابق المحتوى المستخرج بالكامل مع السجل."
                        }
                        com.example.data.forensics.ZipEntryIntegrity.MISMATCH -> "تحذير: بصمة SHA-256 لا تطابق manifest.json! $note"
                        com.example.data.forensics.ZipEntryIntegrity.UNLISTED -> "ملف غير مدرج في manifest.json — $note"
                        com.example.data.forensics.ZipEntryIntegrity.NO_MANIFEST -> note
                    }
                    ExtractedFileAnalyzer.analyze(
                        fileName = entry.displayPath.substringAfterLast('/'),
                        sourceLabel = "ZIP • ${entry.displayPath}",
                        bytes = bytes,
                        isDeletedOrCarved = entry.integrity == com.example.data.forensics.ZipEntryIntegrity.MISMATCH,
                        recoveryNote = statusNote,
                        modifiedUtc = entry.lastModifiedUtc
                    )
                }
            }
            res.onSuccess { analysis ->
                _uiState.update { it.copy(isExtractingFile = false, inspectedFile = analysis) }
            }.onFailure { err ->
                _uiState.update { it.copy(isExtractingFile = false, error = err.message ?: "تعذّر استخراج الملف من حاوية ZIP.") }
            }
        }
    }

    fun inspectFat32Entry(entry: Fat32ForensicEntry) {
        val uriStr = _uiState.value.activeImageUri ?: return
        if (_uiState.value.isExtractingFile) return
        val ctx = getApplication<Application>().applicationContext
        _uiState.update { it.copy(isExtractingFile = true, error = null) }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                DiskImageAnalyzer.openSeekableReader(ctx, Uri.parse(uriStr)).map { reader ->
                    reader.use {
                        val extracted = Fat32ForensicExtractor.extractEntryBytes(it, entry)
                        ExtractedFileAnalyzer.analyze(
                            fileName = entry.displayName.substringAfterLast('/'),
                            sourceLabel = if (entry.isDeleted) "FAT32 محذوف (0xE5) • Cluster #${entry.firstCluster}" else "FAT32 • Cluster #${entry.firstCluster}",
                            bytes = extracted.bytes,
                            isDeletedOrCarved = entry.isDeleted,
                            recoveryNote = extracted.recoveryNote,
                            createdUtc = entry.createdUtc,
                            modifiedUtc = entry.modifiedUtc,
                            accessedDateUtc = entry.accessedDateUtc
                        )
                    }
                }
            }
            res.onSuccess { analysis ->
                _uiState.update { it.copy(isExtractingFile = false, inspectedFile = analysis) }
            }.onFailure { err ->
                _uiState.update { it.copy(isExtractingFile = false, error = err.message ?: "تعذّر استخراج الملف.") }
            }
        }
    }

    fun inspectSignatureHit(hit: SignatureHit) {
        val uriStr = _uiState.value.activeImageUri ?: return
        if (_uiState.value.isExtractingFile) return
        val ctx = getApplication<Application>().applicationContext
        _uiState.update { it.copy(isExtractingFile = true, error = null) }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                DiskImageAnalyzer.openSeekableReader(ctx, Uri.parse(uriStr)).map { reader ->
                    reader.use { ExtractedFileAnalyzer.carveSignatureHit(it, hit) }
                }
            }
            res.onSuccess { analysis ->
                _uiState.update { it.copy(isExtractingFile = false, inspectedFile = analysis) }
            }.onFailure { err ->
                _uiState.update { it.copy(isExtractingFile = false, error = err.message ?: "تعذّر نحت التوقيع.") }
            }
        }
    }

    fun exportExtractedFile(destUri: Uri) {
        val current = _uiState.value.inspectedFile ?: return
        val ctx = getApplication<Application>().applicationContext
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching {
                    ctx.contentResolver.openOutputStream(destUri)?.use { out ->
                        out.write(current.bytes)
                    } ?: error("تعذّر فتح وجهة الحفظ.")
                }
            }
            res.onSuccess {
                _uiState.update { it.copy(message = "تم حفظ الملف المستخرج (${current.fileName} — ${current.sizeBytes} B) بنجاح.") }
            }.onFailure { err ->
                _uiState.update { it.copy(error = err.message ?: "تعذّر حفظ الملف المستخرج.") }
            }
        }
    }

    fun clearInspectedFile() {
        _uiState.update { it.copy(inspectedFile = null) }
    }

    fun runLogicalAcquisition(
        sourceFileUris: List<Uri>,
        sourceTreeUri: Uri?,
        destZipUri: Uri,
        archiveFileName: String
    ) {
        if (_uiState.value.isAcquiring) return
        val ctx = getApplication<Application>().applicationContext
        val selectedCase = _uiState.value.selectedCaseFilterId?.let { id ->
            allCases.value.firstOrNull { it.id == id }
        }
        _uiState.update { it.copy(isAcquiring = true, error = null, lastAcquisition = null) }
        viewModelScope.launch {
            try {
            val res = withContext(Dispatchers.IO) {
                val acquisitionContext = currentCoroutineContext()
                LogicalAcquisitionEngine.createLogicalContainerZip(
                    context = ctx,
                    sourceFileUris = sourceFileUris,
                    sourceTreeUri = sourceTreeUri,
                    destZipUri = destZipUri,
                    archiveFileName = archiveFileName,
                    caseCode = selectedCase?.caseCode ?: "",
                    examiner = selectedCase?.investigatorName ?: "",
                    checkActive = { acquisitionContext.ensureActive() }
                )
            }
            res.onSuccess { result ->
                _uiState.update {
                    it.copy(
                        isAcquiring = false,
                        lastAcquisition = result,
                        message = if (result.warnings.isEmpty()) {
                            "تم إنشاء حاوية الأدلة (${result.fileName} — ${result.entryCount} ملف) والتحقق من SHA-256."
                        } else {
                            "حاوية جزئية (${result.entryCount} ملف) — راجع التحذيرات؛ تطابقت بصمة المخرجات فقط."
                        }
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isAcquiring = false,
                        error = (err.message ?: "تعذّر إنشاء حاوية الأدلة.") + " — قد يبقى ملف وجهة غير مكتمل؛ لا تعتمده دليلاً."
                    )
                }
            }
            } finally {
                _uiState.update { it.copy(isAcquiring = false) }
            }
        }
    }

    fun runCorrelation(findings: List<FindingEntity>) {
        viewModelScope.launch {
            val verification = repository.verifyCustodyChain()
            val cur = _uiState.value
            val report = ForensicCorrelationEngine.correlate(
                evidence = evidenceList.value,
                custodyEvents = custodyEvents.value,
                chainVerification = verification,
                findings = findings,
                diskReport = cur.diskReport,
                deepReport = cur.deepReport,
                fat32ForensicReport = cur.fat32ForensicReport,
                exFatForensicReport = cur.exFatForensicReport,
                ntfsRecoveryReport = cur.ntfsRecoveryReport,
                zipReport = cur.zipReport
            )
            _uiState.update {
                it.copy(
                    chainVerification = verification,
                    correlationReport = report,
                    message = "اكتمل الربط: ${report.alerts.size} ملاحظة (${report.criticalCount} حرج، ${report.highCount} عالي)."
                )
            }
        }
    }

    fun loadHexSlice(uri: Uri, offset: Long, length: Int) {
        val ctx = getApplication<Application>().applicationContext
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                DiskImageAnalyzer.openSeekableReader(ctx, uri).map { reader ->
                    reader.use { DiskImageAnalyzer.readHexDump(it, offset, length) }
                }
            }
            res.onSuccess { lines ->
                _uiState.update { it.copy(hexLines = lines, error = null) }
            }.onFailure { err ->
                _uiState.update { it.copy(error = err.message ?: "تعذّر قراءة مقطع Hex.") }
            }
        }
    }
}
