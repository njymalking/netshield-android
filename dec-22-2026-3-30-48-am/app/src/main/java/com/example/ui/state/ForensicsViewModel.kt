package com.example.ui.state

import android.app.Application
import android.content.Intent
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.forensics.CaseReportExporter
import com.example.data.forensics.CorrelationReport
import com.example.data.forensics.CustodyHeadSignature
import com.example.data.forensics.CustodySigner
import com.example.data.forensics.DeepFilesystemAnalyzer
import com.example.data.forensics.DeepFilesystemReport
import com.example.data.forensics.DiskImageAnalysisReport
import com.example.data.forensics.DiskImageAnalyzer
import com.example.data.forensics.ForensicCorrelationEngine
import com.example.data.forensics.HexDumpLine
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
    val verifyingEvidenceId: Long? = null,
    val pendingSafInspection: SafEvidenceInspection? = null,
    val activeImageUri: String? = null,
    val diskReport: DiskImageAnalysisReport? = null,
    val deepReport: DeepFilesystemReport? = null,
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

    // ── Read-Only Disk Image & Hex Lab ──

    fun analyzeDiskImage(uri: Uri, sectorSize: Int) {
        if (_uiState.value.isAnalyzingImage) return
        val ctx = getApplication<Application>().applicationContext
        runCatching {
            ctx.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        _uiState.update { it.copy(isAnalyzingImage = true, error = null) }
        viewModelScope.launch {
            val outcome = withContext(Dispatchers.IO) {
                DiskImageAnalyzer.openSeekableReader(ctx, uri).map { reader ->
                    reader.use {
                        val report = DiskImageAnalyzer.analyze(it, sectorSize)
                        val deep = DeepFilesystemAnalyzer.analyzeFilesystems(it, report)
                        val hex = DiskImageAnalyzer.readHexDump(it, 0L, 256)
                        Triple(report, deep, hex)
                    }
                }
            }
            outcome.onSuccess { (report, deep, hex) ->
                _uiState.update {
                    it.copy(
                        isAnalyzingImage = false,
                        activeImageUri = uri.toString(),
                        diskReport = report,
                        deepReport = deep,
                        hexLines = hex,
                        message = "اكتمل التحليل للقراءة فقط: ${report.detectedScheme} (${report.partitions.size} قسم، ${report.signatureHits.size} توقيع مرشح، ${deep.ntfsStreams.sumOf { s -> s.timeline.size }} سجل NTFS)."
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
                deepReport = cur.deepReport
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
