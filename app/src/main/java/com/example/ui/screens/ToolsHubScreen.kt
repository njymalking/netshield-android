package com.example.ui.screens

import android.net.Uri
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Science
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.forensics.ExFatForensicEntry
import com.example.data.forensics.Fat32ForensicEntry
import com.example.data.forensics.NtfsRecoverableEntry
import com.example.data.forensics.SignatureHit
import com.example.data.forensics.ZipEvidenceEntry
import com.example.data.local.CaseEntity
import com.example.data.local.CasePriority
import com.example.data.local.CaseStatus
import com.example.data.local.CaseWithCounts
import com.example.data.local.CustodyAction
import com.example.data.local.CustodyEventEntity
import com.example.data.local.EvidenceEntity
import com.example.data.local.EvidenceType
import com.example.data.local.ScanRecord
import com.example.ui.state.CryptoUiState
import com.example.ui.state.ForensicsUiState
import com.example.ui.state.ScopeUiState

enum class ToolsSubTab(val labelAr: String) {
    CASES("القضايا"),
    EVIDENCE("الأدلة"),
    CUSTODY("الحيازة"),
    LAB("فحص الصور"),
    SCOPE("النطاق المصرح"),
    CRYPTO("مختبر التشفير"),
    HISTORY("سجل الفحوصات"),
    EXTERNAL("الاستحواذ الخارجي"),
    ANDROID_IMAGE("تحليل أندرويد"),
    LOCAL_IMPORT("استيراد دليل")
}

@Composable
fun ToolsHubScreen(
    activeTab: ToolsSubTab,
    onSelectTab: (ToolsSubTab) -> Unit,
    casesWithCounts: List<CaseWithCounts>,
    allCases: List<CaseEntity>,
    evidenceList: List<EvidenceEntity>,
    custodyEvents: List<CustodyEventEntity>,
    forensicsState: ForensicsUiState,
    onCreateCase: (String, String, String, String, String, CaseStatus, CasePriority, () -> Unit) -> Unit,
    onUpdateCase: (CaseEntity, String, String, String, String, CaseStatus, CasePriority, () -> Unit) -> Unit,
    onToggleArchiveCase: (Long, Boolean) -> Unit,
    onDeleteCase: (Long) -> Unit,
    onSelectCaseFilter: (Long?) -> Unit,
    onOpenEvidenceForCase: (Long) -> Unit,
    onOpenCustodyForCase: (Long) -> Unit,
    onOpenCustodyForEvidence: (Long, Long) -> Unit,
    onInspectPickedFile: (Uri) -> Unit,
    onClearPendingInspection: () -> Unit,
    onRegisterEvidence: (Long, String, String, EvidenceType, String, String, Long, String, String, String, String, Boolean, () -> Unit) -> Unit,
    onUpdateEvidence: (EvidenceEntity, String, EvidenceType, String, String, () -> Unit) -> Unit,
    onVerifyEvidence: (Long) -> Unit,
    onDeleteEvidence: (Long) -> Unit,
    onAppendCustodyEvent: (Long, Long?, CustodyAction, String, String, String, String, String, () -> Unit) -> Unit,
    onVerifyCustodyChain: () -> Unit,
    onSignChainHead: () -> Unit,
    onExportCustodyJson: (Long?) -> Unit,
    onClearExportedJson: () -> Unit,
    onExportCaseDossier: (Long, Boolean) -> Unit,
    onExportCasePdf: (Long, Uri) -> Unit = { _, _ -> },
    onClearExportedDossier: () -> Unit,
    onAnalyzeDiskImage: (Uri, Int) -> Unit,
    onLoadHexSlice: (Uri, Long, Int) -> Unit,
    onClearForensicsFeedback: () -> Unit,
    onRunCorrelation: () -> Unit = {},
    onInspectFat32Entry: (Fat32ForensicEntry) -> Unit = {},
    onInspectExFatEntry: (ExFatForensicEntry) -> Unit = {},
    onInspectNtfsEntry: (NtfsRecoverableEntry) -> Unit = {},
    onInspectZipEntry: (ZipEvidenceEntry) -> Unit = {},
    onInspectSignatureHit: (SignatureHit) -> Unit = {},
    onExportExtractedFile: (Uri) -> Unit = {},
    onClearInspectedFile: () -> Unit = {},
    onCreateLogicalArchive: (List<Uri>, Uri?, Uri, String) -> Unit = { _, _, _, _ -> },
    onCollectDiagnosticSnapshot: (Uri, String) -> Unit = { _, _ -> },
    onRegisterArchiveAsEvidence: (Uri) -> Unit = {},
    scopeState: ScopeUiState,
    cryptoState: CryptoUiState,
    gatewayIp: String,
    records: List<ScanRecord>,
    onScopeInputChange: (String) -> Unit,
    onToggleEnforced: (Boolean) -> Unit,
    onAddTarget: (String) -> Unit,
    onRemoveTarget: (String) -> Unit,
    onPasswordChange: (String) -> Unit,
    onOptionsChange: (Int, Boolean, Boolean, Boolean) -> Unit,
    onGeneratePassword: () -> Unit,
    onHashInputChange: (String) -> Unit,
    onSelectHashAlgo: (String) -> Unit,
    onExpectedHashChange: (String) -> Unit,
    onToggleGuide: (String) -> Unit,
    onDeleteRecord: (Long) -> Unit,
    onClearAllRecords: () -> Unit,
    onStartNewScan: () -> Unit,
    modifier: Modifier = Modifier
) {
    Column(modifier = modifier.fillMaxSize()) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 10.dp)
        ) {
            ToolsSubTab.entries.forEach { tab ->
                val icon = when (tab) {
                    ToolsSubTab.CASES -> Icons.Rounded.FolderOpen
                    ToolsSubTab.EVIDENCE -> Icons.Rounded.Inventory2
                    ToolsSubTab.CUSTODY -> Icons.Rounded.Link
                    ToolsSubTab.LAB -> Icons.Rounded.Storage
                    ToolsSubTab.SCOPE -> Icons.Rounded.VerifiedUser
                    ToolsSubTab.CRYPTO -> Icons.Rounded.Science
                    ToolsSubTab.HISTORY -> Icons.Rounded.History
                    ToolsSubTab.EXTERNAL -> Icons.Rounded.Storage
                    ToolsSubTab.ANDROID_IMAGE -> Icons.Rounded.Storage
                    ToolsSubTab.LOCAL_IMPORT -> Icons.Rounded.FolderOpen
                }
                val label = when (tab) {
                    ToolsSubTab.CASES -> "${tab.labelAr} (${casesWithCounts.size})"
                    ToolsSubTab.EVIDENCE -> "${tab.labelAr} (${evidenceList.size})"
                    ToolsSubTab.CUSTODY -> "${tab.labelAr} (${custodyEvents.size})"
                    ToolsSubTab.HISTORY -> "${tab.labelAr} (${records.size})"
                    else -> tab.labelAr
                }
                FilterChip(
                    selected = activeTab == tab,
                    onClick = { onSelectTab(tab) },
                    label = { Text(label) },
                    leadingIcon = {
                        Icon(imageVector = icon, contentDescription = null, modifier = Modifier.size(18.dp))
                    },
                    modifier = Modifier.testTag("tools_tab_${tab.name.lowercase()}")
                )
            }
        }

        when (activeTab) {
            ToolsSubTab.LOCAL_IMPORT -> LocalEvidenceImportScreen(Modifier.fillMaxSize(), onRegisterArchiveAsEvidence)
            ToolsSubTab.ANDROID_IMAGE -> AndroidImageAnalysisScreen(Modifier.fillMaxSize(), onRegisterArchiveAsEvidence)
            ToolsSubTab.EXTERNAL -> ExternalAcquisitionScreen(Modifier.fillMaxSize(), onRegisterArchiveAsEvidence)
            ToolsSubTab.CASES -> {
                CaseManagementScreen(
                    cases = casesWithCounts,
                    uiState = forensicsState,
                    onCreateCase = onCreateCase,
                    onUpdateCase = onUpdateCase,
                    onToggleArchive = onToggleArchiveCase,
                    onDeleteCase = onDeleteCase,
                    onOpenEvidenceForCase = onOpenEvidenceForCase,
                    onOpenCustodyForCase = onOpenCustodyForCase,
                    onExportDossier = onExportCaseDossier,
                    onExportCasePdf = onExportCasePdf,
                    onClearExportedDossier = onClearExportedDossier,
                    onClearFeedback = onClearForensicsFeedback,
                    modifier = Modifier.fillMaxSize()
                )
            }
            ToolsSubTab.EVIDENCE -> {
                EvidenceManagementScreen(
                    cases = allCases,
                    evidenceList = evidenceList,
                    uiState = forensicsState,
                    onSelectCaseFilter = onSelectCaseFilter,
                    onInspectPickedFile = onInspectPickedFile,
                    onClearPendingInspection = onClearPendingInspection,
                    onRegisterEvidence = onRegisterEvidence,
                    onUpdateEvidence = onUpdateEvidence,
                    onVerifyEvidence = onVerifyEvidence,
                    onDeleteEvidence = onDeleteEvidence,
                    onOpenCustodyForEvidence = onOpenCustodyForEvidence,
                    onClearFeedback = onClearForensicsFeedback,
                    modifier = Modifier.fillMaxSize()
                )
            }
            ToolsSubTab.CUSTODY -> {
                CustodyScreen(
                    cases = allCases,
                    evidenceList = evidenceList,
                    events = custodyEvents,
                    uiState = forensicsState,
                    onSelectCaseFilter = onSelectCaseFilter,
                    onAppendEvent = onAppendCustodyEvent,
                    onVerifyChain = onVerifyCustodyChain,
                    onSignHead = onSignChainHead,
                    onExportJson = onExportCustodyJson,
                    onClearExportedJson = onClearExportedJson,
                    onClearFeedback = onClearForensicsFeedback,
                    modifier = Modifier.fillMaxSize()
                )
            }
            ToolsSubTab.LAB -> {
                ForensicLabScreen(
                    uiState = forensicsState,
                    onAnalyzeUri = onAnalyzeDiskImage,
                    onLoadHexSlice = onLoadHexSlice,
                    onClearFeedback = onClearForensicsFeedback,
                    onRunCorrelation = onRunCorrelation,
                    onInspectFat32Entry = onInspectFat32Entry,
                    onInspectExFatEntry = onInspectExFatEntry,
                    onInspectNtfsEntry = onInspectNtfsEntry,
                    onInspectZipEntry = onInspectZipEntry,
                    onInspectSignatureHit = onInspectSignatureHit,
                    onExportExtractedFile = onExportExtractedFile,
                    onClearInspectedFile = onClearInspectedFile,
                    onCreateLogicalArchive = onCreateLogicalArchive,
                    onCollectDiagnosticSnapshot = onCollectDiagnosticSnapshot,
                    onRegisterArchiveAsEvidence = onRegisterArchiveAsEvidence,
                    modifier = Modifier.fillMaxSize()
                )
            }
            ToolsSubTab.SCOPE -> {
                ScopeAndHistoryScreen(
                    scopeState = scopeState,
                    gatewayIp = gatewayIp,
                    records = records,
                    onScopeInputChange = onScopeInputChange,
                    onToggleEnforced = onToggleEnforced,
                    onAddTarget = onAddTarget,
                    onRemoveTarget = onRemoveTarget,
                    onDeleteRecord = onDeleteRecord,
                    onClearAllRecords = onClearAllRecords,
                    onStartNewScan = onStartNewScan,
                    modifier = Modifier.fillMaxSize()
                )
            }
            ToolsSubTab.CRYPTO -> {
                CryptoLabScreen(
                    state = cryptoState,
                    onPasswordChange = onPasswordChange,
                    onOptionsChange = onOptionsChange,
                    onGeneratePassword = onGeneratePassword,
                    onHashInputChange = onHashInputChange,
                    onSelectHashAlgo = onSelectHashAlgo,
                    onExpectedHashChange = onExpectedHashChange,
                    onToggleGuide = onToggleGuide,
                    modifier = Modifier.fillMaxSize()
                )
            }
            ToolsSubTab.HISTORY -> {
                HistoryScreen(
                    records = records,
                    onDeleteRecord = onDeleteRecord,
                    onClearAll = onClearAllRecords,
                    onStartNewScan = onStartNewScan,
                    modifier = Modifier.fillMaxSize()
                )
            }
        }
    }
}
