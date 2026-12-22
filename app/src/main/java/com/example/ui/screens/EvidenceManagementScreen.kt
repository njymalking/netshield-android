package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.CaseEntity
import com.example.data.local.EvidenceEntity
import com.example.data.local.EvidenceIntegrity
import com.example.data.local.EvidenceType
import com.example.data.local.SafEvidenceInspection
import com.example.data.network.CheckSeverity
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.state.ForensicsUiState
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EvidenceManagementScreen(
    cases: List<CaseEntity>,
    evidenceList: List<EvidenceEntity>,
    uiState: ForensicsUiState,
    onSelectCaseFilter: (Long?) -> Unit,
    onInspectPickedFile: (Uri) -> Unit,
    onClearPendingInspection: () -> Unit,
    onRegisterEvidence: (Long, String, String, EvidenceType, String, String, Long, String, String, String, String, Boolean, () -> Unit) -> Unit,
    onUpdateEvidence: (EvidenceEntity, String, EvidenceType, String, String, () -> Unit) -> Unit,
    onVerifyEvidence: (Long) -> Unit,
    onDeleteEvidence: (Long) -> Unit,
    onOpenCustodyForEvidence: (Long, Long) -> Unit,
    onClearFeedback: () -> Unit,
    modifier: Modifier = Modifier
) {
    val clipboard = LocalClipboardManager.current
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var showAddDialog by remember { mutableStateOf(false) }
    var editingEvidence by remember { mutableStateOf<EvidenceEntity?>(null) }
    var selectedDetail by remember { mutableStateOf<EvidenceEntity?>(null) }
    var pendingDelete by remember { mutableStateOf<EvidenceEntity?>(null) }

    val activeCases = remember(cases) { cases.filter { !it.isArchived } }
    val caseById = remember(cases) { cases.associateBy { it.id } }

    val filtered = remember(evidenceList, uiState.selectedCaseFilterId, searchQuery) {
        val q = searchQuery.trim().lowercase(Locale.US)
        evidenceList.filter { ev ->
            val caseMatch = uiState.selectedCaseFilterId == null || ev.caseId == uiState.selectedCaseFilterId
            val queryMatch = q.isEmpty() ||
                ev.evidenceCode.lowercase(Locale.US).contains(q) ||
                ev.label.lowercase(Locale.US).contains(q) ||
                ev.fileName.lowercase(Locale.US).contains(q) ||
                ev.sha256.lowercase(Locale.US).contains(q) ||
                ev.collectedBy.lowercase(Locale.US).contains(q)
            caseMatch && queryMatch
        }
    }

    val verifiedCount = remember(evidenceList) {
        evidenceList.count { it.integrityStatus == EvidenceIntegrity.VERIFIED.name }
    }
    val mismatchCount = remember(evidenceList) {
        evidenceList.count { it.integrityStatus == EvidenceIntegrity.MISMATCH.name }
    }

    val documentPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) onInspectPickedFile(uri)
    }

    Box(modifier = modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 92.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Text(
                    text = stringResource(R.string.forensics_evidence_title),
                    style = MaterialTheme.typography.headlineSmall.copy(fontWeight = FontWeight.Bold),
                    color = MaterialTheme.colorScheme.onBackground
                )
            }

            item {
                FeedbackBanner(
                    message = uiState.message,
                    error = uiState.error,
                    onDismiss = onClearFeedback
                )
            }

            item {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    ForensicStatCard("الإجمالي", "${evidenceList.size}", CyberCyan, Modifier.weight(1f))
                    ForensicStatCard("مطابقة", "$verifiedCount", CyberEmerald, Modifier.weight(1f))
                    ForensicStatCard("تباين", "$mismatchCount", if (mismatchCount > 0) CyberCrimson else CyberAmber, Modifier.weight(1f))
                }
            }

            item {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    label = { Text("بحث بالرمز أو الاسم أو بصمة SHA-256") },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("evidence_search_input")
                )
            }

            item {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                ) {
                    FilterChip(
                        selected = uiState.selectedCaseFilterId == null,
                        onClick = { onSelectCaseFilter(null) },
                        label = { Text("كل القضايا") }
                    )
                    cases.forEach { c ->
                        FilterChip(
                            selected = uiState.selectedCaseFilterId == c.id,
                            onClick = { onSelectCaseFilter(c.id) },
                            label = { MonoValueText(text = c.caseCode) }
                        )
                    }
                }
            }

            if (filtered.isEmpty()) {
                item {
                    EmptyForensicsCard(
                        icon = Icons.Rounded.Inventory2,
                        title = "لا توجد أدلة مسجلة",
                        subtitle = if (activeCases.isEmpty()) {
                            "أنشئ قضية أولاً من تبويب القضايا لتتمكن من ربط الأدلة بها."
                        } else {
                            "اضغط على زر (+) لتسجيل دليل جديد واستيراد ملف عبر منتقي النظام وحساب بصمة SHA-256."
                        }
                    )
                }
            } else {
                items(filtered, key = { it.id }) { ev ->
                    EvidenceCard(
                        evidence = ev,
                        caseCode = caseById[ev.caseId]?.caseCode ?: "—",
                        isVerifying = uiState.verifyingEvidenceId == ev.id,
                        onClick = { selectedDetail = ev },
                        onVerify = { onVerifyEvidence(ev.id) },
                        onOpenCustody = { onOpenCustodyForEvidence(ev.caseId, ev.id) },
                        onEdit = { editingEvidence = ev },
                        onDelete = { pendingDelete = ev }
                    )
                }
            }
        }

        FloatingActionButton(
            onClick = {
                onClearPendingInspection()
                showAddDialog = true
            },
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            modifier = Modifier
                .align(Alignment.BottomStart)
                .padding(16.dp)
                .testTag("add_evidence_fab")
        ) {
            Icon(Icons.Rounded.Add, contentDescription = "تسجيل دليل جديد")
        }
    }

    if (showAddDialog) {
        if (activeCases.isEmpty()) {
            AlertDialog(
                onDismissRequest = { showAddDialog = false },
                title = { Text("لا توجد قضية نشطة") },
                text = { Text("يجب إنشاء قضية غير مؤرشفة أولاً قبل تسجيل أي دليل رقمي.") },
                confirmButton = {
                    Button(onClick = { showAddDialog = false }) { Text("حسناً") }
                }
            )
        } else {
            val defaultCaseId = uiState.selectedCaseFilterId
                ?.takeIf { id -> activeCases.any { it.id == id } }
                ?: activeCases.first().id
            val suggestedCode = "EV-${SimpleDateFormat("yyyy", Locale.US).format(Date())}-${(evidenceList.size + 1).toString().padStart(3, '0')}"

            RegisterEvidenceDialog(
                activeCases = activeCases,
                initialCaseId = defaultCaseId,
                suggestedCode = suggestedCode,
                inspection = uiState.pendingSafInspection,
                isInspecting = uiState.isInspectingFile,
                onPickFile = { documentPicker.launch(arrayOf("*/*")) },
                onDismiss = {
                    onClearPendingInspection()
                    showAddDialog = false
                },
                onSave = { caseId, code, label, type, uri, fileName, sizeBytes, sha256, sig, collectedBy, notes, logCustody ->
                    onRegisterEvidence(
                        caseId, code, label, type, uri, fileName, sizeBytes, sha256, sig, collectedBy, notes, logCustody
                    ) { showAddDialog = false }
                }
            )
        }
    }

    editingEvidence?.let { current ->
        EditEvidenceDialog(
            evidence = current,
            onDismiss = { editingEvidence = null },
            onSave = { label, type, collector, notes ->
                onUpdateEvidence(current, label, type, collector, notes) {
                    editingEvidence = null
                }
            }
        )
    }

    pendingDelete?.let { ev ->
        AlertDialog(
            onDismissRequest = { pendingDelete = null },
            title = { Text("حذف منضبط للدليل") },
            text = {
                Text("سيُسمح بحذف الدليل (${ev.evidenceCode}) فقط إذا لم يكن مرتبطاً بأحداث في سلسلة الحيازة.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        onDeleteEvidence(ev.id)
                        pendingDelete = null
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = CyberCrimson),
                    modifier = Modifier.testTag("confirm_delete_evidence_button")
                ) { Text("تنفيذ الحذف") }
            },
            dismissButton = {
                TextButton(onClick = { pendingDelete = null }) { Text(stringResource(R.string.cancel)) }
            }
        )
    }

    selectedDetail?.let { ev ->
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        val dateFmt = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US) }
        val integrity = EvidenceIntegrity.fromStored(ev.integrityStatus)
        ModalBottomSheet(
            onDismissRequest = { selectedDetail = null },
            sheetState = sheetState,
            containerColor = MaterialTheme.colorScheme.surface
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    MonoValueText(text = ev.evidenceCode, color = CyberCyan)
                    SeverityPill(
                        text = integrity.labelAr,
                        severity = integrityToSeverity(integrity)
                    )
                }
                Text(ev.label, style = MaterialTheme.typography.titleLarge)
                Text(
                    text = "القضية: ${caseById[ev.caseId]?.caseCode ?: "—"} • النوع: ${EvidenceType.fromStored(ev.type).labelAr}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                if (ev.fileName.isNotBlank()) {
                    Text(
                        text = "الملف: ${ev.fileName} (${formatBytes(ev.fileSizeBytes)})",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
                if (ev.headerSignature.isNotBlank()) {
                    Text("التوقيع الأولي (Magic Bytes): ${ev.headerSignature}", style = MaterialTheme.typography.bodySmall, color = CyberCyan)
                }
                if (ev.sha256.isNotBlank()) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("بصمة SHA-256", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        IconButton(onClick = { clipboard.setText(AnnotatedString(ev.sha256)) }) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = "نسخ SHA-256", tint = CyberEmerald)
                        }
                    }
                    MonoValueText(text = ev.sha256, maxLines = 3, color = CyberEmerald)
                }
                ev.lastVerifiedAt?.let { ts ->
                    Text(
                        text = "آخر تحقق: ${dateFmt.format(Date(ts))}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (ev.notes.isNotBlank()) {
                    Text("ملاحظات: ${ev.notes}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            onVerifyEvidence(ev.id)
                            selectedDetail = null
                        },
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                    ) {
                        Icon(Icons.Rounded.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("إعادة التحقق")
                    }
                    OutlinedButton(
                        onClick = {
                            onOpenCustodyForEvidence(ev.caseId, ev.id)
                            selectedDetail = null
                        },
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                    ) {
                        Icon(Icons.Rounded.Link, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("سلسلة الحيازة")
                    }
                }
            }
        }
    }
}

@Composable
private fun EvidenceCard(
    evidence: EvidenceEntity,
    caseCode: String,
    isVerifying: Boolean,
    onClick: () -> Unit,
    onVerify: () -> Unit,
    onOpenCustody: () -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    val integrity = EvidenceIntegrity.fromStored(evidence.integrityStatus)
    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(
            1.dp,
            if (integrity == EvidenceIntegrity.MISMATCH) CyberCrimson.copy(alpha = 0.6f)
            else MaterialTheme.colorScheme.outlineVariant
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .testTag("evidence_card")
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                MonoValueText(text = "${evidence.evidenceCode} • $caseCode", color = CyberCyan)
                SeverityPill(text = integrity.labelAr, severity = integrityToSeverity(integrity))
            }
            Text(
                text = evidence.label,
                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = buildString {
                    append(EvidenceType.fromStored(evidence.type).labelAr)
                    if (evidence.fileName.isNotBlank()) append(" • ${evidence.fileName} (${formatBytes(evidence.fileSizeBytes)})")
                    if (evidence.headerSignature.isNotBlank()) append(" • ${evidence.headerSignature}")
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            if (evidence.sha256.isNotBlank()) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(Icons.Rounded.Fingerprint, contentDescription = null, tint = CyberEmerald, modifier = Modifier.size(16.dp))
                    MonoValueText(text = "SHA-256: ${evidence.sha256.take(20)}…", color = CyberEmerald)
                }
            }
            if (isVerifying) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = onVerify,
                        enabled = !isVerifying,
                        contentPadding = PaddingValues(horizontal = 10.dp),
                        modifier = Modifier.height(48.dp)
                    ) {
                        Icon(Icons.Rounded.VerifiedUser, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("تحقق")
                    }
                    OutlinedButton(
                        onClick = onOpenCustody,
                        contentPadding = PaddingValues(horizontal = 10.dp),
                        modifier = Modifier.height(48.dp)
                    ) {
                        Icon(Icons.Rounded.Link, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(4.dp))
                        Text("الحيازة")
                    }
                }
                Row {
                    IconButton(onClick = onEdit) {
                        Icon(Icons.Rounded.Edit, contentDescription = "تعديل الدليل", tint = CyberCyan)
                    }
                    IconButton(onClick = onDelete) {
                        Icon(Icons.Rounded.DeleteOutline, contentDescription = "حذف الدليل", tint = CyberCrimson)
                    }
                }
            }
        }
    }
}

@Composable
private fun RegisterEvidenceDialog(
    activeCases: List<CaseEntity>,
    initialCaseId: Long,
    suggestedCode: String,
    inspection: SafEvidenceInspection?,
    isInspecting: Boolean,
    onPickFile: () -> Unit,
    onDismiss: () -> Unit,
    onSave: (Long, String, String, EvidenceType, String, String, Long, String, String, String, String, Boolean) -> Unit
) {
    var selectedCaseId by remember { mutableStateOf(initialCaseId) }
    var code by remember { mutableStateOf(suggestedCode) }
    var label by remember { mutableStateOf("") }
    var type by remember { mutableStateOf(EvidenceType.DISK_IMAGE) }
    var manualSha by remember { mutableStateOf("") }
    var collectedBy by remember { mutableStateOf(activeCases.firstOrNull { it.id == initialCaseId }?.investigatorName ?: "") }
    var notes by remember { mutableStateOf("") }
    var logCustody by remember { mutableStateOf(true) }

    LaunchedEffect(inspection) {
        if (inspection != null) {
            if (label.isBlank()) label = inspection.fileName
            manualSha = inspection.sha256
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("تسجيل دليل رقمي جديد") },
        text = {
            Column(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.verticalScroll(rememberScrollState())
            ) {
                Text("ربط بالقضية *", style = MaterialTheme.typography.labelMedium)
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    activeCases.forEach { c ->
                        FilterChip(
                            selected = selectedCaseId == c.id,
                            onClick = { selectedCaseId = c.id },
                            label = { MonoValueText(text = c.caseCode) }
                        )
                    }
                }

                OutlinedButton(
                    onClick = onPickFile,
                    enabled = !isInspecting,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("pick_evidence_file_button")
                ) {
                    Icon(Icons.Rounded.FileOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(if (isInspecting) "جاري حساب SHA-256…" else "اختيار ملف من الجهاز (قراءة فقط)")
                }
                if (isInspecting) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                inspection?.let { info ->
                    Text(
                        text = "تم الفحص: ${info.fileName} • ${formatBytes(info.fileSizeBytes)} • ${info.headerSignature}",
                        style = MaterialTheme.typography.labelSmall,
                        color = CyberEmerald
                    )
                }

                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    OutlinedTextField(
                        value = code,
                        onValueChange = { code = it },
                        label = { Text("Evidence Code *") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("evidence_code_input")
                    )
                }
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text("تسمية الدليل *") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("evidence_label_input")
                )
                Text("نوع الدليل", style = MaterialTheme.typography.labelMedium)
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    EvidenceType.entries.forEach { t ->
                        FilterChip(
                            selected = type == t,
                            onClick = { type = t },
                            label = { Text(t.labelAr) }
                        )
                    }
                }
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    OutlinedTextField(
                        value = manualSha,
                        onValueChange = { manualSha = it },
                        label = { Text("SHA-256 (auto or 64 hex)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                OutlinedTextField(
                    value = collectedBy,
                    onValueChange = { collectedBy = it },
                    label = { Text("تم الجمع بواسطة") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text("ملاحظات ومصدر الدليل") },
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = logCustody, onCheckedChange = { logCustody = it })
                    Text("إضافة حدث جمع أولي لسلسلة الحيازة تلقائياً", style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    onSave(
                        selectedCaseId,
                        code,
                        label,
                        type,
                        inspection?.uriString ?: "",
                        inspection?.fileName ?: "",
                        inspection?.fileSizeBytes ?: 0L,
                        manualSha,
                        inspection?.headerSignature ?: "",
                        collectedBy,
                        notes,
                        logCustody
                    )
                },
                modifier = Modifier.testTag("save_evidence_button")
            ) { Text("تسجيل الدليل") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        }
    )
}

@Composable
private fun EditEvidenceDialog(
    evidence: EvidenceEntity,
    onDismiss: () -> Unit,
    onSave: (String, EvidenceType, String, String) -> Unit
) {
    var label by remember { mutableStateOf(evidence.label) }
    var type by remember { mutableStateOf(EvidenceType.fromStored(evidence.type)) }
    var collector by remember { mutableStateOf(evidence.collectedBy) }
    var notes by remember { mutableStateOf(evidence.notes) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("تعديل بيانات ${evidence.evidenceCode}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text("تسمية الدليل *") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    EvidenceType.entries.forEach { t ->
                        FilterChip(
                            selected = type == t,
                            onClick = { type = t },
                            label = { Text(t.labelAr) }
                        )
                    }
                }
                OutlinedTextField(
                    value = collector,
                    onValueChange = { collector = it },
                    label = { Text("تم الجمع بواسطة") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text("ملاحظات") },
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(onClick = { onSave(label, type, collector, notes) }) { Text("حفظ") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        }
    )
}

private fun integrityToSeverity(status: EvidenceIntegrity): CheckSeverity = when (status) {
    EvidenceIntegrity.VERIFIED -> CheckSeverity.PASS
    EvidenceIntegrity.UNVERIFIED -> CheckSeverity.INFO
    EvidenceIntegrity.MISSING_SOURCE -> CheckSeverity.WARN
    EvidenceIntegrity.MISMATCH -> CheckSeverity.FAIL
}

private fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val units = arrayOf("B", "KiB", "MiB", "GiB")
    var value = bytes.toDouble()
    var idx = 0
    while (value >= 1024.0 && idx < units.lastIndex) {
        value /= 1024.0
        idx++
    }
    return String.format(Locale.US, if (idx == 0) "%.0f %s" else "%.1f %s", value, units[idx])
}
