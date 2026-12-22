package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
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
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.PictureAsPdf
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Unarchive
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.CaseEntity
import com.example.data.local.CasePriority
import com.example.data.local.CaseStatus
import com.example.data.local.CaseWithCounts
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

@Composable
fun CaseManagementScreen(
    cases: List<CaseWithCounts>,
    uiState: ForensicsUiState,
    onCreateCase: (String, String, String, String, String, CaseStatus, CasePriority, () -> Unit) -> Unit,
    onUpdateCase: (CaseEntity, String, String, String, String, CaseStatus, CasePriority, () -> Unit) -> Unit,
    onToggleArchive: (Long, Boolean) -> Unit,
    onDeleteCase: (Long) -> Unit,
    onOpenEvidenceForCase: (Long) -> Unit,
    onOpenCustodyForCase: (Long) -> Unit,
    onExportDossier: (Long, Boolean) -> Unit = { _, _ -> },
    onExportCasePdf: (Long, Uri) -> Unit = { _, _ -> },
    onClearExportedDossier: () -> Unit = {},
    onClearFeedback: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var searchQuery by rememberSaveable { mutableStateOf("") }
    var statusFilter by rememberSaveable { mutableStateOf("") }
    var showArchived by rememberSaveable { mutableStateOf(false) }
    var showCreateDialog by remember { mutableStateOf(false) }
    var editingCase by remember { mutableStateOf<CaseEntity?>(null) }
    var pendingDeleteCase by remember { mutableStateOf<CaseWithCounts?>(null) }
    var pendingPdfCaseId by remember { mutableStateOf<Long?>(null) }
    val savePdfLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/pdf")
    ) { destUri ->
        val cid = pendingPdfCaseId
        pendingPdfCaseId = null
        if (destUri != null && cid != null) {
            onExportCasePdf(cid, destUri)
        }
    }

    LaunchedEffect(uiState.exportedDossier) {
        val payload = uiState.exportedDossier ?: return@LaunchedEffect
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = payload.mimeType
            putExtra(Intent.EXTRA_SUBJECT, payload.subject)
            putExtra(Intent.EXTRA_TEXT, payload.content)
        }
        runCatching {
            context.startActivity(Intent.createChooser(sendIntent, "تصدير ومشاركة تقرير القضية"))
        }
        onClearExportedDossier()
    }

    val filteredCases = remember(cases, searchQuery, statusFilter, showArchived) {
        val q = searchQuery.trim().lowercase(Locale.US)
        cases.filter { item ->
            val c = item.forensicCase
            val archiveMatch = c.isArchived == showArchived
            val statusMatch = statusFilter.isEmpty() || c.status == statusFilter
            val queryMatch = q.isEmpty() ||
                c.caseCode.lowercase(Locale.US).contains(q) ||
                c.title.lowercase(Locale.US).contains(q) ||
                c.investigatorName.lowercase(Locale.US).contains(q) ||
                c.authorizationRef.lowercase(Locale.US).contains(q)
            archiveMatch && statusMatch && queryMatch
        }
    }

    val activeCasesCount = remember(cases) { cases.count { !it.forensicCase.isArchived } }
    val totalEvidenceCount = remember(cases) { cases.sumOf { it.evidenceCount } }
    val dateFmt = remember { SimpleDateFormat("yyyy-MM-dd", Locale.US) }

    Box(modifier = modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 92.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Text(
                    text = stringResource(R.string.forensics_cases_title),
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
                    ForensicStatCard("القضايا النشطة", "$activeCasesCount", CyberEmerald, Modifier.weight(1f))
                    ForensicStatCard("الأدلة المرتبطة", "$totalEvidenceCount", CyberCyan, Modifier.weight(1f))
                    ForensicStatCard("المؤرشفة", "${cases.size - activeCasesCount}", CyberAmber, Modifier.weight(1f))
                }
            }

            item {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    label = { Text("بحث بالرمز أو العنوان أو المحقق") },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("case_search_input")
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
                        selected = !showArchived && statusFilter.isEmpty(),
                        onClick = {
                            showArchived = false
                            statusFilter = ""
                        },
                        label = { Text("الكل") }
                    )
                    CaseStatus.entries.forEach { st ->
                        FilterChip(
                            selected = !showArchived && statusFilter == st.name,
                            onClick = {
                                showArchived = false
                                statusFilter = st.name
                            },
                            label = { Text(st.labelAr) }
                        )
                    }
                    FilterChip(
                        selected = showArchived,
                        onClick = {
                            showArchived = !showArchived
                            statusFilter = ""
                        },
                        leadingIcon = {
                            Icon(Icons.Rounded.Archive, contentDescription = null, modifier = Modifier.size(16.dp))
                        },
                        label = { Text("الأرشيف") },
                        modifier = Modifier.testTag("case_archive_filter")
                    )
                }
            }

            if (filteredCases.isEmpty()) {
                item {
                    EmptyForensicsCard(
                        icon = Icons.Rounded.FolderOpen,
                        title = if (showArchived) "لا توجد قضايا مؤرشفة" else "لا توجد قضايا مطابقة",
                        subtitle = if (cases.isEmpty()) {
                            "ابدأ بتسجيل قضية جديدة لربط الأدلة الرقمية وسلسلة الحيازة بها محلياً."
                        } else {
                            "جرّب تغيير عبارة البحث أو عامل التصفية."
                        }
                    )
                }
            } else {
                items(filteredCases, key = { it.forensicCase.id }) { item ->
                    CaseCard(
                        item = item,
                        dateLabel = dateFmt.format(Date(item.forensicCase.updatedAt)),
                        onOpenEvidence = { onOpenEvidenceForCase(item.forensicCase.id) },
                        onOpenCustody = { onOpenCustodyForCase(item.forensicCase.id) },
                        onExportHtml = { onExportDossier(item.forensicCase.id, true) },
                        onExportPdf = {
                            pendingPdfCaseId = item.forensicCase.id
                            val safeCode = item.forensicCase.caseCode.replace(Regex("""[^A-Za-z0-9._-]"""), "_")
                            savePdfLauncher.launch("NetShield_${safeCode}.pdf")
                        },
                        onEdit = { editingCase = item.forensicCase },
                        onToggleArchive = { onToggleArchive(item.forensicCase.id, !item.forensicCase.isArchived) },
                        onRequestDelete = { pendingDeleteCase = item }
                    )
                }
            }
        }

        FloatingActionButton(
            onClick = { showCreateDialog = true },
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            modifier = Modifier
                .align(Alignment.BottomStart)
                .padding(16.dp)
                .testTag("add_case_fab")
        ) {
            Icon(Icons.Rounded.Add, contentDescription = "إضافة قضية جديدة")
        }
    }

    if (showCreateDialog) {
        val suggested = "CASE-${SimpleDateFormat("yyyy", Locale.US).format(Date())}-${(cases.size + 1).toString().padStart(3, '0')}"
        CaseEditorDialog(
            initialCase = null,
            suggestedCode = suggested,
            onDismiss = { showCreateDialog = false },
            onSave = { code, title, desc, investigator, authRef, status, priority ->
                onCreateCase(code, title, desc, investigator, authRef, status, priority) {
                    showCreateDialog = false
                }
            }
        )
    }

    editingCase?.let { current ->
        CaseEditorDialog(
            initialCase = current,
            suggestedCode = current.caseCode,
            onDismiss = { editingCase = null },
            onSave = { _, title, desc, investigator, authRef, status, priority ->
                onUpdateCase(current, title, desc, investigator, authRef, status, priority) {
                    editingCase = null
                }
            }
        )
    }

    pendingDeleteCase?.let { item ->
        val c = item.forensicCase
        val blocked = item.evidenceCount > 0 || item.custodyCount > 0
        AlertDialog(
            onDismissRequest = { pendingDeleteCase = null },
            icon = {
                Icon(
                    Icons.Rounded.WarningAmber,
                    contentDescription = null,
                    tint = if (blocked) CyberAmber else CyberCrimson
                )
            },
            title = {
                Text(if (blocked) "حذف محظور (حماية الأدلة)" else "تأكيد حذف القضية")
            },
            text = {
                Text(
                    if (blocked) {
                        "القضية (${c.caseCode}) مرتبطة بـ ${item.evidenceCount} دليل و${item.custodyCount} حدث حيازة. لحماية السجل الجنائي يُمنع الحذف، ويمكنك أرشفتها بدلاً من ذلك."
                    } else {
                        "سيتم حذف القضية (${c.caseCode} — ${c.title}) نهائياً لأنها غير مرتبطة بأي أدلة أو أحداث حيازة."
                    }
                )
            },
            confirmButton = {
                if (blocked) {
                    Button(
                        onClick = {
                            onToggleArchive(c.id, true)
                            pendingDeleteCase = null
                        },
                        modifier = Modifier.testTag("archive_instead_button")
                    ) {
                        Text("أرشفة القضية")
                    }
                } else {
                    Button(
                        onClick = {
                            onDeleteCase(c.id)
                            pendingDeleteCase = null
                        },
                        colors = ButtonDefaults.buttonColors(containerColor = CyberCrimson),
                        modifier = Modifier.testTag("confirm_delete_case_button")
                    ) {
                        Text("حذف نهائي")
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteCase = null }) {
                    Text(stringResource(R.string.cancel))
                }
            }
        )
    }
}

@Composable
private fun CaseCard(
    item: CaseWithCounts,
    dateLabel: String,
    onOpenEvidence: () -> Unit,
    onOpenCustody: () -> Unit,
    onExportHtml: () -> Unit,
    onExportPdf: () -> Unit,
    onEdit: () -> Unit,
    onToggleArchive: () -> Unit,
    onRequestDelete: () -> Unit
) {
    val c = item.forensicCase
    val status = CaseStatus.fromStored(c.status)
    val priority = CasePriority.fromStored(c.priority)

    val statusSeverity = when (status) {
        CaseStatus.ACTIVE -> CheckSeverity.PASS
        CaseStatus.OPEN -> CheckSeverity.INFO
        CaseStatus.ON_HOLD -> CheckSeverity.WARN
        CaseStatus.CLOSED -> CheckSeverity.INFO
    }
    val prioritySeverity = when (priority) {
        CasePriority.CRITICAL -> CheckSeverity.FAIL
        CasePriority.HIGH -> CheckSeverity.WARN
        CasePriority.MEDIUM -> CheckSeverity.INFO
        CasePriority.LOW -> CheckSeverity.PASS
    }

    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("case_card")
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                MonoValueText(text = c.caseCode, color = CyberCyan)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    SeverityPill(text = priority.labelAr, severity = prioritySeverity)
                    SeverityPill(text = if (c.isArchived) "مؤرشفة" else status.labelAr, severity = statusSeverity)
                }
            }
            Text(
                text = c.title,
                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            if (c.description.isNotBlank()) {
                Text(
                    text = c.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Text(
                text = buildString {
                    append("المحقق: ${c.investigatorName}")
                    if (c.authorizationRef.isNotBlank()) append(" • تصريح: ${c.authorizationRef}")
                    append(" • $dateLabel")
                },
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            Column(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = onOpenEvidence,
                        contentPadding = PaddingValues(horizontal = 10.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                    ) {
                        Icon(Icons.Rounded.Inventory2, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("الأدلة (${item.evidenceCount})", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    OutlinedButton(
                        onClick = onOpenCustody,
                        contentPadding = PaddingValues(horizontal = 10.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                    ) {
                        Icon(Icons.Rounded.Link, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("الحيازة (${item.custodyCount})", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
                Row(
                    horizontalArrangement = Arrangement.SpaceEvenly,
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    IconButton(
                        onClick = onExportPdf,
                        modifier = Modifier.testTag("export_case_pdf_button")
                    ) {
                        Icon(Icons.Rounded.PictureAsPdf, contentDescription = "تصدير تقرير القضية PDF", tint = CyberAmber)
                    }
                    IconButton(onClick = onExportHtml) {
                        Icon(Icons.Rounded.Description, contentDescription = "تصدير تقرير القضية HTML", tint = CyberEmerald)
                    }
                    IconButton(onClick = onEdit) {
                        Icon(Icons.Rounded.Edit, contentDescription = "تعديل القضية", tint = CyberCyan)
                    }
                    IconButton(onClick = onToggleArchive) {
                        Icon(
                            imageVector = if (c.isArchived) Icons.Rounded.Unarchive else Icons.Rounded.Archive,
                            contentDescription = if (c.isArchived) "استعادة من الأرشيف" else "أرشفة القضية",
                            tint = CyberAmber
                        )
                    }
                    IconButton(onClick = onRequestDelete) {
                        Icon(Icons.Rounded.DeleteOutline, contentDescription = "حذف منضبط للقضية", tint = CyberCrimson)
                    }
                }
            }
        }
    }
}

@Composable
private fun CaseEditorDialog(
    initialCase: CaseEntity?,
    suggestedCode: String,
    onDismiss: () -> Unit,
    onSave: (String, String, String, String, String, CaseStatus, CasePriority) -> Unit
) {
    var code by remember { mutableStateOf(initialCase?.caseCode ?: suggestedCode) }
    var title by remember { mutableStateOf(initialCase?.title ?: "") }
    var description by remember { mutableStateOf(initialCase?.description ?: "") }
    var investigator by remember { mutableStateOf(initialCase?.investigatorName ?: "") }
    var authRef by remember { mutableStateOf(initialCase?.authorizationRef ?: "") }
    var status by remember { mutableStateOf(initialCase?.let { CaseStatus.fromStored(it.status) } ?: CaseStatus.OPEN) }
    var priority by remember { mutableStateOf(initialCase?.let { CasePriority.fromStored(it.priority) } ?: CasePriority.MEDIUM) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initialCase == null) "تسجيل قضية جديدة" else "تعديل بيانات القضية") },
        text = {
            Column(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.verticalScroll(rememberScrollState())
            ) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    OutlinedTextField(
                        value = code,
                        onValueChange = { if (initialCase == null) code = it },
                        enabled = initialCase == null,
                        label = { Text("Case Code") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("case_code_input")
                    )
                }
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it },
                    label = { Text("عنوان القضية *") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("case_title_input")
                )
                OutlinedTextField(
                    value = investigator,
                    onValueChange = { investigator = it },
                    label = { Text("اسم المحقق / المسؤول *") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("case_investigator_input")
                )
                OutlinedTextField(
                    value = authRef,
                    onValueChange = { authRef = it },
                    label = { Text("رقم التصريح / المذكرة (اختياري)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = description,
                    onValueChange = { description = it },
                    label = { Text("وصف مختصر") },
                    minLines = 2,
                    maxLines = 4,
                    modifier = Modifier.fillMaxWidth()
                )
                Text("الحالة", style = MaterialTheme.typography.labelMedium)
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    CaseStatus.entries.forEach { st ->
                        FilterChip(
                            selected = status == st,
                            onClick = { status = st },
                            label = { Text(st.labelAr) }
                        )
                    }
                }
                Text("الأولوية", style = MaterialTheme.typography.labelMedium)
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    CasePriority.entries.forEach { pr ->
                        FilterChip(
                            selected = priority == pr,
                            onClick = { priority = pr },
                            label = { Text(pr.labelAr) }
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(code, title, description, investigator, authRef, status, priority) },
                modifier = Modifier.testTag("save_case_button")
            ) {
                Text("حفظ")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        }
    )
}

@Composable
internal fun ForensicStatCard(
    label: String,
    value: String,
    accent: androidx.compose.ui.graphics.Color,
    modifier: Modifier = Modifier
) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainer,
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = modifier
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.padding(vertical = 10.dp, horizontal = 6.dp)
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold),
                color = accent
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
internal fun FeedbackBanner(
    message: String?,
    error: String?,
    onDismiss: () -> Unit
) {
    val text = error ?: message ?: return
    val isError = error != null
    val color = if (isError) CyberCrimson else CyberEmerald
    Surface(
        color = color.copy(alpha = 0.14f),
        shape = RoundedCornerShape(14.dp),
        border = BorderStroke(1.dp, color.copy(alpha = 0.45f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp)
        ) {
            Text(
                text = text,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f)
            )
            TextButton(onClick = onDismiss) {
                Text("حسناً")
            }
        }
    }
}

@Composable
internal fun EmptyForensicsCard(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String
) {
    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 32.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = CyberCyan,
                modifier = Modifier.size(44.dp)
            )
            Text(title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
