package com.example.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException
import java.security.MessageDigest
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
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.CaseEntity
import com.example.data.local.CustodyAction
import com.example.data.local.CustodyEventEntity
import com.example.data.local.EvidenceEntity
import com.example.data.network.CheckSeverity
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.state.ForensicsUiState
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CustodyScreen(
    cases: List<CaseEntity>,
    evidenceList: List<EvidenceEntity>,
    events: List<CustodyEventEntity>,
    uiState: ForensicsUiState,
    onSelectCaseFilter: (Long?) -> Unit,
    onAppendEvent: (Long, Long?, CustodyAction, String, String, String, String, String, () -> Unit) -> Unit,
    onVerifyChain: () -> Unit,
    onSignHead: () -> Unit = {},
    onExportJson: (Long?) -> Unit,
    onClearExportedJson: () -> Unit,
    onClearFeedback: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    var showAddDialog by remember { mutableStateOf(false) }
    var selectedEvent by remember { mutableStateOf<CustodyEventEntity?>(null) }

    val exportScope = rememberCoroutineScope()
    var pickerPending by rememberSaveable { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var exportMessage by remember { mutableStateOf<String?>(null) }
    var exportError by remember { mutableStateOf<String?>(null) }
    var exportFormat by rememberSaveable { mutableStateOf("json") }
    val handleSave: (android.net.Uri?) -> Unit = { uri ->
        pickerPending = false
        val payload = uiState.exportedJson
        if (uri == null || payload == null) {
            exportError = if (uri == null) "أُلغي حفظ سجل الحيازة." else "بيانات التصدير غير متاحة؛ أعد المحاولة."
            onClearExportedJson()
        } else {
            saving = true
            exportScope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        val root = org.json.JSONObject(payload)
                        val all = root.getJSONArray("events")
                        val selectedCode = evidenceList.firstOrNull { it.id == uiState.selectedEvidenceFilterId }?.evidenceCode
                        if (selectedCode != null) {
                            val subset = org.json.JSONArray()
                            for (i in 0 until all.length()) {
                                val event = all.getJSONObject(i)
                                if (event.optString("evidenceCode") == selectedCode) subset.put(event)
                            }
                            root.put("events", subset)
                            root.put("exportedEventsCount", subset.length())
                        }
                        uiState.headSignature?.let { sig ->
                            if (sig.verifiedLocally && sig.publicKeyBase64.isNotBlank()) {
                                root.put("headSignature", org.json.JSONObject()
                                    .put("algorithm", sig.algorithm)
                                    .put("signedPayload", sig.signedPayload)
                                    .put("signatureBase64", sig.signatureBase64)
                                    .put("publicKeyBase64", sig.publicKeyBase64)
                                    .put("publicKeyFingerprintSha256", sig.publicKeyFingerprintSha256)
                                    .put("scope", "Previously signed global head; may not match exported subset or current head"))
                            }
                        }
                        val bytes = com.example.data.forensics.CustodyDocumentExporter.render(root.toString(2), exportFormat)
                        val resolver = context.contentResolver
                        val digest = MessageDigest.getInstance("SHA-256")
                        val expected = digest.digest(bytes)
                        (resolver.openOutputStream(uri, "wt") ?: throw IOException("تعذر فتح ملف الوجهة")).use {
                            it.write(bytes)
                            it.flush()
                        }
                        var count = 0L
                        (resolver.openInputStream(uri) ?: throw IOException("تعذر إعادة قراءة الملف")).use { input ->
                            val buffer = ByteArray(8192)
                            while (true) {
                                val n = input.read(buffer)
                                if (n < 0) break
                                if (n == 0) throw IOException("قراءة غير صالحة")
                                count += n
                                if (count > bytes.size) throw IOException("حجم الملف غير مطابق")
                                digest.update(buffer, 0, n)
                            }
                        }
                        if (count != bytes.size.toLong() || !MessageDigest.isEqual(expected, digest.digest())) {
                            throw IOException("بصمة الملف المحفوظ غير مطابقة")
                        }
                    }
                    exportMessage = "تم حفظ تقرير الحيازة والتحقق من سلامة الملف."
                    exportError = null
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    exportError = "تعذر حفظ سجل الحيازة أو التحقق منه: ${e.message ?: e.javaClass.simpleName}. قد يبقى ملف جزئي."
                } finally {
                    saving = false
                    onClearExportedJson()
                }
            }
        }
    }
    val saveJson = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json"), handleSave)
    val savePdf = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/pdf"), handleSave)
    val saveDocx = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/vnd.openxmlformats-officedocument.wordprocessingml.document"), handleSave)
    val saveZip = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/zip"), handleSave)
    LaunchedEffect(uiState.exportedJson, pickerPending, saving) {
        if (uiState.exportedJson != null && !pickerPending && !saving) {
            exportMessage = null
            exportError = null
            pickerPending = true
            try {
                when (exportFormat) {
                    "pdf" -> savePdf.launch("NetShield-custody.pdf")
                    "docx" -> saveDocx.launch("NetShield-custody.docx")
                    "zip" -> saveZip.launch("NetShield-custody.zip")
                    else -> saveJson.launch("NetShield-custody.json")
                }
            } catch (e: Exception) {
                pickerPending = false
                exportError = "تعذر فتح واجهة حفظ الملف: ${e.message ?: e.javaClass.simpleName}"
                onClearExportedJson()
            }
        }
    }

    val filteredEvents = remember(events, uiState.selectedCaseFilterId, uiState.selectedEvidenceFilterId) {
        events.filter { ev ->
            val caseOk = uiState.selectedCaseFilterId == null || ev.caseId == uiState.selectedCaseFilterId
            val evOk = uiState.selectedEvidenceFilterId == null || ev.evidenceId == uiState.selectedEvidenceFilterId
            caseOk && evOk
        }
    }

    val verification = uiState.chainVerification
    val chainColor = when {
        verification == null -> CyberCyan
        verification.isValid -> CyberEmerald
        else -> CyberCrimson
    }

    Box(modifier = modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 92.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Text(
                    text = stringResource(R.string.forensics_custody_title),
                    style = MaterialTheme.typography.headlineSmall.copy(fontWeight = FontWeight.Bold),
                    color = MaterialTheme.colorScheme.onBackground
                )
            }

            item {
                FeedbackBanner(
                    message = exportMessage ?: uiState.message,
                    error = exportError ?: uiState.error,
                    onDismiss = { exportMessage = null; exportError = null; onClearFeedback() }
                )
            }

            // Chain Integrity Verification Card
            item {
                Card(
                    shape = RoundedCornerShape(20.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, chainColor.copy(alpha = 0.5f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(
                                imageVector = if (verification?.isValid != false) Icons.Rounded.CheckCircle else Icons.Rounded.ErrorOutline,
                                contentDescription = null,
                                tint = chainColor,
                                modifier = Modifier.size(28.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = when {
                                        verification == null -> "جاري فحص سلامة السلسلة…"
                                        verification.totalEvents == 0 -> "السجل جاهز (فارغ)"
                                        verification.isValid -> "سلسلة الحيازة سليمة ومترابطة"
                                        else -> "تحذير: كسر في سلسلة الحيازة!"
                                    },
                                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                                    color = chainColor
                                )
                                Text(
                                    text = verification?.reason ?: "",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        Surface(
                            color = CyberAmber.copy(alpha = 0.1f),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, CyberAmber.copy(alpha = 0.3f)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                            ) {
                                Icon(Icons.Rounded.Info, contentDescription = null, tint = CyberAmber, modifier = Modifier.size(16.dp))
                                Text(
                                    text = "سجل الإلحاق فقط (Append-Only): سلسلة SHA-256 كاشفة للتلاعب وليست توقيعاً رقمياً قانونياً.",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        uiState.headSignature?.let { sig ->
                            Surface(
                                color = CyberEmerald.copy(alpha = 0.1f),
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, CyberEmerald.copy(alpha = 0.35f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(
                                        text = "توقيع Android Keystore: ${sig.algorithm} (${if (sig.verifiedLocally) "موثّق محلياً" else "غير موثّق"})",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = CyberEmerald
                                    )
                                    MonoValueText(
                                        text = "Key FP: ${sig.publicKeyFingerprintSha256.take(24)}…",
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            Button(
                                onClick = onVerifyChain,
                                enabled = !uiState.isVerifyingChain,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp)
                                    .testTag("verify_custody_chain_button")
                            ) {
                                Icon(Icons.Rounded.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("تحقق الآن", maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                OutlinedButton(
                                    onClick = onSignHead,
                                    enabled = events.isNotEmpty(),
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(48.dp)
                                        .testTag("sign_custody_head_button")
                                ) {
                                    Text("توقيع Keystore", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                                OutlinedButton(
                                    onClick = { exportFormat = "json"; onExportJson(uiState.selectedCaseFilterId) },
                                    enabled = events.isNotEmpty() && !pickerPending && !saving && uiState.exportedJson == null,
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(48.dp)
                                        .testTag("export_custody_json_button")
                                ) {
                                    Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("تصدير JSON", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                            listOf("pdf" to "تقرير الحيازة PDF", "docx" to "تقرير الحيازة Word", "zip" to "حزمة التقارير ZIP").forEach { (format, label) ->
                                OutlinedButton(
                                    onClick = { exportFormat = format; onExportJson(uiState.selectedCaseFilterId) },
                                    enabled = events.isNotEmpty() && !pickerPending && !saving && uiState.exportedJson == null,
                                    modifier = Modifier.fillMaxWidth()
                                ) { Text(label) }
                            }
                        }
                    }
                }
            }

            // Filter by Case
            item {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                ) {
                    FilterChip(
                        selected = uiState.selectedCaseFilterId == null && uiState.selectedEvidenceFilterId == null,
                        onClick = { onSelectCaseFilter(null) },
                        label = { Text("الكل (${events.size})") }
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

            if (filteredEvents.isEmpty()) {
                item {
                    EmptyForensicsCard(
                        icon = Icons.Rounded.Link,
                        title = "لا توجد أحداث في سلسلة الحيازة",
                        subtitle = if (cases.isEmpty()) {
                            "أنشئ قضية أولاً لتتمكن من توثيق عمليات الجمع والنقل والتحليل."
                        } else {
                            "اضغط على زر (+) لتوثيق حدث جديد مربوط تلقائياً بالحدث السابق عبر SHA-256."
                        }
                    )
                }
            } else {
                items(filteredEvents, key = { it.id }) { event ->
                    CustodyEventCard(
                        event = event,
                        onClick = { selectedEvent = event }
                    )
                }
            }
        }

        FloatingActionButton(
            onClick = { showAddDialog = true },
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            modifier = Modifier
                .align(Alignment.BottomStart)
                .padding(16.dp)
                .testTag("add_custody_event_fab")
        ) {
            Icon(Icons.Rounded.Add, contentDescription = "إضافة حدث حيازة")
        }
    }

    if (showAddDialog) {
        if (cases.isEmpty()) {
            AlertDialog(
                onDismissRequest = { showAddDialog = false },
                title = { Text("لا توجد قضايا") },
                text = { Text("يجب إنشاء قضية واحدة على الأقل قبل تسجيل حدث في سلسلة الحيازة.") },
                confirmButton = { Button(onClick = { showAddDialog = false }) { Text("حسناً") } }
            )
        } else {
            val defaultCaseId = uiState.selectedCaseFilterId ?: cases.first().id
            AppendCustodyDialog(
                cases = cases,
                evidenceList = evidenceList,
                initialCaseId = defaultCaseId,
                initialEvidenceId = uiState.selectedEvidenceFilterId,
                onDismiss = { showAddDialog = false },
                onSave = { caseId, evidenceId, action, actor, fromHolder, toHolder, purpose, notes ->
                    onAppendEvent(caseId, evidenceId, action, actor, fromHolder, toHolder, purpose, notes) {
                        showAddDialog = false
                    }
                }
            )
        }
    }

    selectedEvent?.let { ev ->
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { selectedEvent = null },
            sheetState = sheetState,
            containerColor = MaterialTheme.colorScheme.surface
        ) {
            Column(
                verticalArrangement = Arrangement.spacedBy(8.dp),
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
                    Text("الحدث #${ev.sequence}", style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold))
                    SeverityPill(text = CustodyAction.fromStored(ev.action).labelAr, severity = CheckSeverity.INFO)
                }
                MonoValueText(text = ev.timestampUtc, color = CyberCyan)
                Text(
                    text = "القضية: ${ev.caseCode}" + if (ev.evidenceCode.isNotBlank()) " • الدليل: ${ev.evidenceCode}" else "",
                    style = MaterialTheme.typography.bodySmall
                )
                Text("المنفّذ: ${ev.actor}", style = MaterialTheme.typography.bodySmall)
                if (ev.fromHolder.isNotBlank() || ev.toHolder.isNotBlank()) {
                    Text("الانتقال: ${ev.fromHolder.ifBlank { "—" }} ← ${ev.toHolder.ifBlank { "—" }}", style = MaterialTheme.typography.bodySmall)
                }
                if (ev.purpose.isNotBlank()) {
                    Text("الغرض: ${ev.purpose}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (ev.notes.isNotBlank()) {
                    Text("ملاحظات: ${ev.notes}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Text("previousHash", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                MonoValueText(text = ev.previousHash, maxLines = 2)
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("eventHash (SHA-256)", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    IconButton(onClick = { clipboard.setText(AnnotatedString(ev.eventHash)) }) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "نسخ بصمة الحدث", tint = CyberEmerald)
                    }
                }
                MonoValueText(text = ev.eventHash, maxLines = 2, color = CyberEmerald)
            }
        }
    }
}

@Composable
private fun CustodyEventCard(
    event: CustodyEventEntity,
    onClick: () -> Unit
) {
    val action = CustodyAction.fromStored(event.action)
    val severity = when (action) {
        CustodyAction.VERIFIED, CustodyAction.SEALED -> CheckSeverity.PASS
        CustodyAction.TRANSFERRED, CustodyAction.UNSEALED -> CheckSeverity.WARN
        else -> CheckSeverity.INFO
    }

    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .testTag("custody_event_card")
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Surface(
                        color = MaterialTheme.colorScheme.secondaryContainer,
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Text(
                            text = "#${event.sequence}",
                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                            color = CyberCyan,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
                        )
                    }
                    MonoValueText(
                        text = if (event.evidenceCode.isNotBlank()) "${event.caseCode} / ${event.evidenceCode}" else event.caseCode,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
                SeverityPill(text = action.labelAr, severity = severity)
            }
            Text(
                text = "المنفّذ: ${event.actor}" +
                    if (event.fromHolder.isNotBlank() || event.toHolder.isNotBlank()) {
                        " • ${event.fromHolder.ifBlank { "—" }} ← ${event.toHolder.ifBlank { "—" }}"
                    } else "",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            if (event.purpose.isNotBlank()) {
                Text(
                    text = event.purpose,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                MonoValueText(text = event.timestampUtc, color = MaterialTheme.colorScheme.onSurfaceVariant)
                MonoValueText(text = "hash: ${event.eventHash.take(12)}…", color = CyberEmerald)
            }
        }
    }
}

@Composable
private fun AppendCustodyDialog(
    cases: List<CaseEntity>,
    evidenceList: List<EvidenceEntity>,
    initialCaseId: Long,
    initialEvidenceId: Long?,
    onDismiss: () -> Unit,
    onSave: (Long, Long?, CustodyAction, String, String, String, String, String) -> Unit
) {
    var selectedCaseId by remember { mutableStateOf(initialCaseId) }
    var selectedEvidenceId by remember { mutableStateOf(initialEvidenceId) }
    var action by remember { mutableStateOf(CustodyAction.TRANSFERRED) }
    var actor by remember { mutableStateOf(cases.firstOrNull { it.id == initialCaseId }?.investigatorName ?: "") }
    var fromHolder by remember { mutableStateOf("") }
    var toHolder by remember { mutableStateOf("") }
    var purpose by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }
    var fromLocation by remember { mutableStateOf("") }
    var toLocation by remember { mutableStateOf("") }

    val caseEvidence = remember(evidenceList, selectedCaseId) {
        evidenceList.filter { it.caseId == selectedCaseId }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("توثيق حدث في سلسلة الحيازة") },
        text = {
            Column(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.verticalScroll(rememberScrollState())
            ) {
                Text("القضية *", style = MaterialTheme.typography.labelMedium)
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    cases.forEach { c ->
                        FilterChip(
                            selected = selectedCaseId == c.id,
                            onClick = {
                                selectedCaseId = c.id
                                selectedEvidenceId = null
                            },
                            label = { MonoValueText(text = c.caseCode) }
                        )
                    }
                }

                if (caseEvidence.isNotEmpty()) {
                    Text("الدليل المرتبط (اختياري)", style = MaterialTheme.typography.labelMedium)
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.horizontalScroll(rememberScrollState())
                    ) {
                        FilterChip(
                            selected = selectedEvidenceId == null,
                            onClick = { selectedEvidenceId = null },
                            label = { Text("على مستوى القضية") }
                        )
                        caseEvidence.forEach { ev ->
                            FilterChip(
                                selected = selectedEvidenceId == ev.id,
                                onClick = { selectedEvidenceId = ev.id },
                                label = { MonoValueText(text = ev.evidenceCode) }
                            )
                        }
                    }
                }

                Text("نوع الإجراء *", style = MaterialTheme.typography.labelMedium)
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.horizontalScroll(rememberScrollState())
                ) {
                    CustodyAction.entries.forEach { act ->
                        FilterChip(
                            selected = action == act,
                            onClick = { action = act },
                            label = { Text(act.labelAr) }
                        )
                    }
                }

                OutlinedTextField(
                    value = actor,
                    onValueChange = { actor = it },
                    label = { Text("المنفّذ / الفاحص *") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("custody_actor_input")
                )
                OutlinedTextField(
                    value = fromHolder,
                    onValueChange = { fromHolder = it },
                    label = { Text(if (action == CustodyAction.TRANSFERRED) "المُسلِّم *" else "من (اختياري)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = toHolder,
                    onValueChange = { toHolder = it },
                    label = { Text(if (action == CustodyAction.TRANSFERRED) "المُستلِم *" else "إلى (اختياري)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = fromLocation,
                    onValueChange = { fromLocation = it },
                    label = { Text("مكان التسليم / الموقع السابق") },
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = toLocation,
                    onValueChange = { toLocation = it },
                    label = { Text("مكان الاستلام / الموقع الجديد") },
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = purpose,
                    onValueChange = { purpose = it },
                    label = { Text("الغرض من الإجراء") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = notes,
                    onValueChange = { notes = it },
                    label = { Text("ملاحظات / حالة الختم") },
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(
                enabled = actor.isNotBlank() && (action != CustodyAction.TRANSFERRED ||
                    (selectedEvidenceId != null && fromHolder.isNotBlank() && toHolder.isNotBlank() &&
                        fromLocation.isNotBlank() && toLocation.isNotBlank() && purpose.isNotBlank())),
                onClick = {
                    val recordedNotes = buildList {
                        if (fromLocation.isNotBlank()) add("الموقع السابق: ${fromLocation.trim()}")
                        if (toLocation.isNotBlank()) add("الموقع الجديد: ${toLocation.trim()}")
                        if (notes.isNotBlank()) add(notes)
                    }.joinToString("\n")
                    onSave(selectedCaseId, selectedEvidenceId, action, actor, fromHolder, toHolder, purpose, recordedNotes)
                },
                modifier = Modifier.testTag("save_custody_event_button")
            ) { Text("تسجيل وإلحاق") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.cancel)) }
        }
    )
}
