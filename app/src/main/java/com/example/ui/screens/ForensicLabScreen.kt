package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.example.data.forensics.DiskImageAnalysisReport
import com.example.data.forensics.ExFatForensicEntry
import com.example.data.forensics.Fat32ForensicEntry
import com.example.data.forensics.HexDumpLine
import com.example.data.forensics.NtfsRecoverableEntry
import com.example.data.forensics.SignatureHit
import com.example.data.forensics.ZipEvidenceEntry
import com.example.data.network.CheckSeverity
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.state.ForensicsUiState
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import java.util.Locale

private enum class LabSection(val labelAr: String) {
    ACQUIRE("الاستحواذ"),
    EXPLORER("مستكشف الأدلة"),
    ZIP("حاوية ZIP"),
    PARTITIONS("الأقسام والأنظمة"),
    DEEP("الملفات والمحذوفات"),
    SIGNATURES("التواقيع المرشحة"),
    HEX("عارض Hex"),
    CORRELATION("الارتباط")
}

@Composable
fun ForensicLabScreen(
    uiState: ForensicsUiState,
    onAnalyzeUri: (Uri, Int) -> Unit,
    onLoadHexSlice: (Uri, Long, Int) -> Unit,
    onClearFeedback: () -> Unit,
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
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current.applicationContext
    val owner = LocalLifecycleOwner.current
    val acquisitionScope = rememberCoroutineScope()
    val logicalV2 = remember(context, acquisitionScope) { LogicalV2Controller(context, acquisitionScope) }
    DisposableEffect(owner, logicalV2) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) logicalV2.cancel()
        }
        owner.lifecycle.addObserver(observer)
        onDispose { logicalV2.cancel(); owner.lifecycle.removeObserver(observer) }
    }
    var sectorSize by rememberSaveable { mutableIntStateOf(512) }
    var activeSection by rememberSaveable { mutableStateOf(LabSection.PARTITIONS) }
    var fat32Filter by rememberSaveable { mutableStateOf(Fat32EntryFilter.ALL) }
    var zipFilter by rememberSaveable { mutableStateOf(ZipEntryFilter.ALL) }
    var hexOffsetInput by rememberSaveable { mutableStateOf("0") }

    LaunchedEffect(uiState.activeImageUri, uiState.zipReport) {
        if (uiState.zipReport != null) {
            activeSection = LabSection.ZIP
        } else if (activeSection == LabSection.ZIP && uiState.diskReport != null) {
            activeSection = LabSection.PARTITIONS
        }
    }

    val picker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            onAnalyzeUri(uri, sectorSize)
        }
    }

    val report: DiskImageAnalysisReport? = uiState.diskReport
    val hexLines: List<HexDumpLine> = uiState.hexLines
    val currentUri: Uri? = uiState.activeImageUri?.let { Uri.parse(it) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Text(
                text = "تحليل صور الأقراص وعارض Hex",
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
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "تحليل جنائي موضعي للقراءة فقط (MBR / GPT CRC32 / FAT32 / NTFS / Signature Scan / Hex) بدون نسخ الملفات الكبيرة إلى الذاكرة.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text("حجم القطاع:", style = MaterialTheme.typography.labelMedium)
                        FilterChip(
                            selected = sectorSize == 512,
                            onClick = { sectorSize = 512 },
                            label = { MonoValueText(text = "512 B") }
                        )
                        FilterChip(
                            selected = sectorSize == 4096,
                            onClick = { sectorSize = 4096 },
                            label = { MonoValueText(text = "4096 B") }
                        )
                    }
                    Button(
                        onClick = { picker.launch(arrayOf("*/*")) },
                        enabled = !uiState.isAnalyzingImage,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("pick_disk_image_button")
                    ) {
                        Icon(Icons.Rounded.FileOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (uiState.isAnalyzingImage) "جاري التحليل…" else "اختيار صورة قرص أو ملف للتحليل")
                    }
                    if (uiState.isAnalyzingImage) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                }
            }
        }

        item {
            val deepCount = (uiState.fat32ForensicReport?.volumes?.sumOf { it.entries.size } ?: 0) +
                (uiState.exFatForensicReport?.volumes?.sumOf { it.entries.size } ?: 0) +
                (uiState.ntfsRecoveryReport?.volumes?.sumOf { it.entries.size } ?: 0)
            val hasDeepData = (uiState.fat32ForensicReport?.volumes?.isNotEmpty() == true) ||
                (uiState.exFatForensicReport?.volumes?.isNotEmpty() == true) ||
                (uiState.ntfsRecoveryReport?.volumes?.isNotEmpty() == true) ||
                (uiState.deepReport != null)
            val correlationCount = uiState.correlationReport?.alerts?.size

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
            ) {
                LabSection.entries.forEach { sec ->
                    val label = when (sec) {
                        LabSection.ACQUIRE, LabSection.EXPLORER -> sec.labelAr
                        LabSection.ZIP -> uiState.zipReport?.let {
                            "${sec.labelAr} (${it.entries.size})"
                        } ?: sec.labelAr
                        LabSection.PARTITIONS -> if (report != null) {
                            "${sec.labelAr} (${report.partitions.size + report.filesystems.size})"
                        } else {
                            sec.labelAr
                        }
                        LabSection.DEEP -> if (hasDeepData) {
                            "${sec.labelAr} ($deepCount)"
                        } else {
                            sec.labelAr
                        }
                        LabSection.SIGNATURES -> if (report != null) {
                            "${sec.labelAr} (${report.signatureHits.size})"
                        } else {
                            sec.labelAr
                        }
                        LabSection.HEX -> sec.labelAr
                        LabSection.CORRELATION -> if (correlationCount != null) {
                            "${sec.labelAr} ($correlationCount)"
                        } else {
                            sec.labelAr
                        }
                    }
                    FilterChip(
                        selected = activeSection == sec,
                        onClick = { activeSection = sec },
                        label = { Text(label) },
                        modifier = Modifier.testTag("lab_section_${sec.name.lowercase()}")
                    )
                }
            }
        }

        if (uiState.isExtractingFile) {
            item {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }
        }

        if (activeSection == LabSection.ACQUIRE) {
            acquisitionSectionItems(
                logicalV2 = logicalV2,
                isAcquiring = uiState.isAcquiring,
                lastResult = uiState.lastAcquisition,
                onCreateLogicalArchive = onCreateLogicalArchive,
                onCollectDiagnosticSnapshot = onCollectDiagnosticSnapshot,
                onAnalyzeArchiveUri = { uri -> onAnalyzeUri(uri, sectorSize) },
                onRegisterArchiveAsEvidence = onRegisterArchiveAsEvidence
            )
        } else if (activeSection == LabSection.EXPLORER) {
            item {
                if (report == null || currentUri == null || uiState.isAnalyzingImage) {
                    Text("اختر صورة وانتظر انتهاء التحليل.")
                } else androidx.compose.runtime.key(currentUri,report,uiState.zipReport) {
                    ExplorerPanel(currentUri,report,uiState.zipReport)
                }
            }
        } else if (activeSection == LabSection.ZIP) {
            zipContainerSectionItems(
                report = uiState.zipReport,
                activeFilter = zipFilter,
                isExtracting = uiState.isExtractingFile,
                onSelectFilter = { zipFilter = it },
                onInspectEntry = onInspectZipEntry
            )
        } else if (activeSection == LabSection.CORRELATION) {
            correlationSectionItems(
                report = uiState.correlationReport,
                onRunCorrelation = onRunCorrelation
            )
        } else if (activeSection == LabSection.DEEP) {
            val hasFat = uiState.fat32ForensicReport?.volumes?.isNotEmpty() == true
            val hasExFat = uiState.exFatForensicReport?.volumes?.isNotEmpty() == true
            val hasNtfsRec = uiState.ntfsRecoveryReport?.volumes?.isNotEmpty() == true
            if (hasFat || hasExFat || hasNtfsRec) {
                item {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                    ) {
                        Fat32EntryFilter.entries.forEach { f ->
                            FilterChip(
                                selected = fat32Filter == f,
                                onClick = { fat32Filter = f },
                                label = { Text(f.labelAr) },
                                modifier = Modifier.testTag("fs_filter_${f.name.lowercase()}")
                            )
                        }
                    }
                }
            }
            if (hasFat) {
                fat32ForensicItems(
                    report = uiState.fat32ForensicReport,
                    activeFilter = fat32Filter,
                    isExtracting = uiState.isExtractingFile,
                    onSelectFilter = { fat32Filter = it },
                    onInspectEntry = onInspectFat32Entry
                )
            }
            if (hasExFat) {
                exFatForensicItems(
                    report = uiState.exFatForensicReport,
                    activeFilter = fat32Filter,
                    isExtracting = uiState.isExtractingFile,
                    onInspectEntry = onInspectExFatEntry
                )
            }
            if (hasNtfsRec) {
                ntfsRecoveryItems(
                    report = uiState.ntfsRecoveryReport,
                    activeFilter = fat32Filter,
                    isExtracting = uiState.isExtractingFile,
                    onInspectEntry = onInspectNtfsEntry
                )
            }
            if (uiState.deepReport?.ntfsStreams?.isNotEmpty() == true || (!hasFat && !hasExFat && !hasNtfsRec)) {
                deepFilesystemItems(deepReport = uiState.deepReport)
            }
        } else if (report == null) {
            item {
                EmptyForensicsCard(
                    icon = Icons.Rounded.Storage,
                    title = "لم يتم تحليل أي صورة بعد",
                    subtitle = "اختر صورة قرص (img/dd/raw) أو ملفاً ثنائياً عبر زر الاختيار بالأعلى، أو افتح تبويب «الارتباط» لربط الأدلة والحيازة والثغرات."
                )
            }
        } else {
            item {
                Card(
                    shape = RoundedCornerShape(18.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, CyberCyan.copy(alpha = 0.45f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("ملخص الفحص", style = MaterialTheme.typography.titleMedium, color = CyberCyan)
                            SeverityPill(text = report.detectedScheme, severity = CheckSeverity.INFO)
                        }
                        MonoValueText(
                            text = "Size: ${report.totalSizeBytes} B • Sector: ${report.sectorSize} B • MBR 55AA: ${if (report.hasMbrSignature) "YES" else "NO"}",
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        report.gptHeader?.let { gpt ->
                            MonoValueText(
                                text = "GPT CRC: Header=${if (gpt.headerCrcValid) "OK" else "BAD"} • Array=${if (gpt.partitionArrayCrcValid) "OK" else "BAD"}",
                                color = if (gpt.headerCrcValid && gpt.partitionArrayCrcValid) CyberEmerald else CyberCrimson
                            )
                            MonoValueText(text = "GUID: ${gpt.diskGuid}", color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        report.sha256PrefixNote?.let {
                            MonoValueText(text = it, color = CyberEmerald)
                        }
                        if (report.warnings.isNotEmpty()) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            report.warnings.forEach { w ->
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = CyberAmber, modifier = Modifier.size(16.dp))
                                    Text(w, style = MaterialTheme.typography.labelSmall, color = CyberAmber)
                                }
                            }
                        }
                    }
                }
            }

            when (activeSection) {
                LabSection.PARTITIONS -> {
                    if (report.partitions.isEmpty() && report.filesystems.isEmpty()) {
                        item {
                            Text(
                                text = "لم يتم العثور على جدول أقسام MBR/GPT أو قطاع إقلاع FAT32/NTFS.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    } else {
                        items(report.partitions) { p ->
                            Card(
                                shape = RoundedCornerShape(14.dp),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                                border = BorderStroke(1.dp, if (p.warning != null) CyberAmber.copy(alpha = 0.5f) else MaterialTheme.colorScheme.outlineVariant),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text("${p.scheme} #${p.index} — ${p.typeName}", style = MaterialTheme.typography.titleSmall)
                                        SeverityPill(text = p.typeCode, severity = if (p.warning != null) CheckSeverity.WARN else CheckSeverity.PASS)
                                    }
                                    if (p.name.isNotBlank()) {
                                        Text("الاسم: ${p.name}", style = MaterialTheme.typography.bodySmall, color = CyberCyan)
                                    }
                                    MonoValueText(text = "LBA ${p.startLba} • Sectors ${p.sectorCount} • Offset ${p.byteOffset} B • Len ${p.byteLength} B")
                                    p.warning?.let { Text("تحذير: $it", style = MaterialTheme.typography.labelSmall, color = CyberAmber) }
                                }
                            }
                        }
                        items(report.filesystems) { fs ->
                            Card(
                                shape = RoundedCornerShape(14.dp),
                                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                                border = BorderStroke(1.dp, CyberEmerald.copy(alpha = 0.4f)),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text("نظام الملفات: ${fs.fsType} (${fs.volumeLabel})", style = MaterialTheme.typography.titleSmall, color = CyberEmerald)
                                        SeverityPill(text = "P#${fs.partitionIndex}", severity = CheckSeverity.PASS)
                                    }
                                    MonoValueText(text = "Offset ${fs.volumeOffset} B • ${fs.bytesPerSector}B/sec • ${fs.sectorsPerCluster} sec/cluster")
                                    MonoValueText(text = fs.detail, maxLines = 2, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                    fs.warning?.let { Text(it, style = MaterialTheme.typography.labelSmall, color = CyberAmber) }
                                }
                            }
                        }
                    }
                }

                LabSection.SIGNATURES -> {
                    item {
                        Text(
                            text = "تم فحص أول ${report.scannedSignatureBytes} بايت. التطابقات هي مرشحات أولية وليست دليلاً على صلاحية الملف للاسترداد.",
                            style = MaterialTheme.typography.labelSmall,
                            color = CyberAmber
                        )
                    }
                    if (report.signatureHits.isEmpty()) {
                        item {
                            Text(
                                text = "لم يُرصد أي توقيع ملفات معروف ضمن النطاق المفحوص.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    } else {
                        items(report.signatureHits) { hit ->
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceContainer,
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            Icon(Icons.Rounded.Fingerprint, contentDescription = null, tint = CyberCyan, modifier = Modifier.size(18.dp))
                                            Column {
                                                Text(hit.signatureName, style = MaterialTheme.typography.titleSmall)
                                                MonoValueText(text = hit.hexPreview, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                            }
                                        }
                                        MonoValueText(text = "0x%X".format(Locale.US, hit.offset), color = CyberEmerald)
                                    }
                                    OutlinedButton(
                                        onClick = { onInspectSignatureHit(hit) },
                                        enabled = !uiState.isExtractingFile,
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(48.dp)
                                            .testTag("carve_signature_button")
                                    ) {
                                        Text("نحت وفحص التوقيع (SHA-256 / Entropy / EXIF)")
                                    }
                                }
                            }
                        }
                    }
                }

                LabSection.HEX -> {
                    item {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                OutlinedTextField(
                                    value = hexOffsetInput,
                                    onValueChange = { hexOffsetInput = it.filter { ch -> ch.isDigit() } },
                                    label = { Text("Byte Offset") },
                                    singleLine = true,
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                    modifier = Modifier
                                        .weight(1f)
                                        .testTag("hex_offset_input")
                                )
                            }
                            OutlinedButton(
                                onClick = {
                                    val off = hexOffsetInput.toLongOrNull() ?: 0L
                                    if (currentUri != null) onLoadHexSlice(currentUri, off, 256)
                                },
                                modifier = Modifier
                                    .height(48.dp)
                                    .testTag("hex_load_button")
                            ) {
                                Icon(Icons.Rounded.Code, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("عرض 256B")
                            }
                        }
                    }
                    item {
                        Card(
                            shape = RoundedCornerShape(14.dp),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerLowest),
                            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .horizontalScroll(rememberScrollState())
                                    .padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                if (hexLines.isEmpty()) {
                                    Text("لا توجد بيانات عند الإزاحة المطلوبة.", style = MaterialTheme.typography.bodySmall)
                                } else {
                                    hexLines.forEach { line ->
                                        MonoValueText(
                                            text = "%08X  %-47s  |%s|".format(Locale.US, line.offset, line.hex, line.ascii),
                                            color = CyberEmerald
                                        )
                                    }
                                }
                            }
                        }
                    }
                }

                LabSection.EXPLORER, LabSection.ACQUIRE, LabSection.ZIP, LabSection.DEEP, LabSection.CORRELATION -> Unit
            }
        }

        item { Spacer(modifier = Modifier.height(16.dp)) }
    }

    uiState.inspectedFile?.let { analysis ->
        ExtractedFileAnalysisDialog(
            analysis = analysis,
            onExport = onExportExtractedFile,
            onDismiss = onClearInspectedFile
        )
    }
}
