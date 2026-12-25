package com.example.ui.screens

import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.CreateNewFolder
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Terminal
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
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.platform.toClipEntry
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.runtime.rememberCoroutineScope
import com.example.data.forensics.AcquisitionTargetType
import com.example.data.forensics.LogicalAcquisitionEngine
import com.example.data.forensics.LogicalArchiveResult
import com.example.data.network.CheckSeverity
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import kotlinx.coroutines.launch

internal fun LazyListScope.acquisitionSectionItems(
    logicalV2: LogicalV2Controller,
    isAcquiring: Boolean,
    lastResult: LogicalArchiveResult?,
    onCreateLogicalArchive: (List<Uri>, Uri?, Uri, String) -> Unit,
    onCollectDiagnosticSnapshot: (Uri, String) -> Unit = { _, _ -> },
    onAnalyzeArchiveUri: (Uri) -> Unit = {},
    onRegisterArchiveAsEvidence: (Uri) -> Unit
) {
    item { AcquisitionCenterHeading("مركز الاستحواذ الجنائي", "اختر المسار المناسب للأدلة المصرح بها. التحقق من المخرجات لا يعني اكتمال المصدر.") }
    item { AcquisitionCenterHeading("١ — الاستحواذ المنطقي", "لقطة تشخيصية، ZIP تقليدي، أو V2 للملفات المختارة.") }
    item {
        DiagnosticSnapshotCard(
            isAcquiring = isAcquiring,
            onCollectDiagnosticSnapshot = onCollectDiagnosticSnapshot
        )
    }
    item {
        NativeSafAcquisitionCard(
            isAcquiring = isAcquiring,
            lastResult = lastResult,
            onCreateLogicalArchive = onCreateLogicalArchive,
            onAnalyzeArchiveUri = onAnalyzeArchiveUri,
            onRegisterArchiveAsEvidence = onRegisterArchiveAsEvidence
        )
    }
    item {
        LogicalAcquisitionV2Card(logicalV2)
    }
    item { AcquisitionCenterHeading("٢ — وسائط USB", "اكتشاف وإذن وتصوير مختبري؛ لا تستخدم أدلة فعلية قبل التحقق الميداني.") }
    item {
        UsbOtgInventoryCard()
    }
    item {
        UsbImagingLabCard()
    }
    item { AcquisitionCenterHeading("٣ — مكتبة الجلسات", "إعادة التحقق والتصدير من النتائج المحفوظة.") }
    item {
        if (logicalV2.busy) Text("استحواذ V2 جارٍ؛ لا تعتمد الجلسة قبل اكتمالها.")
        logicalV2.message?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        LogicalSessionLibraryCard()
    }
    item {
        UsbImageLibraryCard()
    }
    item { AcquisitionCenterHeading("٤ — الأدلة وسلسلة الحيازة", "اربط الجلسات المتحققة بالقضايا مع توثيق حالتها.") }
    item { AcquisitionCustodyCard() }
    item { AcquisitionCenterHeading("٥ — أدوات المختبر الخارجية", "مسار منفصل عن محركات الاستحواذ الأصلية.") }
    item {
        TermuxAcquisitionCard()
    }
}

@Composable
private fun AcquisitionCenterHeading(title: String, detail: String) {
    Column(Modifier.fillMaxWidth().padding(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, style = MaterialTheme.typography.titleLarge, color = CyberCyan)
        Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun DiagnosticSnapshotCard(
    isAcquiring: Boolean,
    onCollectDiagnosticSnapshot: (Uri, String) -> Unit
) {
    var snapshotName by rememberSaveable { mutableStateOf("netshield_device_snapshot.zip") }
    val saveSnapshotLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/zip")
    ) { destUri ->
        if (destUri != null) {
            val safeName = LogicalAcquisitionEngine.sanitizeOutputName(snapshotName, ".zip")
            onCollectDiagnosticSnapshot(destUri, safeName)
        }
    }

    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, CyberEmerald.copy(alpha = 0.45f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Archive, contentDescription = null, tint = CyberEmerald, modifier = Modifier.size(20.dp))
                    Text(
                        text = "جمع لقطة الشبكة والنطاق والجهاز",
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                        color = CyberEmerald
                    )
                }
                SeverityPill(text = "بيانات حية", severity = CheckSeverity.PASS)
            }
            Text(
                text = "يجمع تلقائياً لقطة الشبكة الحالية (IP / Gateway / DNS / VPN)، النطاق المصرّح به، مواصفات الجهاز، الثغرات، وسجل الفحوصات في حاوية .zip موثّقة بـ manifest.json وبصمات SHA-256 جاهزة للتحليل في قسم التحري الجنائي.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                OutlinedTextField(
                    value = snapshotName,
                    onValueChange = { snapshotName = it },
                    label = { Text("Snapshot Archive (.zip)") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("snapshot_archive_name_input")
                )
            }
            Button(
                onClick = {
                    val safeName = LogicalAcquisitionEngine.sanitizeOutputName(snapshotName, ".zip")
                    saveSnapshotLauncher.launch(safeName)
                },
                enabled = !isAcquiring,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("collect_snapshot_zip_button")
            ) {
                Icon(Icons.Rounded.Save, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = if (isAcquiring) "جاري جمع البيانات…" else "حفظ لقطة التحليل كحاوية أدلة (.zip)",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun NativeSafAcquisitionCard(
    isAcquiring: Boolean,
    lastResult: LogicalArchiveResult?,
    onCreateLogicalArchive: (List<Uri>, Uri?, Uri, String) -> Unit,
    onAnalyzeArchiveUri: (Uri) -> Unit,
    onRegisterArchiveAsEvidence: (Uri) -> Unit
) {
    val context = LocalContext.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()

    var pickedFiles by remember { mutableStateOf<List<Uri>>(emptyList()) }
    var pickedTree by remember { mutableStateOf<Uri?>(null) }
    var archiveName by rememberSaveable { mutableStateOf("netshield_acquisition.zip") }

    val filesPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        if (uris.isNotEmpty()) pickedFiles = uris
    }

    val folderPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree()
    ) { uri ->
        if (uri != null) {
            runCatching {
                context.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            pickedTree = uri
        }
    }

    val saveZipLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/zip")
    ) { destUri ->
        if (destUri != null) {
            val safeName = LogicalAcquisitionEngine.sanitizeOutputName(archiveName, ".zip")
            onCreateLogicalArchive(pickedFiles, pickedTree, destUri, safeName)
        }
    }

    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, CyberCyan.copy(alpha = 0.4f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Archive, contentDescription = null, tint = CyberCyan, modifier = Modifier.size(20.dp))
                    Text(
                        text = "استحواذ منطقي مباشر (.zip)",
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                        color = CyberCyan
                    )
                }
                SeverityPill(text = "SAF آمن", severity = CheckSeverity.PASS)
            }
            Text(
                text = "اختر ملفات أو مجلداً من الهاتف أو بطاقة SD أو فلاشة USB OTG لإنشاء حاوية أدلة .zip تضم manifest.json وبصمة SHA-256 لكل ملف وبصمة الحاوية الكاملة.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                OutlinedButton(
                    onClick = { filesPicker.launch(arrayOf("*/*")) },
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("acq_pick_files_button")
                ) {
                    Icon(Icons.Rounded.Description, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = if (pickedFiles.isEmpty()) "اختيار ملفات" else "ملفات (${pickedFiles.size})",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                OutlinedButton(
                    onClick = { folderPicker.launch(null) },
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("acq_pick_folder_button")
                ) {
                    Icon(Icons.Rounded.CreateNewFolder, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = if (pickedTree == null) "اختيار مجلد" else "تم اختيار مجلد",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }

            if (pickedFiles.isNotEmpty() || pickedTree != null) {
                Surface(
                    color = CyberEmerald.copy(alpha = 0.08f),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, CyberEmerald.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = "المحدد: ${pickedFiles.size} ملف" + if (pickedTree != null) " + مجلد كامل" else "",
                            style = MaterialTheme.typography.labelSmall,
                            color = CyberEmerald
                        )
                        OutlinedButton(
                            onClick = {
                                pickedFiles = emptyList()
                                pickedTree = null
                            },
                            modifier = Modifier.height(48.dp)
                        ) {
                            Text("مسح", maxLines = 1)
                        }
                    }
                }
            }

            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                OutlinedTextField(
                    value = archiveName,
                    onValueChange = { archiveName = it },
                    label = { Text("Archive Name (.zip)") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("acq_archive_name_input")
                )
            }

            Button(
                onClick = {
                    val safeName = LogicalAcquisitionEngine.sanitizeOutputName(archiveName, ".zip")
                    saveZipLauncher.launch(safeName)
                },
                enabled = !isAcquiring && (pickedFiles.isNotEmpty() || pickedTree != null),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("acq_create_zip_button")
            ) {
                Icon(Icons.Rounded.Save, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text(if (isAcquiring) "جاري إنشاء الحاوية…" else "إنشاء حاوية الأدلة وحفظها (.zip)", maxLines = 1, overflow = TextOverflow.Ellipsis)
            }

            if (isAcquiring) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            lastResult?.let { res ->
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Surface(
                    color = CyberEmerald.copy(alpha = 0.08f),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, CyberEmerald.copy(alpha = 0.4f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = if (res.warnings.isEmpty()) "تم إنشاء ${res.fileName} (${res.entryCount} ملف • ${res.archiveSizeBytes} B)"
                            else "استحواذ جزئي: ${res.fileName} (${res.entryCount} ملف) — راجع التحذيرات",
                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                            color = CyberEmerald
                        )
                        Text("تم التحقق من سلامة الحاوية؛ لا يعني ذلك اكتمال المصدر.", style = MaterialTheme.typography.labelSmall)
                        MonoValueText(text = "SHA-256: ${res.outerSha256}", maxLines = 3, color = CyberEmerald)
                        res.warnings.forEach { w ->
                            Text(w, style = MaterialTheme.typography.labelSmall, color = CyberAmber)
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                                OutlinedButton(
                                    onClick = {
                                        scope.launch {
                                            clipboard.setClipEntry(android.content.ClipData.newPlainText("SHA-256", res.sha256SidecarText).let {
                                                androidx.compose.ui.platform.ClipEntry(it)
                                            })
                                            Toast.makeText(context, "تم نسخ سطر SHA-256.", Toast.LENGTH_SHORT).show()
                                        }
                                    },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(48.dp)
                                ) {
                                    Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("نسخ .sha256", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                                Button(
                                    onClick = { onRegisterArchiveAsEvidence(Uri.parse(res.destUri)) },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(48.dp)
                                        .testTag("acq_register_evidence_button")
                                ) {
                                    Icon(Icons.Rounded.Inventory2, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("تسجيل كدليل", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                }
                            }
                            OutlinedButton(
                                onClick = { onAnalyzeArchiveUri(Uri.parse(res.destUri)) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp)
                                    .testTag("acq_analyze_zip_now_button")
                            ) {
                                Icon(Icons.Rounded.Archive, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("فتح وتحليل محتويات الحاوية الآن", maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TermuxAcquisitionCard() {
    val context = LocalContext.current
    val clipboard = LocalClipboard.current
    val scope = rememberCoroutineScope()

    val termuxInstalled = remember(context) { LogicalAcquisitionEngine.isTermuxInstalled(context) }
    var targetType by rememberSaveable { mutableStateOf(AcquisitionTargetType.LOGICAL_FILES) }
    var sourcePath by rememberSaveable { mutableStateOf("/storage/emulated/0/Download") }
    var outputName by rememberSaveable { mutableStateOf("android_logical.tar.gz") }
    var fat32Mb by rememberSaveable { mutableStateOf("64") }
    var volumeLabel by rememberSaveable { mutableStateOf("EVIDENCE") }

    val scriptResult = remember(targetType, sourcePath, outputName, fat32Mb, volumeLabel) {
        LogicalAcquisitionEngine.buildTermuxScript(
            targetType = targetType,
            sourcePath = sourcePath,
            outputNameInput = outputName,
            fat32SizeMb = fat32Mb.toIntOrNull() ?: 64,
            volumeLabel = volumeLabel
        )
    }

    val saveScriptLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/x-sh")
    ) { destUri ->
        val script = scriptResult.getOrNull() ?: return@rememberLauncherForActivityResult
        if (destUri != null) {
            runCatching {
                context.contentResolver.openOutputStream(destUri)?.use { out ->
                    out.write(script.toByteArray(Charsets.UTF_8))
                }
                Toast.makeText(context, "تم حفظ سكربت الاستحواذ (.sh).", Toast.LENGTH_SHORT).show()
            }.onFailure {
                Toast.makeText(context, "تعذّر حفظ السكربت.", Toast.LENGTH_SHORT).show()
            }
        }
    }

    Card(
        shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Terminal, contentDescription = null, tint = CyberEmerald, modifier = Modifier.size(20.dp))
                    Text(
                        text = "تكامل Termux لإنشاء Image",
                        style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
                SeverityPill(
                    text = if (termuxInstalled) "Termux مثبّت" else "غير مكتشف",
                    severity = if (termuxInstalled) CheckSeverity.PASS else CheckSeverity.WARN
                )
            }

            Text(
                text = "ينشئ أوامر آمنة ومحمية من حقن الأوامر لاختيار الوسيط (ملفات/مجلدات، بطاقة SD/USB فيزيائية، أو صورة اختبار FAT32) مع توليد SHA-256 تلقائياً.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
            ) {
                AcquisitionTargetType.entries.forEach { t ->
                    FilterChip(
                        selected = targetType == t,
                        onClick = {
                            targetType = t
                            when (t) {
                                AcquisitionTargetType.LOGICAL_FILES -> {
                                    sourcePath = "/storage/emulated/0/Download"
                                    outputName = "android_logical.tar.gz"
                                }
                                AcquisitionTargetType.PHYSICAL_DEVICE -> {
                                    sourcePath = "/dev/block/mmcblk1"
                                    outputName = "physical_evidence.img"
                                }
                                AcquisitionTargetType.FAT32_LAB -> {
                                    outputName = "test_fat32.img"
                                }
                            }
                        },
                        label = { Text(t.labelAr) },
                        modifier = Modifier.testTag("acq_type_${t.name.lowercase()}")
                    )
                }
            }

            if (targetType == AcquisitionTargetType.PHYSICAL_DEVICE) {
                Surface(
                    color = CyberAmber.copy(alpha = 0.1f),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, CyberAmber.copy(alpha = 0.4f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.padding(10.dp)
                    ) {
                        Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = CyberAmber, modifier = Modifier.size(18.dp))
                        Text(
                            text = "يتطلب قراءة /dev/block/* صلاحية Root حقيقية للنواة (بيئة NetHunter Rootless/proot لا تُتيح الوصول إلى /dev/block/*). قسم userdata في Android 10+ مشفّر بـ FBE. لا تكتب ملف الصورة على نفس الوسيط المراد نسخه.",
                            style = MaterialTheme.typography.labelSmall,
                            color = CyberAmber
                        )
                    }
                }
            }

            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                if (targetType != AcquisitionTargetType.FAT32_LAB) {
                    OutlinedTextField(
                        value = sourcePath,
                        onValueChange = { sourcePath = it },
                        label = { Text(if (targetType == AcquisitionTargetType.PHYSICAL_DEVICE) "Block Device Path (/dev/block/...)" else "Source Folder or File Path") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("termux_source_input")
                    )
                } else {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedTextField(
                            value = fat32Mb,
                            onValueChange = { fat32Mb = it.filter { ch -> ch.isDigit() } },
                            label = { Text("Size (MiB)") },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = volumeLabel,
                            onValueChange = { volumeLabel = it.take(11) },
                            label = { Text("Volume Label") },
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
                OutlinedTextField(
                    value = outputName,
                    onValueChange = { outputName = it },
                    label = { Text("Output File Name") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("termux_output_input")
                )
            }

            scriptResult.onFailure { err ->
                Surface(
                    color = CyberCrimson.copy(alpha = 0.1f),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, CyberCrimson.copy(alpha = 0.4f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = err.message ?: "مدخلات غير صالحة.",
                        style = MaterialTheme.typography.labelSmall,
                        color = CyberCrimson,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }

            scriptResult.onSuccess { script ->
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerLowest,
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    MonoValueText(
                        text = script,
                        maxLines = 40,
                        color = CyberEmerald,
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                            .padding(10.dp)
                    )
                }

                Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(
                            onClick = {
                                scope.launch {
                                    clipboard.setClipEntry(
                                        androidx.compose.ui.platform.ClipEntry(
                                            android.content.ClipData.newPlainText("NetShield Script", script)
                                        )
                                    )
                                    Toast.makeText(context, "تم نسخ السكربت — الصقه داخل Termux.", Toast.LENGTH_SHORT).show()
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("copy_termux_script_button")
                        ) {
                            Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("نسخ الأمر", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        OutlinedButton(
                            onClick = { saveScriptLauncher.launch("acquire_${targetType.name.lowercase()}.sh") },
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("save_termux_script_button")
                        ) {
                            Icon(Icons.Rounded.Save, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("حفظ .sh", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = {
                                LogicalAcquisitionEngine.shareScriptToTermuxOrChooser(context, script, "مشاركة سكربت الاستحواذ إلى Termux")
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("share_termux_script_button")
                        ) {
                            Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("مشاركة", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        OutlinedButton(
                            onClick = {
                                if (!LogicalAcquisitionEngine.openTermux(context)) {
                                    Toast.makeText(context, "تطبيق Termux غير مثبّت على هذا الجهاز.", Toast.LENGTH_SHORT).show()
                                }
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("open_termux_button")
                        ) {
                            Icon(Icons.Rounded.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("فتح Termux", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
        }
    }
}
