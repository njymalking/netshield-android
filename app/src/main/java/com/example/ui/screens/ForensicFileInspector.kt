package com.example.ui.screens

import android.net.Uri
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.InsertDriveFile
import androidx.compose.material.icons.rounded.ManageSearch
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.forensics.ExtractedFileAnalysis
import com.example.data.forensics.Fat32ForensicEntry
import com.example.data.forensics.Fat32ForensicReport
import com.example.data.network.CheckSeverity
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import java.util.Locale

enum class Fat32EntryFilter(val labelAr: String) {
    ALL("الكل"),
    ACTIVE("نشطة"),
    DELETED("محذوفة (0xE5)"),
    ANOMALIES("شذوذ زمني")
}

fun LazyListScope.fat32ForensicItems(
    report: Fat32ForensicReport?,
    activeFilter: Fat32EntryFilter,
    isExtracting: Boolean,
    onSelectFilter: (Fat32EntryFilter) -> Unit,
    onInspectEntry: (Fat32ForensicEntry) -> Unit
) {
    if (report == null || report.volumes.isEmpty()) return

    item {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            ForensicStatCard("نشطة", "${report.totalActive}", CyberEmerald, Modifier.weight(1f))
            ForensicStatCard("محذوفة", "${report.totalDeleted}", CyberCrimson, Modifier.weight(1f))
            ForensicStatCard("شذوذ زمني", "${report.totalAnomalies}", CyberAmber, Modifier.weight(1f))
        }
    }

    item {
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
        ) {
            Fat32EntryFilter.entries.forEach { f ->
                FilterChip(
                    selected = activeFilter == f,
                    onClick = { onSelectFilter(f) },
                    label = { Text(f.labelAr) },
                    modifier = Modifier.testTag("fat32_filter_${f.name.lowercase()}")
                )
            }
        }
    }

    val allEntries = report.volumes.flatMap { it.entries }
    val filtered = when (activeFilter) {
        Fat32EntryFilter.ALL -> allEntries
        Fat32EntryFilter.ACTIVE -> allEntries.filter { !it.isDeleted }
        Fat32EntryFilter.DELETED -> allEntries.filter { it.isDeleted }
        Fat32EntryFilter.ANOMALIES -> allEntries.filter { it.timestampAnomaly }
    }

    if (filtered.isEmpty()) {
        item {
            Text(
                text = "لا توجد ملفات مطابقة للفلتر المحدد.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    } else {
        items(filtered, key = { it.id }) { entry ->
            val borderColor = when {
                entry.isDeleted -> CyberCrimson.copy(alpha = 0.5f)
                entry.timestampAnomaly -> CyberAmber.copy(alpha = 0.55f)
                else -> MaterialTheme.colorScheme.outlineVariant
            }
            Card(
                shape = RoundedCornerShape(14.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, borderColor),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(
                                imageVector = when {
                                    entry.isDeleted -> Icons.Rounded.DeleteForever
                                    entry.isDirectory -> Icons.Rounded.Folder
                                    else -> Icons.Rounded.InsertDriveFile
                                },
                                contentDescription = null,
                                tint = when {
                                    entry.isDeleted -> CyberCrimson
                                    entry.isDirectory -> CyberAmber
                                    else -> CyberCyan
                                },
                                modifier = Modifier.size(20.dp)
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                MonoValueText(text = entry.displayName, color = MaterialTheme.colorScheme.onSurface)
                                if (entry.displayName.substringAfterLast('/') != entry.shortName) {
                                    MonoValueText(text = "8.3: ${entry.shortName}", color = MaterialTheme.colorScheme.onSurfaceVariant)
                                }
                            }
                        }
                        Spacer(modifier = Modifier.width(6.dp))
                        SeverityPill(
                            text = when {
                                entry.isDeleted -> "محذوف"
                                entry.timestampAnomaly -> "شذوذ زمني"
                                entry.isDirectory -> "مجلد"
                                else -> "نشط"
                            },
                            severity = when {
                                entry.isDeleted -> CheckSeverity.FAIL
                                entry.timestampAnomaly -> CheckSeverity.WARN
                                entry.isDirectory -> CheckSeverity.INFO
                                else -> CheckSeverity.PASS
                            }
                        )
                    }

                    MonoValueText(
                        text = "${entry.sizeBytes} B • Cluster #${entry.firstCluster} • Attr:${entry.attributes} • @0x${entry.entryByteOffset.toString(16).uppercase(Locale.US)}",
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    entry.createdUtc?.let { MonoValueText(text = "Created:  $it", color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    entry.modifiedUtc?.let { MonoValueText(text = "Modified: $it", color = if (entry.timestampAnomaly) CyberAmber else CyberEmerald) }
                    entry.accessedDateUtc?.let { MonoValueText(text = "Accessed: $it", color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    entry.anomalyNote?.let { note ->
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = CyberAmber, modifier = Modifier.size(16.dp))
                            Text(note, style = MaterialTheme.typography.labelSmall, color = CyberAmber)
                        }
                    }

                    if (!entry.isDirectory) {
                        OutlinedButton(
                            onClick = { onInspectEntry(entry) },
                            enabled = !isExtracting,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("extract_fat32_button")
                        ) {
                            Icon(Icons.Rounded.ManageSearch, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(if (entry.isDeleted) "محاولة استرداد وتحليل" else "استخراج وتحليل الملف", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun ExtractedFileAnalysisDialog(
    analysis: ExtractedFileAnalysis,
    onExport: (Uri) -> Unit,
    onDismiss: () -> Unit
) {
    val saveLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*")
    ) { uri ->
        if (uri != null) onExport(uri)
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = if (analysis.isDeletedOrCarved) "تحليل ملف مسترد / منحوت" else "التحليل الجنائي للملف",
                    style = MaterialTheme.typography.titleLarge.copy(fontWeight = FontWeight.Bold)
                )
                MonoValueText(text = analysis.fileName, color = CyberCyan)
            }
        },
        text = {
            Column(
                modifier = Modifier
                    .heightIn(max = 430.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Surface(
                    color = (if (analysis.isDeletedOrCarved) CyberAmber else CyberEmerald).copy(alpha = 0.1f),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, (if (analysis.isDeletedOrCarved) CyberAmber else CyberEmerald).copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = analysis.recoveryNote,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (analysis.isDeletedOrCarved) CyberAmber else CyberEmerald,
                        modifier = Modifier.padding(8.dp)
                    )
                }

                MonoValueText(text = "Source: ${analysis.sourceLabel} • Size: ${analysis.sizeBytes} B")
                MonoValueText(text = "Magic: ${analysis.detectedMagic}", color = if (analysis.extensionMismatch) CyberCrimson else CyberEmerald)

                analysis.mismatchNote?.let { note ->
                    Surface(
                        color = CyberCrimson.copy(alpha = 0.1f),
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, CyberCrimson.copy(alpha = 0.45f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(note, style = MaterialTheme.typography.labelSmall, color = CyberCrimson, modifier = Modifier.padding(8.dp))
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Text("البصمات الرقمية", style = MaterialTheme.typography.labelMedium, color = CyberCyan)
                MonoValueText(text = "SHA-256: ${analysis.sha256}", color = CyberEmerald, maxLines = 3)
                MonoValueText(text = "MD5:     ${analysis.md5}", color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Text("تحليل الإنتروبيا (Entropy)", style = MaterialTheme.typography.labelMedium, color = CyberCyan)
                val normEntropy = (analysis.entropy / 8.0).toFloat().coerceIn(0f, 1f)
                LinearProgressIndicator(
                    progress = { normEntropy },
                    color = if (analysis.entropy >= 7.5) CyberAmber else CyberEmerald,
                    modifier = Modifier.fillMaxWidth()
                )
                MonoValueText(
                    text = "%.2f / 8.00 bits/byte — %s".format(Locale.US, analysis.entropy, analysis.entropyAssessment),
                    color = if (analysis.entropy >= 7.5) CyberAmber else MaterialTheme.colorScheme.onSurfaceVariant
                )

                if (analysis.createdUtc != null || analysis.modifiedUtc != null || analysis.accessedDateUtc != null) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Text("البيانات الزمنية (MAC Metadata)", style = MaterialTheme.typography.labelMedium, color = CyberCyan)
                    analysis.createdUtc?.let { MonoValueText(text = "Created:  $it") }
                    analysis.modifiedUtc?.let { MonoValueText(text = "Modified: $it") }
                    analysis.accessedDateUtc?.let { MonoValueText(text = "Accessed: $it") }
                }

                if (analysis.exifMetadata.isNotEmpty()) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Text("بيانات EXIF (JPEG)", style = MaterialTheme.typography.labelMedium, color = CyberCyan)
                    analysis.exifMetadata.forEach { (k, v) ->
                        MonoValueText(text = "$k: $v", color = CyberEmerald)
                    }
                }

                analysis.textPreview?.let { preview ->
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Text("معاينة المحتوى النصي", style = MaterialTheme.typography.labelMedium, color = CyberCyan)
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLowest,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        MonoValueText(text = preview, maxLines = 18, modifier = Modifier.padding(8.dp))
                    }
                }

                if (analysis.stringsPreview.isNotEmpty()) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Text("السلاسل النصية المستخرجة (Strings)", style = MaterialTheme.typography.labelMedium, color = CyberCyan)
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerLowest,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        MonoValueText(
                            text = analysis.stringsPreview.take(15).joinToString("\n"),
                            maxLines = 15,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(8.dp)
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { saveLauncher.launch(analysis.fileName.ifBlank { "extracted.bin" }) },
                enabled = analysis.bytes.isNotEmpty(),
                modifier = Modifier.testTag("save_extracted_file_button")
            ) {
                Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("حفظ الملف")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("إغلاق")
            }
        }
    )
}
