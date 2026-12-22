package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.InsertDriveFile
import androidx.compose.material.icons.rounded.ManageSearch
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.forensics.ExFatForensicEntry
import com.example.data.forensics.ExFatForensicReport
import com.example.data.forensics.NtfsRecoverableEntry
import com.example.data.forensics.NtfsRecoveryReport
import com.example.data.network.CheckSeverity
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald

fun LazyListScope.exFatForensicItems(
    report: ExFatForensicReport?,
    activeFilter: Fat32EntryFilter,
    isExtracting: Boolean,
    onInspectEntry: (ExFatForensicEntry) -> Unit
) {
    if (report == null || report.volumes.isEmpty()) return

    item {
        Text(
            text = "ملفات exFAT (فلاشات USB / SDXC الحديثة)",
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = CyberCyan
        )
    }

    item {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            ForensicStatCard("نشطة", "${report.totalActive}", CyberEmerald, Modifier.weight(1f))
            ForensicStatCard("محذوفة", "${report.totalDeleted}", CyberCrimson, Modifier.weight(1f))
            ForensicStatCard("شذوذ زمني", "${report.totalAnomalies}", CyberAmber, Modifier.weight(1f))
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
                text = "لا توجد ملفات exFAT مطابقة للفلتر المحدد.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    } else {
        items(filtered, key = { it.id }) { entry ->
            ExFatEntryCard(entry = entry, isExtracting = isExtracting, onInspectEntry = onInspectEntry)
        }
    }
}

@Composable
private fun ExFatEntryCard(
    entry: ExFatForensicEntry,
    isExtracting: Boolean,
    onInspectEntry: (ExFatForensicEntry) -> Unit
) {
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
                    MonoValueText(
                        text = entry.displayName,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(modifier = Modifier.width(6.dp))
                SeverityPill(
                    text = when {
                        entry.isDeleted -> "محذوف (0x05)"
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
                text = "exFAT • ${entry.sizeBytes} B • Cluster #${entry.firstCluster} • ${if (entry.noFatChain) "Contiguous" else "FAT Chain"} • Attr:${entry.attributes}",
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            entry.createdUtc?.let { MonoValueText(text = "Created:  $it", color = MaterialTheme.colorScheme.onSurfaceVariant) }
            entry.modifiedUtc?.let { MonoValueText(text = "Modified: $it", color = if (entry.timestampAnomaly) CyberAmber else CyberEmerald) }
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
                        .testTag("extract_exfat_button")
                ) {
                    Icon(Icons.Rounded.ManageSearch, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(if (entry.isDeleted) "محاولة استرداد وتحليل" else "استخراج وتحليل الملف", maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}

fun LazyListScope.ntfsRecoveryItems(
    report: NtfsRecoveryReport?,
    activeFilter: Fat32EntryFilter,
    isExtracting: Boolean,
    onInspectEntry: (NtfsRecoverableEntry) -> Unit
) {
    if (report == null || report.volumes.isEmpty()) return

    item {
        Text(
            text = "استرداد ملفات NTFS (MFT Resident / Data Runs)",
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = CyberCyan
        )
    }

    item {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            ForensicStatCard("نشطة", "${report.totalActive}", CyberEmerald, Modifier.weight(1f))
            ForensicStatCard("محذوفة", "${report.totalDeleted}", CyberCrimson, Modifier.weight(1f))
            ForensicStatCard("تباين \$SI/\$FN", "${report.totalAnomalies}", CyberAmber, Modifier.weight(1f))
        }
    }

    val allEntries = report.volumes.flatMap { it.entries }
    val filtered = when (activeFilter) {
        Fat32EntryFilter.ALL -> allEntries
        Fat32EntryFilter.ACTIVE -> allEntries.filter { !it.isDeleted }
        Fat32EntryFilter.DELETED -> allEntries.filter { it.isDeleted }
        Fat32EntryFilter.ANOMALIES -> allEntries.filter { it.timestampDisagreement }
    }

    if (filtered.isEmpty()) {
        item {
            Text(
                text = "لا توجد ملفات NTFS مطابقة للفلتر المحدد.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    } else {
        items(filtered, key = { it.id }) { entry ->
            NtfsRecoverableCard(entry = entry, isExtracting = isExtracting, onInspectEntry = onInspectEntry)
        }
    }
}

@Composable
private fun NtfsRecoverableCard(
    entry: NtfsRecoverableEntry,
    isExtracting: Boolean,
    onInspectEntry: (NtfsRecoverableEntry) -> Unit
) {
    val borderColor = when {
        entry.isDeleted -> CyberCrimson.copy(alpha = 0.5f)
        entry.timestampDisagreement -> CyberAmber.copy(alpha = 0.55f)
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
                    MonoValueText(
                        text = entry.fileName,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(modifier = Modifier.width(6.dp))
                SeverityPill(
                    text = when {
                        entry.isDeleted -> "محذوف MFT"
                        entry.timestampDisagreement -> "تباين \$SI/\$FN"
                        entry.isDirectory -> "مجلد"
                        else -> "نشط"
                    },
                    severity = when {
                        entry.isDeleted -> CheckSeverity.FAIL
                        entry.timestampDisagreement -> CheckSeverity.WARN
                        entry.isDirectory -> CheckSeverity.INFO
                        else -> CheckSeverity.PASS
                    }
                )
            }
            MonoValueText(
                text = "NTFS MFT #${entry.mftRecordNumber} • ${entry.sizeBytes} B • ${if (entry.isResident) "Resident (كامل)" else "Non-Resident (${entry.dataRuns.size} runs)"}",
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            entry.siModifiedUtc?.let { MonoValueText(text = "\$SI Mod: $it", color = if (entry.timestampDisagreement) CyberAmber else CyberEmerald) }
            entry.fnModifiedUtc?.let { MonoValueText(text = "\$FN Mod: $it", color = MaterialTheme.colorScheme.onSurfaceVariant) }
            if (!entry.isDirectory) {
                OutlinedButton(
                    onClick = { onInspectEntry(entry) },
                    enabled = !isExtracting,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("extract_ntfs_button")
                ) {
                    Icon(Icons.Rounded.ManageSearch, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(if (entry.isDeleted) "محاولة استرداد وتحليل" else "استخراج وتحليل الملف", maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}
