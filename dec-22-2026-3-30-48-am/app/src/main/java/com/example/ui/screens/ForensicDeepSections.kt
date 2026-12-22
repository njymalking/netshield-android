package com.example.ui.screens

import android.content.Intent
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
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.InsertDriveFile
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.forensics.CorrelationReport
import com.example.data.forensics.CorrelationSeverity
import com.example.data.forensics.DeepFilesystemReport
import com.example.data.forensics.ForensicCorrelationEngine
import com.example.data.network.CheckSeverity
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import java.util.Locale

fun LazyListScope.deepFilesystemItems(deepReport: DeepFilesystemReport?) {
    if (deepReport == null) {
        item {
            Text(
                text = "اختر صورة قرص تحتوي على قسم FAT32 أو NTFS لعرض سجل الجذر والجدول الزمني.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        return
    }

    deepReport.warnings.forEach { w ->
        item {
            Text(text = w, style = MaterialTheme.typography.labelSmall, color = CyberAmber)
        }
    }

    deepReport.fat32Roots.forEach { fat ->
        item {
            Card(
                shape = RoundedCornerShape(14.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, CyberCyan.copy(alpha = 0.4f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "FAT32 Root Directory (Cluster #${fat.rootCluster})",
                        style = MaterialTheme.typography.titleSmall,
                        color = CyberCyan
                    )
                    MonoValueText(
                        text = "Visited: ${fat.visitedClusters} • Entries: ${fat.entries.size} • Cycle: ${if (fat.cycleDetected) "YES" else "NO"}",
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    fat.warnings.forEach { w ->
                        Text(w, style = MaterialTheme.typography.labelSmall, color = CyberAmber)
                    }
                }
            }
        }
        items(fat.entries) { entry ->
            Card(
                shape = RoundedCornerShape(12.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.padding(12.dp)
                ) {
                    Icon(
                        imageVector = if (entry.isDirectory) Icons.Rounded.Folder else Icons.Rounded.InsertDriveFile,
                        contentDescription = null,
                        tint = if (entry.isDirectory) CyberAmber else CyberCyan,
                        modifier = Modifier.size(20.dp)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        MonoValueText(text = entry.shortName, color = MaterialTheme.colorScheme.onSurface)
                        MonoValueText(
                            text = "Attrs:${entry.attributes} • Clus:${entry.firstCluster} • ${entry.sizeBytes}B • @0x${entry.byteOffset.toString(16).uppercase(Locale.US)}",
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }

    deepReport.ntfsStreams.forEach { stream ->
        item {
            Card(
                shape = RoundedCornerShape(14.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, CyberEmerald.copy(alpha = 0.4f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "NTFS MFT Stream & Metadata Timeline",
                        style = MaterialTheme.typography.titleSmall,
                        color = CyberEmerald
                    )
                    MonoValueText(
                        text = "Record:${stream.recordSize}B • Scanned:${stream.scannedRecords} • Valid:${stream.validRecords} • Runs:${stream.mftDataRunsCount}",
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    stream.warnings.forEach { w ->
                        Text(w, style = MaterialTheme.typography.labelSmall, color = CyberAmber)
                    }
                }
            }
        }
        items(stream.timeline.take(100)) { t ->
            Card(
                shape = RoundedCornerShape(12.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, if (t.timestampDisagreement) CyberAmber.copy(alpha = 0.6f) else MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.weight(1f)) {
                            Icon(Icons.Rounded.Schedule, contentDescription = null, tint = if (t.timestampDisagreement) CyberAmber else CyberCyan, modifier = Modifier.size(16.dp))
                            MonoValueText(text = "${t.fileName} (#${t.mftRecordNumber})", color = MaterialTheme.colorScheme.onSurface)
                        }
                        SeverityPill(
                            text = if (t.timestampDisagreement) "اختلاف زمني" else if (t.inUse) "نشط" else "محذوف/غير مستخدم",
                            severity = if (t.timestampDisagreement) CheckSeverity.WARN else if (t.inUse) CheckSeverity.PASS else CheckSeverity.INFO
                        )
                    }
                    t.siModifiedUtc?.let { MonoValueText(text = "\$SI Mod: $it", color = CyberEmerald) }
                    t.fnModifiedUtc?.let { MonoValueText(text = "\$FN Mod: $it", color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    if (t.timestampDisagreement) {
                        Text(t.note, style = MaterialTheme.typography.labelSmall, color = CyberAmber)
                    }
                }
            }
        }
    }

    if (deepReport.fat32Roots.isEmpty() && deepReport.ntfsStreams.isEmpty()) {
        item {
            Text(
                text = "لا توجد أقسام FAT32 أو NTFS قابلة للتحليل العميق في هذه الصورة.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

fun LazyListScope.correlationSectionItems(
    report: CorrelationReport?,
    onRunCorrelation: () -> Unit
) {
    item {
        val context = LocalContext.current
        Card(
            shape = RoundedCornerShape(16.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "محرك الربط الجنائي (المراحل 11–12)",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
                    color = CyberCyan
                )
                Text(
                    text = "يربط تلقائياً بين سلامة الأدلة وسلسلة الحيازة وهندسة الأقسام والاختلافات الزمنية في NTFS والثغرات المفتوحة. المخرجات ملاحظات استدلالية للمراجعة وليست إثباتاً نهائياً.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = onRunCorrelation,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("run_correlation_button")
                    ) {
                        Icon(Icons.Rounded.Hub, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("تشغيل الربط")
                    }
                    OutlinedButton(
                        onClick = {
                            if (report != null) {
                                val json = ForensicCorrelationEngine.toJson(report)
                                val intent = Intent(Intent.ACTION_SEND).apply {
                                    type = "application/json"
                                    putExtra(Intent.EXTRA_SUBJECT, "NetShield Correlation Report")
                                    putExtra(Intent.EXTRA_TEXT, json)
                                }
                                runCatching { context.startActivity(Intent.createChooser(intent, "مشاركة تقرير الربط")) }
                            }
                        },
                        enabled = report != null,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("export_correlation_button")
                    ) {
                        Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("تصدير JSON")
                    }
                }
                report?.let { r ->
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        ForensicStatCard("حرج", "${r.criticalCount}", CyberCrimson, Modifier.weight(1f))
                        ForensicStatCard("عالي", "${r.highCount}", CyberAmber, Modifier.weight(1f))
                        ForensicStatCard("متوسط", "${r.mediumCount}", CyberCyan, Modifier.weight(1f))
                    }
                }
            }
        }
    }

    if (report == null) return
    if (report.alerts.isEmpty()) {
        item {
            EmptyForensicsCard(
                icon = Icons.Rounded.Hub,
                title = "لم تُرصد تعارضات أو مؤشرات ارتباط",
                subtitle = "الأدلة وسلسلة الحيازة والتحليلات الحالية تبدو متسقة."
            )
        }
    } else {
        items(report.alerts, key = { it.id }) { alert ->
            val sev = when (alert.severity) {
                CorrelationSeverity.CRITICAL -> CheckSeverity.FAIL
                CorrelationSeverity.HIGH -> CheckSeverity.WARN
                CorrelationSeverity.MEDIUM -> CheckSeverity.INFO
                CorrelationSeverity.INFO -> CheckSeverity.PASS
            }
            Card(
                shape = RoundedCornerShape(14.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, if (alert.severity == CorrelationSeverity.CRITICAL) CyberCrimson.copy(alpha = 0.55f) else MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.weight(1f)) {
                            Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = if (alert.severity == CorrelationSeverity.CRITICAL) CyberCrimson else CyberAmber, modifier = Modifier.size(18.dp))
                            Text(alert.title, style = MaterialTheme.typography.titleSmall)
                        }
                        SeverityPill(text = alert.severity.labelAr, severity = sev)
                    }
                    MonoValueText(text = alert.sourceModules, color = CyberCyan)
                    Text(alert.detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Text("التوصية: ${alert.recommendation}", style = MaterialTheme.typography.labelSmall, color = CyberEmerald)
                }
            }
        }
    }
}

@Composable
fun VaultLockSettingCard(
    lockEnabled: Boolean,
    isDeviceSecure: Boolean,
    onToggleLock: (Boolean) -> Unit,
    modifier: Modifier = Modifier
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = modifier.fillMaxWidth()
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.weight(1f)) {
                Icon(Icons.Rounded.Lock, contentDescription = null, tint = if (lockEnabled) CyberEmerald else CyberCyan)
                Column {
                    Text("قفل التطبيق بالبصمة / رمز الهاتف", style = MaterialTheme.typography.titleSmall)
                    Text(
                        text = if (isDeviceSecure) "يحمي القضايا والأدلة وسلسلة الحيازة بقفل النظام عند فتح التطبيق."
                        else "فعّل قفل الشاشة في إعدادات النظام أولاً لتفعيل قفل الخزنة.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            Switch(
                checked = lockEnabled,
                onCheckedChange = onToggleLock,
                enabled = isDeviceSecure,
                modifier = Modifier.testTag("vault_lock_switch")
            )
        }
    }
}
