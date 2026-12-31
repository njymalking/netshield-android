package com.example.ui.screens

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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.InsertDriveFile
import androidx.compose.material.icons.rounded.ManageSearch
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.forensics.ZipContainerReport
import com.example.data.forensics.ZipEntryIntegrity
import com.example.data.forensics.ZipEvidenceEntry
import com.example.data.network.CheckSeverity
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald

enum class ZipEntryFilter(val labelAr: String) {
    ALL("الكل"),
    VERIFIED("مطابق"),
    ISSUES("تباين / غير مدرج")
}

fun LazyListScope.zipContainerSectionItems(
    report: ZipContainerReport?,
    activeFilter: ZipEntryFilter,
    isExtracting: Boolean,
    onSelectFilter: (ZipEntryFilter) -> Unit,
    onInspectEntry: (ZipEvidenceEntry) -> Unit
) {
    if (report == null) {
        item {
            EmptyForensicsCard(
                icon = Icons.Rounded.Archive,
                title = "لا توجد حاوية ZIP مفتوحة",
                subtitle = "اختر ملف .zip ناتج عن تبويب الاستحواذ (أو أي أرشيف ZIP) عبر زر «اختيار صورة قرص أو ملف للتحليل» بالأعلى لفحص محتوياته والتحقق من بصمات manifest.json."
            )
        }
        return
    }

    item {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            ForensicStatCard("الملفات", "${report.entries.size}", CyberCyan, Modifier.weight(1f))
            ForensicStatCard("مطابقة", "${report.verifiedCount}", CyberEmerald, Modifier.weight(1f))
            val issueCount = report.mismatchCount + report.unlistedCount + report.missingFromArchive.size
            ForensicStatCard(
                "تباين/مفقود",
                "$issueCount",
                if (issueCount > 0) CyberCrimson else CyberEmerald,
                Modifier.weight(1f)
            )
        }
    }

    item {
        ZipManifestHeaderCard(report)
    }

    if (report.missingFromArchive.isNotEmpty()) {
        item {
            Surface(
                color = CyberCrimson.copy(alpha = 0.08f),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, CyberCrimson.copy(alpha = 0.45f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Icon(Icons.Rounded.ErrorOutline, contentDescription = null, tint = CyberCrimson, modifier = Modifier.size(18.dp))
                        Text(
                            text = "ملفات مذكورة في manifest.json ومفقودة من الأرشيف:",
                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                            color = CyberCrimson
                        )
                    }
                    report.missingFromArchive.take(20).forEach { missingPath ->
                        MonoValueText(text = "• $missingPath", color = CyberCrimson)
                    }
                }
            }
        }
    }

    item {
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
        ) {
            ZipEntryFilter.entries.forEach { f ->
                FilterChip(
                    selected = activeFilter == f,
                    onClick = { onSelectFilter(f) },
                    label = { Text(f.labelAr) },
                    modifier = Modifier.testTag("zip_filter_${f.name.lowercase()}")
                )
            }
        }
    }

    val filtered = when (activeFilter) {
        ZipEntryFilter.ALL -> report.entries
        ZipEntryFilter.VERIFIED -> report.entries.filter { it.integrity == ZipEntryIntegrity.VERIFIED }
        ZipEntryFilter.ISSUES -> report.entries.filter {
            it.integrity == ZipEntryIntegrity.MISMATCH || it.integrity == ZipEntryIntegrity.UNLISTED
        }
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
        items(filtered, key = { it.rawName }) { entry ->
            ZipEntryCard(
                entry = entry,
                isExtracting = isExtracting,
                onInspectEntry = onInspectEntry
            )
        }
    }
}

@Composable
private fun ZipManifestHeaderCard(report: ZipContainerReport) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(
            1.dp,
            if (report.contentsMatchManifest) {
                CyberEmerald.copy(alpha = 0.45f)
            } else {
                CyberAmber.copy(alpha = 0.45f)
            }
        ),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Archive, contentDescription = null, tint = CyberCyan, modifier = Modifier.size(20.dp))
                    Text(
                        text = if (report.hasManifest) "بيان حاوية الأدلة (manifest.json)" else "أرشيف ZIP قياسي",
                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                        color = CyberCyan
                    )
                }
                SeverityPill(
                    text = if (report.contentsMatchManifest) "المحتوى مطابق للسجل" else if (report.manifestEncountered) "فحص غير مكتمل أو غير مطابق" else "بدون سجل مطابق",
                    severity = if (report.contentsMatchManifest) CheckSeverity.PASS else CheckSeverity.WARN
                )
            }

            report.manifestMeta?.let { meta ->
                MonoValueText(text = "Schema: ${meta.schema}", color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (meta.createdAtUtc.isNotBlank()) {
                    MonoValueText(text = "Created: ${meta.createdAtUtc}", color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                if (meta.caseCode.isNotBlank() || meta.examiner.isNotBlank()) {
                    MonoValueText(
                        text = "Case: ${meta.caseCode.ifBlank { "-" }} • Examiner: ${meta.examiner.ifBlank { "-" }}",
                        color = CyberEmerald
                    )
                }
            }

            MonoValueText(
                text = "Uncompressed Total: ${report.totalUncompressedBytes} B",
                color = MaterialTheme.colorScheme.onSurface
            )

            if (!report.hasManifest) {
                Text(
                    text = "لا يوجد سجل صالح للتحقق؛ البصمات تخص الملفات المقروءة فقط.",
                    style = MaterialTheme.typography.labelSmall,
                    color = CyberAmber
                )
            }

            val allWarnings = report.warnings + (report.manifestMeta?.warnings ?: emptyList())
            if (allWarnings.isNotEmpty()) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                allWarnings.forEach { w ->
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = CyberAmber, modifier = Modifier.size(16.dp))
                        Text(w, style = MaterialTheme.typography.labelSmall, color = CyberAmber)
                    }
                }
            }
        }
    }
}

@Composable
private fun ZipEntryCard(
    entry: ZipEvidenceEntry,
    isExtracting: Boolean,
    onInspectEntry: (ZipEvidenceEntry) -> Unit
) {
    val borderColor = when (entry.integrity) {
        ZipEntryIntegrity.VERIFIED -> CyberEmerald.copy(alpha = 0.4f)
        ZipEntryIntegrity.MISMATCH -> CyberCrimson.copy(alpha = 0.6f)
        ZipEntryIntegrity.UNLISTED -> CyberAmber.copy(alpha = 0.55f)
        ZipEntryIntegrity.NO_MANIFEST -> MaterialTheme.colorScheme.outlineVariant
    }
    val statusSeverity = when (entry.integrity) {
        ZipEntryIntegrity.VERIFIED -> CheckSeverity.PASS
        ZipEntryIntegrity.MISMATCH -> CheckSeverity.FAIL
        ZipEntryIntegrity.UNLISTED -> CheckSeverity.WARN
        ZipEntryIntegrity.NO_MANIFEST -> CheckSeverity.INFO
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
                        imageVector = when (entry.integrity) {
                            ZipEntryIntegrity.VERIFIED -> Icons.Rounded.CheckCircle
                            ZipEntryIntegrity.MISMATCH -> Icons.Rounded.ErrorOutline
                            else -> Icons.Rounded.InsertDriveFile
                        },
                        contentDescription = null,
                        tint = when (entry.integrity) {
                            ZipEntryIntegrity.VERIFIED -> CyberEmerald
                            ZipEntryIntegrity.MISMATCH -> CyberCrimson
                            ZipEntryIntegrity.UNLISTED -> CyberAmber
                            ZipEntryIntegrity.NO_MANIFEST -> CyberCyan
                        },
                        modifier = Modifier.size(20.dp)
                    )
                    MonoValueText(
                        text = entry.displayPath,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        modifier = Modifier.weight(1f)
                    )
                }
                Spacer(modifier = Modifier.width(6.dp))
                SeverityPill(text = entry.integrity.labelAr, severity = statusSeverity)
            }

            MonoValueText(
                text = "Size: ${entry.sizeBytes} B" + (entry.lastModifiedUtc?.let { " • Modified: $it" } ?: ""),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            MonoValueText(
                text = "SHA-256: ${entry.computedSha256}",
                color = if (entry.integrity == ZipEntryIntegrity.MISMATCH) CyberCrimson else CyberEmerald,
                maxLines = 2
            )
            if (entry.integrity == ZipEntryIntegrity.MISMATCH && entry.manifestSha256 != null) {
                MonoValueText(
                    text = "Expected: ${entry.manifestSha256}",
                    color = CyberAmber,
                    maxLines = 2
                )
            }

            OutlinedButton(
                onClick = { onInspectEntry(entry) },
                enabled = !isExtracting,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("inspect_zip_entry_button")
            ) {
                Icon(Icons.Rounded.ManageSearch, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("استخراج وتحليل الملف (EXIF / Entropy / Strings)", maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}
