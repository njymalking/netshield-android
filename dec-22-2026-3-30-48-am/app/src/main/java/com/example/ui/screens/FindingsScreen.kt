package com.example.ui.screens

import android.content.Context
import android.content.Intent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BookmarkAdd
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.example.data.local.FindingEntity
import com.example.data.network.CheckSeverity
import com.example.data.recon.PriorityScoring
import com.example.data.recon.ThreatIntelResult
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.state.ThreatIntelUiState
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberAmberDim
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCrimsonDim
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberCyanDim
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.CyberEmeraldDim
import java.util.Locale

private enum class FindingsTab(val labelAr: String) {
    FINDINGS("الثغرات"),
    INTEL("استخبارات CVE")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FindingsScreen(
    findings: List<FindingEntity>,
    intelState: ThreatIntelUiState,
    onUpdateStatus: (String, String) -> Unit,
    onDeleteFinding: (String) -> Unit,
    onBuildHtmlReport: () -> String,
    onBuildSarifReport: () -> String,
    onCveInputChange: (String) -> Unit,
    onLookupCve: () -> Unit,
    onSaveIntelFinding: (ThreatIntelResult) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var activeTab by rememberSaveable { mutableStateOf(FindingsTab.FINDINGS) }
    var tierFilter by remember { mutableStateOf<String?>(null) }
    var selectedFinding by remember { mutableStateOf<FindingEntity?>(null) }

    val filtered = remember(findings, tierFilter) {
        if (tierFilter == null) findings
        else findings.filter { it.priorityTier == tierFilter }
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Text(
                text = "إدارة الثغرات والاستخبارات",
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onBackground
            )
        }

        item {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                FindingsTab.entries.forEach { tab ->
                    FilterChip(
                        selected = activeTab == tab,
                        onClick = { activeTab = tab },
                        label = {
                            Text(
                                if (tab == FindingsTab.FINDINGS) "${tab.labelAr} (${findings.size})"
                                else tab.labelAr
                            )
                        },
                        leadingIcon = {
                            Icon(
                                imageVector = if (tab == FindingsTab.FINDINGS) Icons.Rounded.BugReport else Icons.Rounded.Shield,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                        },
                        modifier = Modifier.testTag("findings_tab_${tab.name.lowercase()}")
                    )
                }
            }
        }

        if (activeTab == FindingsTab.FINDINGS) {
            // Priority summary + export actions
            item {
                PrioritySummaryBar(
                    findings = findings,
                    activeTier = tierFilter,
                    onSelectTier = { tierFilter = if (tierFilter == it) null else it }
                )
            }

            if (findings.isNotEmpty()) {
                item {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        OutlinedButton(
                            onClick = {
                                shareTextReport(
                                    context = context,
                                    subject = "تقرير درع الشبكة HTML",
                                    body = onBuildHtmlReport(),
                                    mime = "text/html"
                                )
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("export_html_button")
                        ) {
                            Icon(Icons.Rounded.Description, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("تصدير HTML", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        OutlinedButton(
                            onClick = {
                                shareTextReport(
                                    context = context,
                                    subject = "ReconLab SARIF 2.1.0",
                                    body = onBuildSarifReport(),
                                    mime = "text/plain"
                                )
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("export_sarif_button")
                        ) {
                            Icon(Icons.Rounded.Code, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("SARIF 2.1.0", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }

            if (filtered.isEmpty()) {
                item {
                    Card(
                        shape = RoundedCornerShape(18.dp),
                        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.padding(20.dp)
                        ) {
                            Text(
                                text = "لا توجد ثغرات مطابقة حالياً",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "شغّل فحص ترويسات HTTP أو المنافذ أو البانر من تبويب الفاحص، أو ابحث عن CVE في تبويب استخبارات CVE لإضافتها هنا مع حساب الأولوية (P1–P4).",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            } else {
                items(filtered, key = { it.id }) { finding ->
                    FindingCard(
                        finding = finding,
                        onClick = { selectedFinding = finding }
                    )
                }
            }
        } else {
            item {
                ThreatIntelLookupCard(
                    state = intelState,
                    onCveChange = onCveInputChange,
                    onLookup = onLookupCve,
                    onSave = onSaveIntelFinding
                )
            }
        }

        item { Spacer(modifier = Modifier.height(12.dp)) }
    }

    selectedFinding?.let { f ->
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { selectedFinding = null },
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
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    PriorityTierBadge(tier = f.priorityTier)
                    Text(
                        text = f.title,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f)
                    )
                }
                MonoValueText(
                    text = "${f.host}${f.port?.let { ":$it" } ?: ""} • ${f.source} • Score ${String.format(Locale.US, "%.1f", f.priorityScore)}",
                    color = CyberCyan
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SeverityPill(
                        text = PriorityScoring.severityLabelAr(f.severity),
                        severity = severityToCheck(f.severity)
                    )
                    SeverityPill(
                        text = PriorityScoring.statusLabelAr(f.status),
                        severity = if (f.status == "remediated" || f.status == "retest_passed") CheckSeverity.PASS else CheckSeverity.WARN
                    )
                    if (f.kev) {
                        SeverityPill(text = "KEV", severity = CheckSeverity.FAIL)
                    }
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                if (f.description.isNotBlank()) {
                    Text(f.description, style = MaterialTheme.typography.bodyMedium)
                }
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        Text("التوصية والمعالجة", style = MaterialTheme.typography.labelLarge, color = CyberEmerald)
                        Text(f.remediation, style = MaterialTheme.typography.bodySmall)
                    }
                }
                if (f.evidenceSha256.isNotBlank()) {
                    Text("بصمة الدليل (SHA-256):", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    MonoValueText(text = f.evidenceSha256, maxLines = 2, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                ) {
                    FilterChip(
                        selected = f.status == "open",
                        onClick = {
                            onUpdateStatus(f.id, "open")
                            selectedFinding = f.copy(status = "open")
                        },
                        label = { Text("مفتوحة") }
                    )
                    FilterChip(
                        selected = f.status == "retest_passed",
                        onClick = {
                            onUpdateStatus(f.id, "retest_passed")
                            selectedFinding = f.copy(status = "retest_passed")
                        },
                        label = { Text("اجتاز إعادة الفحص") }
                    )
                    FilterChip(
                        selected = f.status == "remediated",
                        onClick = {
                            onUpdateStatus(f.id, "remediated")
                            selectedFinding = f.copy(status = "remediated")
                        },
                        label = { Text("تمت المعالجة") }
                    )
                }
                OutlinedButton(
                    onClick = {
                        onDeleteFinding(f.id)
                        selectedFinding = null
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Icon(Icons.Rounded.Delete, contentDescription = null, tint = CyberCrimson, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("حذف الثغرة", color = CyberCrimson)
                }
            }
        }
    }
}

@Composable
private fun PrioritySummaryBar(
    findings: List<FindingEntity>,
    activeTier: String?,
    onSelectTier: (String) -> Unit
) {
    Row(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        listOf("P1", "P2", "P3", "P4").forEach { tier ->
            val count = findings.count { it.priorityTier == tier }
            val (bg, fg) = tierColors(tier)
            val selected = activeTier == tier
            Surface(
                color = if (selected) fg.copy(alpha = 0.25f) else bg,
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(if (selected) 1.5.dp else 1.dp, fg.copy(alpha = if (selected) 0.9f else 0.35f)),
                modifier = Modifier
                    .weight(1f)
                    .clickable { onSelectTier(tier) }
                    .testTag("tier_filter_${tier.lowercase()}")
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    modifier = Modifier.padding(vertical = 10.dp)
                ) {
                    Text(tier, style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold), color = fg)
                    Text("$count", style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold), color = MaterialTheme.colorScheme.onSurface)
                }
            }
        }
    }
}

@Composable
private fun FindingCard(
    finding: FindingEntity,
    onClick: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .testTag("finding_card")
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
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
                    PriorityTierBadge(tier = finding.priorityTier)
                    Text(
                        text = finding.title,
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                SeverityPill(
                    text = PriorityScoring.statusLabelAr(finding.status),
                    severity = if (finding.status == "remediated" || finding.status == "retest_passed") CheckSeverity.PASS else CheckSeverity.WARN
                )
            }
            MonoValueText(
                text = "${finding.host}${finding.port?.let { ":$it" } ?: ""} • ${finding.source} • CVSS ${finding.cvss?.let { String.format(Locale.US, "%.1f", it) } ?: "—"}",
                color = MaterialTheme.colorScheme.secondary
            )
            Text(
                text = finding.description,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

@Composable
private fun ThreatIntelLookupCard(
    state: ThreatIntelUiState,
    onCveChange: (String) -> Unit,
    onLookup: () -> Unit,
    onSave: (ThreatIntelResult) -> Unit
) {
    val keyboard = LocalSoftwareKeyboardController.current

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(
            shape = RoundedCornerShape(20.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(
                    text = "استعلام مباشر عن CVE (NVD + EPSS + CISA KEV)",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                    OutlinedTextField(
                        value = state.cveInput,
                        onValueChange = onCveChange,
                        label = { Text("معرّف CVE") },
                        placeholder = { Text("CVE-2024-3094") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                        keyboardActions = KeyboardActions(onSearch = {
                            keyboard?.hide()
                            onLookup()
                        }),
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("cve_lookup_input")
                    )
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState())
                ) {
                    listOf("CVE-2024-3094", "CVE-2021-44228", "CVE-2023-44487").forEach { sample ->
                        AssistChip(
                            onClick = { onCveChange(sample) },
                            label = { MonoValueText(text = sample) }
                        )
                    }
                }
                Button(
                    onClick = {
                        keyboard?.hide()
                        onLookup()
                    },
                    enabled = !state.isLoading,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("cve_lookup_button")
                ) {
                    Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(if (state.isLoading) "جاري الاستعلام…" else "فحص الثغرة")
                }
                if (state.isLoading) {
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                }
                state.error?.let { err ->
                    Surface(
                        color = MaterialTheme.colorScheme.errorContainer,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.padding(10.dp)
                        ) {
                            Icon(Icons.Rounded.ErrorOutline, contentDescription = null, tint = CyberCrimson)
                            Text(err, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onErrorContainer)
                        }
                    }
                }
            }
        }

        state.result?.let { res ->
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            PriorityTierBadge(tier = res.priorityTier)
                            MonoValueText(text = res.cveId, color = CyberCyan)
                        }
                        if (res.isKev) {
                            SeverityPill(text = "CISA KEV", severity = CheckSeverity.FAIL)
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        SeverityPill(
                            text = "CVSS ${res.cvssScore?.let { String.format(Locale.US, "%.1f", it) } ?: "—"}",
                            severity = severityToCheck(res.severity)
                        )
                        SeverityPill(
                            text = "EPSS ${res.epssScore?.let { String.format(Locale.US, "%.1f%%", it * 100) } ?: "—"}",
                            severity = CheckSeverity.INFO
                        )
                        SeverityPill(
                            text = "Score ${String.format(Locale.US, "%.1f", res.priorityScore)}",
                            severity = CheckSeverity.INFO
                        )
                    }

                    if (!res.cvssVector.isNullOrBlank()) {
                        MonoValueText(text = res.cvssVector, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)
                    }
                    Text(res.description, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)

                    res.kevAction?.let { action ->
                        Surface(
                            color = CyberCrimsonDim.copy(alpha = 0.7f),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = "إجراء CISA KEV المطلوب (${res.kevDueDate ?: "—"}): $action",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.padding(10.dp)
                            )
                        }
                    }

                    Button(
                        onClick = { onSave(res) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("save_intel_finding_button")
                    ) {
                        Icon(Icons.Rounded.BookmarkAdd, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("حفظ في سجل الثغرات")
                    }

                    state.savedConfirmation?.let { msg ->
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Icon(Icons.Rounded.Verified, contentDescription = null, tint = CyberEmerald, modifier = Modifier.size(18.dp))
                            Text(msg, style = MaterialTheme.typography.bodySmall, color = CyberEmerald)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PriorityTierBadge(tier: String) {
    val (bg, fg) = tierColors(tier)
    Surface(
        color = bg,
        shape = RoundedCornerShape(8.dp),
        border = BorderStroke(1.dp, fg.copy(alpha = 0.5f))
    ) {
        Text(
            text = tier,
            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
            color = fg,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp)
        )
    }
}

private fun tierColors(tier: String): Pair<Color, Color> = when (tier) {
    "P1" -> CyberCrimsonDim to CyberCrimson
    "P2" -> CyberAmberDim to CyberAmber
    "P3" -> CyberCyanDim to CyberCyan
    else -> CyberEmeraldDim to CyberEmerald
}

private fun severityToCheck(sev: String): CheckSeverity = when (sev.lowercase()) {
    "critical" -> CheckSeverity.FAIL
    "high", "medium" -> CheckSeverity.WARN
    "low" -> CheckSeverity.INFO
    else -> CheckSeverity.PASS
}

private fun shareTextReport(context: Context, subject: String, body: String, mime: String) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = mime
        putExtra(Intent.EXTRA_SUBJECT, subject)
        putExtra(Intent.EXTRA_TEXT, body)
    }
    context.startActivity(Intent.createChooser(intent, "تصدير التقرير"))
}
