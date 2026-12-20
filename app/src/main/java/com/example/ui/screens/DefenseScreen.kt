package com.example.ui.screens

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.MonitorHeart
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.example.data.defense.AppRiskLevel
import com.example.data.defense.AuditedApp
import com.example.data.defense.DeviceIntegrityReport
import com.example.data.defense.IntegrityIndicator
import com.example.data.defense.WifiAuditReport
import com.example.data.network.CheckSeverity
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import com.example.vpn.FirewallUiState
import com.example.vpn.NetShieldVpnService
import com.example.vpn.ParsedPacket
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class DefenseTab(val labelAr: String) {
    INTRUSION("كشف الاختراقات"),
    WIFI("أمان Wi-Fi"),
    APPS("فحص التطبيقات"),
    FIREWALL("الجدار والحزم")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DefenseScreen(
    integrityReport: DeviceIntegrityReport,
    auditedApps: List<AuditedApp>,
    isAuditingApps: Boolean,
    wifiReport: WifiAuditReport?,
    isScanningWifi: Boolean,
    wifiFindingsSaved: Int,
    firewallState: FirewallUiState,
    onRunIntegrityScan: () -> Unit,
    onRunAppAudit: () -> Unit,
    onRunWifiAudit: () -> Unit,
    onSaveWifiFindings: () -> Unit,
    onAddBlockedDomain: (String) -> Boolean,
    onRemoveBlockedDomain: (String) -> Unit,
    onAddBlockedIp: (String) -> Boolean,
    onRemoveBlockedIp: (String) -> Unit,
    onClearPacketLogs: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var activeTab by rememberSaveable { mutableStateOf(DefenseTab.INTRUSION) }
    var selectedApp by remember { mutableStateOf<AuditedApp?>(null) }
    var selectedPacket by remember { mutableStateOf<ParsedPacket?>(null) }
    var showOnlyFlaggedApps by rememberSaveable { mutableStateOf(false) }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnService(context)
        }
    }

    LaunchedEffect(activeTab) {
        if (activeTab == DefenseTab.APPS && auditedApps.isEmpty() && !isAuditingApps) {
            onRunAppAudit()
        }
    }

    Column(modifier = modifier.fillMaxSize()) {
        Text(
            text = "الدفاع النشط واكتشاف التهديدات",
            style = MaterialTheme.typography.headlineMedium,
            color = MaterialTheme.colorScheme.onBackground,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)
        )

        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
        ) {
            DefenseTab.entries.forEach { tab ->
                val icon = when (tab) {
                    DefenseTab.INTRUSION -> Icons.Rounded.MonitorHeart
                    DefenseTab.WIFI -> Icons.Rounded.Wifi
                    DefenseTab.APPS -> Icons.Rounded.Apps
                    DefenseTab.FIREWALL -> Icons.Rounded.Policy
                }
                FilterChip(
                    selected = activeTab == tab,
                    onClick = { activeTab = tab },
                    label = { Text(tab.labelAr) },
                    leadingIcon = {
                        Icon(imageVector = icon, contentDescription = null, modifier = Modifier.size(18.dp))
                    },
                    modifier = Modifier.testTag("defense_tab_${tab.name.lowercase()}")
                )
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        when (activeTab) {
            DefenseTab.INTRUSION -> {
                IntrusionDetectorSection(
                    report = integrityReport,
                    onRescan = onRunIntegrityScan
                )
            }

            DefenseTab.WIFI -> {
                WifiAuditSection(
                    report = wifiReport,
                    isScanning = isScanningWifi,
                    findingsSavedCount = wifiFindingsSaved,
                    onRunAudit = onRunWifiAudit,
                    onSaveFindings = onSaveWifiFindings
                )
            }

            DefenseTab.APPS -> {
                val displayedApps = remember(auditedApps, showOnlyFlaggedApps) {
                    if (showOnlyFlaggedApps) auditedApps.filter { it.riskLevel != AppRiskLevel.LOW }
                    else auditedApps
                }
                AppRiskSection(
                    apps = displayedApps,
                    totalCount = auditedApps.size,
                    highCount = auditedApps.count { it.riskLevel == AppRiskLevel.HIGH },
                    isScanning = isAuditingApps,
                    onlyFlagged = showOnlyFlaggedApps,
                    onToggleOnlyFlagged = { showOnlyFlaggedApps = !showOnlyFlaggedApps },
                    onRescan = onRunAppAudit,
                    onSelectApp = { selectedApp = it }
                )
            }

            DefenseTab.FIREWALL -> {
                FirewallAndPacketsSection(
                    state = firewallState,
                    onToggleFirewall = {
                        if (firewallState.isActive) {
                            stopVpnService(context)
                        } else {
                            val prep = VpnService.prepare(context)
                            if (prep != null) {
                                vpnPermissionLauncher.launch(prep)
                            } else {
                                startVpnService(context)
                            }
                        }
                    },
                    onAddDomain = onAddBlockedDomain,
                    onRemoveDomain = onRemoveBlockedDomain,
                    onAddIp = onAddBlockedIp,
                    onRemoveIp = onRemoveBlockedIp,
                    onClearLogs = onClearPacketLogs,
                    onSelectPacket = { selectedPacket = it }
                )
            }
        }
    }

    selectedApp?.let { app ->
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { selectedApp = null },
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
                    Column(modifier = Modifier.weight(1f)) {
                        Text(app.appName, style = MaterialTheme.typography.titleLarge)
                        MonoValueText(text = app.packageName, color = CyberCyan)
                    }
                    SeverityPill(
                        text = "${app.riskLevel.labelAr} (${app.riskScore})",
                        severity = when (app.riskLevel) {
                            AppRiskLevel.HIGH -> CheckSeverity.FAIL
                            AppRiskLevel.MEDIUM -> CheckSeverity.WARN
                            AppRiskLevel.LOW -> CheckSeverity.PASS
                        }
                    )
                }
                Text(
                    text = "المُثبّت: ${app.installerPackage ?: "خارج المتاجر / غير معروف"} • targetSdk: API ${app.targetSdk}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                if (app.riskReasons.isNotEmpty()) {
                    Text("أسباب التقييم الأمني:", style = MaterialTheme.typography.titleSmall, color = CyberAmber)
                    app.riskReasons.forEach { r ->
                        Text("• $r", style = MaterialTheme.typography.bodySmall)
                    }
                }
                if (app.sensitivePermissions.isNotEmpty()) {
                    Text("الصلاحيات الحساسة المطلوبة:", style = MaterialTheme.typography.titleSmall, color = CyberCyan)
                    Text(
                        app.sensitivePermissions.joinToString(" • "),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Button(
                    onClick = { openAppInfo(context, app.packageName) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                ) {
                    Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("فتح إعدادات التطبيق / إدارته")
                }
            }
        }
    }

    selectedPacket?.let { pkt ->
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        val timeFmt = remember { SimpleDateFormat("HH:mm:ss.SSS", Locale.US) }
        ModalBottomSheet(
            onDismissRequest = { selectedPacket = null },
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
                    Text("تفاصيل ترويسة الحزمة (IPv4)", style = MaterialTheme.typography.titleLarge)
                    SeverityPill(
                        text = if (pkt.blocked) "محظورة" else "مسموحة",
                        severity = if (pkt.blocked) CheckSeverity.FAIL else CheckSeverity.PASS
                    )
                }
                MonoValueText(text = "${pkt.protocol} • ${timeFmt.format(Date(pkt.timestamp))}", color = CyberCyan)
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                pkt.dnsQuery?.let {
                    Text("اسم النطاق المطلوب (DNS QNAME):", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    MonoValueText(text = it, color = CyberEmerald)
                }
                Text("المصدر ← الوجهة:", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                MonoValueText(text = "${pkt.srcIp}:${pkt.srcPort}  ->  ${pkt.dstIp}:${pkt.dstPort}")
                Text("طول الحزمة / IHL / TTL:", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                MonoValueText(text = "${pkt.totalLength} bytes | IHL=${pkt.ihlBytes}B | TTL=${pkt.ttl}")
                Text("النتيجة: ${pkt.reason}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun IntrusionDetectorSection(
    report: DeviceIntegrityReport,
    onRescan: () -> Unit
) {
    val riskColor = when {
        report.riskScore >= 45 -> CyberCrimson
        report.riskScore >= 18 -> CyberAmber
        else -> CyberEmerald
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, riskColor.copy(alpha = 0.45f)),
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
                        Column(modifier = Modifier.weight(1f)) {
                            Text("مؤشر خطر الاختراق والتلاعب", style = MaterialTheme.typography.titleMedium)
                            Text(report.summary, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        Text(
                            text = "${report.riskScore}%",
                            style = MaterialTheme.typography.headlineMedium.copy(fontWeight = FontWeight.Bold),
                            color = riskColor
                        )
                    }
                    LinearProgressIndicator(
                        progress = { report.riskScore / 100f },
                        color = riskColor,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedButton(
                        onClick = onRescan,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("integrity_rescan_button")
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("إعادة فحص سلامة الجهاز")
                    }
                }
            }
        }

        items(report.indicators, key = { it.id }) { ind ->
            IntegrityIndicatorCard(ind)
        }

        item { Spacer(modifier = Modifier.height(12.dp)) }
    }
}

@Composable
private fun IntegrityIndicatorCard(item: IntegrityIndicator) {
    val (icon, tint) = when (item.severity) {
        CheckSeverity.PASS -> Icons.Rounded.CheckCircle to CyberEmerald
        CheckSeverity.WARN -> Icons.Rounded.WarningAmber to CyberAmber
        CheckSeverity.FAIL -> Icons.Rounded.ErrorOutline to CyberCrimson
        CheckSeverity.INFO -> Icons.Rounded.Info to CyberCyan
    }
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.padding(14.dp)
        ) {
            Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(22.dp))
            Column(verticalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.weight(1f)) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(item.title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.weight(1f))
                    Spacer(modifier = Modifier.width(6.dp))
                    SeverityPill(text = item.status, severity = item.severity)
                }
                Text(item.detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun AppRiskSection(
    apps: List<AuditedApp>,
    totalCount: Int,
    highCount: Int,
    isScanning: Boolean,
    onlyFlagged: Boolean,
    onToggleOnlyFlagged: () -> Unit,
    onRescan: () -> Unit,
    onSelectApp: (AuditedApp) -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "تحليل استدلالي للصلاحيات ومصدر التثبيت (وليس بديلاً عن قاعدة تواقيع مكافحة الفيروسات السحابية).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        SeverityPill(text = "التطبيقات: $totalCount", severity = CheckSeverity.INFO)
                        SeverityPill(text = "عالية المخاطر: $highCount", severity = if (highCount > 0) CheckSeverity.FAIL else CheckSeverity.PASS)
                    }
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        FilterChip(
                            selected = onlyFlagged,
                            onClick = onToggleOnlyFlagged,
                            label = { Text("المشتبه بها فقط") }
                        )
                        OutlinedButton(
                            onClick = onRescan,
                            enabled = !isScanning,
                            modifier = Modifier
                                .height(48.dp)
                                .testTag("apps_rescan_button")
                        ) {
                            Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(if (isScanning) "جاري…" else "تحديث")
                        }
                    }
                    if (isScanning) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                }
            }
        }

        if (!isScanning && apps.isEmpty()) {
            item {
                Text(
                    text = if (onlyFlagged) "لا توجد تطبيقات مصنّفة كمخاطر متوسطة أو عالية." else "لم يتم العثور على تطبيقات لفحصها.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = 20.dp)
                )
            }
        } else {
            items(apps, key = { it.packageName }) { app ->
                Card(
                    shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onSelectApp(app) }
                        .testTag("audited_app_card")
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
                            Text(
                                text = app.appName,
                                style = MaterialTheme.typography.titleSmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            SeverityPill(
                                text = "${app.riskLevel.labelAr} (${app.riskScore})",
                                severity = when (app.riskLevel) {
                                    AppRiskLevel.HIGH -> CheckSeverity.FAIL
                                    AppRiskLevel.MEDIUM -> CheckSeverity.WARN
                                    AppRiskLevel.LOW -> CheckSeverity.PASS
                                }
                            )
                        }
                        MonoValueText(text = app.packageName, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        if (app.riskReasons.isNotEmpty()) {
                            Text(
                                text = app.riskReasons.first(),
                                style = MaterialTheme.typography.bodySmall,
                                color = CyberAmber,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                }
            }
        }

        item { Spacer(modifier = Modifier.height(12.dp)) }
    }
}

@Composable
private fun FirewallAndPacketsSection(
    state: FirewallUiState,
    onToggleFirewall: () -> Unit,
    onAddDomain: (String) -> Boolean,
    onRemoveDomain: (String) -> Unit,
    onAddIp: (String) -> Boolean,
    onRemoveIp: (String) -> Unit,
    onClearLogs: () -> Unit,
    onSelectPacket: (ParsedPacket) -> Unit
) {
    var ruleInput by remember { mutableStateOf("") }
    var ruleError by remember { mutableStateOf<String?>(null) }
    val timeFmt = remember { SimpleDateFormat("HH:mm:ss", Locale.US) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, if (state.isActive) CyberEmerald.copy(alpha = 0.6f) else MaterialTheme.colorScheme.outlineVariant),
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
                            Icon(
                                imageVector = Icons.Rounded.Shield,
                                contentDescription = null,
                                tint = if (state.isActive) CyberEmerald else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Column {
                                Text("جدار حماية DNS المحلي ومحلل الحزم", style = MaterialTheme.typography.titleSmall)
                                Text(state.statusMessage, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                        SeverityPill(
                            text = if (state.isActive) "نشط" else "متوقف",
                            severity = if (state.isActive) CheckSeverity.PASS else CheckSeverity.INFO
                        )
                    }
                    Text(
                        text = "يعمل عبر VpnService محلياً بدون Root: يحلّل حزم IPv4/UDP/DNS الحقيقية ويحظر النطاقات المحظورة بـ NXDOMAIN وعناوين IP المدرجة بدون قطع الإنترنت.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Button(
                        onClick = onToggleFirewall,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("firewall_toggle_button")
                    ) {
                        Icon(
                            imageVector = if (state.isActive) Icons.Rounded.Close else Icons.Rounded.Security,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (state.isActive) "إيقاف الجدار الناري" else "تفعيل الجدار الناري ومحلل الحزم")
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        StatChip("الحزم", "${state.totalPackets}", CyberCyan, Modifier.weight(1f))
                        StatChip("مسموحة", "${state.allowedPackets}", CyberEmerald, Modifier.weight(1f))
                        StatChip("محظورة", "${state.blockedPackets}", CyberCrimson, Modifier.weight(1f))
                    }
                }
            }
        }

        // Blocklist rule input
        item {
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("قواعد الحظر (نطاق DNS أو IPv4)", style = MaterialTheme.typography.titleSmall)
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        OutlinedTextField(
                            value = ruleInput,
                            onValueChange = {
                                ruleInput = it
                                ruleError = null
                            },
                            label = { Text("domain.com أو 1.2.3.4") },
                            singleLine = true,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("firewall_rule_input")
                        )
                    }
                    ruleError?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = CyberCrimson) }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = {
                                if (onAddDomain(ruleInput)) ruleInput = ""
                                else ruleError = "أدخل نطاقاً صالحاً مثل tracker.example.com"
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("add_blocked_domain_button")
                        ) {
                            Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("حظر نطاق")
                        }
                        OutlinedButton(
                            onClick = {
                                if (onAddIp(ruleInput)) ruleInput = ""
                                else ruleError = "أدخل عنوان IPv4 صالحاً مثل 203.0.113.5"
                            },
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp)
                                .testTag("add_blocked_ip_button")
                        ) {
                            Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("حظر IP")
                        }
                    }

                    if (state.blockedDomains.isNotEmpty() || state.blockedIps.isNotEmpty()) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState())
                        ) {
                            state.blockedDomains.forEach { d ->
                                FilterChip(
                                    selected = true,
                                    onClick = { onRemoveDomain(d) },
                                    label = { MonoValueText(text = d) },
                                    trailingIcon = { Icon(Icons.Rounded.Close, contentDescription = "إزالة", modifier = Modifier.size(14.dp)) }
                                )
                            }
                            state.blockedIps.forEach { ip ->
                                FilterChip(
                                    selected = true,
                                    onClick = { onRemoveIp(ip) },
                                    label = { MonoValueText(text = ip) },
                                    trailingIcon = { Icon(Icons.Rounded.Close, contentDescription = "إزالة", modifier = Modifier.size(14.dp)) }
                                )
                            }
                        }
                    }
                }
            }
        }

        // Live packet log header
        item {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("تحليل الحزم المباشر (${state.recentPackets.size})", style = MaterialTheme.typography.titleMedium)
                if (state.recentPackets.isNotEmpty()) {
                    IconButton(onClick = onClearLogs) {
                        Icon(Icons.Rounded.DeleteSweep, contentDescription = "مسح الحزم", tint = CyberCrimson)
                    }
                }
            }
        }

        if (state.recentPackets.isEmpty()) {
            item {
                Text(
                    text = if (state.isActive) "بانتظار حركة DNS أو حزم IP محظورة… افتح أي موقع في المتصفح لرؤية الحزم فوراً."
                    else "فعّل جدار الحماية بالأعلى لبدء التقاط وتحليل الحزم الحقيقية.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            items(state.recentPackets, key = { it.id }) { pkt ->
                Surface(
                    color = MaterialTheme.colorScheme.surfaceContainer,
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, if (pkt.blocked) CyberCrimson.copy(alpha = 0.45f) else MaterialTheme.colorScheme.outlineVariant),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { onSelectPacket(pkt) }
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            MonoValueText(
                                text = "${pkt.protocol} • ${timeFmt.format(Date(pkt.timestamp))} • ${pkt.totalLength}B",
                                color = CyberCyan
                            )
                            SeverityPill(
                                text = if (pkt.blocked) "محظور" else "مسموح",
                                severity = if (pkt.blocked) CheckSeverity.FAIL else CheckSeverity.PASS
                            )
                        }
                        MonoValueText(
                            text = pkt.dnsQuery ?: "${pkt.srcIp}:${pkt.srcPort} -> ${pkt.dstIp}:${pkt.dstPort}",
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(pkt.reason, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }

        item { Spacer(modifier = Modifier.height(12.dp)) }
    }
}

@Composable
private fun StatChip(label: String, value: String, color: androidx.compose.ui.graphics.Color, modifier: Modifier = Modifier) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        shape = RoundedCornerShape(12.dp),
        modifier = modifier
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.padding(vertical = 8.dp)) {
            Text(value, style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold), color = color)
            Text(label, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

private fun startVpnService(context: Context) {
    val intent = Intent(context, NetShieldVpnService::class.java).apply {
        action = NetShieldVpnService.ACTION_START
    }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        context.startForegroundService(intent)
    } else {
        context.startService(intent)
    }
}

private fun stopVpnService(context: Context) {
    val intent = Intent(context, NetShieldVpnService::class.java).apply {
        action = NetShieldVpnService.ACTION_STOP
    }
    context.startService(intent)
}

private fun openAppInfo(context: Context, packageName: String) {
    val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
        data = Uri.fromParts("package", packageName, null)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    runCatching { context.startActivity(intent) }
}
