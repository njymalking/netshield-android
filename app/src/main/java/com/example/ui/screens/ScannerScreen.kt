package com.example.ui.screens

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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.GppGood
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.network.CheckSeverity
import com.example.data.network.DnsLookupResult
import com.example.data.network.PortScanResult
import com.example.data.network.ReachabilityResult
import com.example.data.network.SslInspectionResult
import com.example.ui.components.MonoValueText
import com.example.ui.components.RiskBadge
import com.example.ui.components.SeverityPill
import com.example.ui.state.ScannerTool
import com.example.ui.state.ScannerUiState
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald

@Composable
fun ScannerScreen(
    state: ScannerUiState,
    gatewayIp: String,
    onSelectTool: (ScannerTool) -> Unit,
    onHostChange: (String) -> Unit,
    onUseGateway: () -> Unit,
    onStartScan: () -> Unit,
    modifier: Modifier = Modifier
) {
    val keyboard = LocalSoftwareKeyboardController.current

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = stringResource(R.string.scanner_title),
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onBackground
                )
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.65f),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, CyberCyan.copy(alpha = 0.3f)),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.GppGood,
                            contentDescription = null,
                            tint = CyberCyan,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = stringResource(R.string.scanner_ethics_notice),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                    }
                }
            }
        }

        // Tool selector chips
        item {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
            ) {
                ScannerTool.entries.forEach { tool ->
                    val icon = when (tool) {
                        ScannerTool.REACHABILITY -> Icons.Rounded.Radar
                        ScannerTool.PORTS -> Icons.Rounded.Lan
                        ScannerTool.SSL -> Icons.Rounded.Lock
                        ScannerTool.DNS -> Icons.Rounded.Dns
                    }
                    FilterChip(
                        selected = state.selectedTool == tool,
                        onClick = { onSelectTool(tool) },
                        label = { Text(tool.labelAr) },
                        leadingIcon = {
                            Icon(
                                imageVector = icon,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                        },
                        modifier = Modifier.testTag("scanner_tab_${tool.name.lowercase()}")
                    )
                }
            }
        }

        // Input Card
        item {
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
                    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                        OutlinedTextField(
                            value = state.hostInput,
                            onValueChange = onHostChange,
                            label = { Text(stringResource(R.string.scanner_host_label)) },
                            placeholder = { Text(stringResource(R.string.scanner_host_hint)) },
                            singleLine = true,
                            keyboardOptions = KeyboardOptions(
                                keyboardType = KeyboardType.Uri,
                                imeAction = ImeAction.Search
                            ),
                            keyboardActions = KeyboardActions(
                                onSearch = {
                                    keyboard?.hide()
                                    onStartScan()
                                }
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("scanner_host_input")
                        )
                    }

                    // Quick target chips
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState())
                    ) {
                        listOf("cloudflare.com", "google.com", "1.1.1.1").forEach { preset ->
                            AssistChip(
                                onClick = { onHostChange(preset) },
                                label = { MonoValueText(text = preset) }
                            )
                        }
                        if (gatewayIp.isNotBlank() && gatewayIp != "—") {
                            AssistChip(
                                onClick = onUseGateway,
                                leadingIcon = {
                                    Icon(
                                        imageVector = Icons.Rounded.Router,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp)
                                    )
                                },
                                label = { Text(stringResource(R.string.scanner_use_gateway)) },
                                modifier = Modifier.testTag("use_gateway_chip")
                            )
                        }
                    }

                    Button(
                        onClick = {
                            keyboard?.hide()
                            onStartScan()
                        },
                        enabled = !state.isScanning,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp)
                            .testTag("scanner_start_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.PlayArrow,
                            contentDescription = null,
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = if (state.isScanning) {
                                stringResource(R.string.scanner_scanning)
                            } else {
                                "تشغيل ${state.selectedTool.labelAr}"
                            },
                            style = MaterialTheme.typography.labelLarge
                        )
                    }

                    if (state.isScanning) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            if (state.selectedTool == ScannerTool.PORTS && state.scanProgress > 0f) {
                                LinearProgressIndicator(
                                    progress = { state.scanProgress },
                                    modifier = Modifier.fillMaxWidth()
                                )
                            } else {
                                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                            }
                            if (state.progressLabel.isNotBlank()) {
                                Text(
                                    text = state.progressLabel,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }

                    state.errorMessage?.let { error ->
                        Surface(
                            color = MaterialTheme.colorScheme.errorContainer,
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                modifier = Modifier.padding(12.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ErrorOutline,
                                    contentDescription = null,
                                    tint = CyberCrimson
                                )
                                Text(
                                    text = error,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onErrorContainer
                                )
                            }
                        }
                    }
                }
            }
        }

        // Active Tool Results
        item {
            when (state.selectedTool) {
                ScannerTool.REACHABILITY -> state.reachabilityResult?.let { ReachabilityResultCard(it) }
                ScannerTool.PORTS -> state.portScanResult?.let { PortScanResultCard(it) }
                ScannerTool.SSL -> state.sslResult?.let { SslResultCard(it) }
                ScannerTool.DNS -> state.dnsResult?.let { DnsResultCard(it) }
            }
        }

        item { Spacer(modifier = Modifier.height(12.dp)) }
    }
}

@Composable
private fun ReachabilityResultCard(result: ReachabilityResult) {
    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "نتيجة فحص الاتصال",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    MonoValueText(text = result.host, color = CyberCyan)
                }
                RiskBadge(risk = result.riskLevel)
            }
            Text(
                text = result.summary,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            ResultKeyValueRow("زمن تحليل DNS", "${result.dnsLatencyMs} ms", mono = true)
            ResultKeyValueRow(
                "زمن الاتصال TCP",
                if (result.tcpLatencyMs >= 0) "${result.tcpLatencyMs} ms" else "لم يستجب",
                mono = result.tcpLatencyMs >= 0
            )
            ResultKeyValueRow(
                "المنفذ المستجيب",
                result.reachedPort?.let { "$it/TCP" } ?: "—",
                mono = true
            )
            ResultKeyValueRow(
                "عناوين IP",
                result.resolvedIps.joinToString(", "),
                mono = true
            )
        }
    }
}

@Composable
private fun PortScanResultCard(result: PortScanResult) {
    val openItems = result.items.filter { it.isOpen }
    val closedCount = result.items.size - openItems.size

    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "تقرير فحص المنافذ",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    MonoValueText(text = "${result.host} (${result.resolvedIp})", color = CyberCyan)
                }
                RiskBadge(risk = result.riskLevel)
            }
            Text(
                text = result.summary,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                SeverityPill(text = "مفتوح: ${openItems.size}", severity = if (openItems.isNotEmpty()) CheckSeverity.WARN else CheckSeverity.PASS)
                SeverityPill(text = "مغلق: $closedCount", severity = CheckSeverity.INFO)
                SeverityPill(text = "${result.durationMs} ms", severity = CheckSeverity.INFO)
            }

            if (openItems.isNotEmpty()) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                openItems.forEach { item ->
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        imageVector = if (item.spec.isSensitive) {
                                            Icons.Rounded.WarningAmber
                                        } else {
                                            Icons.Rounded.Info
                                        },
                                        contentDescription = null,
                                        tint = if (item.spec.isSensitive) CyberAmber else CyberEmerald,
                                        modifier = Modifier.size(18.dp)
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    MonoValueText(
                                        text = "${item.spec.port}/TCP • ${item.spec.service}",
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                }
                                MonoValueText(
                                    text = "${item.latencyMs} ms",
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Text(
                                text = item.spec.note,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SslResultCard(result: SslInspectionResult) {
    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.VerifiedUser,
                        contentDescription = null,
                        tint = if (result.isValid) CyberEmerald else CyberCrimson,
                        modifier = Modifier.size(22.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Column {
                        Text(
                            text = "شهادة SSL/TLS",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        MonoValueText(text = result.host, color = CyberCyan)
                    }
                }
                RiskBadge(risk = result.riskLevel)
            }
            Text(
                text = result.summary,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            ResultKeyValueRow("البروتوكول", result.protocol, mono = true)
            ResultKeyValueRow("خوارزمية التشفير", result.cipherSuite, mono = true)
            ResultKeyValueRow("الجهة المُصدرة", result.issuer, mono = true)
            ResultKeyValueRow("الموضوع (CN)", result.subject, mono = true)
            ResultKeyValueRow("بداية الصلاحية", result.validFrom, mono = true)
            ResultKeyValueRow("انتهاء الصلاحية", result.validUntil, mono = true)
            ResultKeyValueRow("الأيام المتبقية", "${result.daysRemaining} يوم", mono = false)
            ResultKeyValueRow("نطاقات بديلة (SAN)", "${result.sanCount}", mono = true)
        }
    }
}

@Composable
private fun DnsResultCard(result: DnsLookupResult) {
    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "تحليل سجلات DNS",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    MonoValueText(text = result.host, color = CyberCyan)
                }
                RiskBadge(risk = result.riskLevel)
            }
            Text(
                text = result.summary,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Text(
                text = "سجلات IPv4 (A)",
                style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                color = MaterialTheme.colorScheme.onSurface
            )
            if (result.ipv4Addresses.isEmpty()) {
                Text("لا توجد سجلات IPv4", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                result.ipv4Addresses.forEach { ip ->
                    MonoValueText(text = ip, color = CyberEmerald)
                }
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "سجلات IPv6 (AAAA)",
                style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                color = MaterialTheme.colorScheme.onSurface
            )
            if (result.ipv6Addresses.isEmpty()) {
                Text("لا توجد سجلات IPv6", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                result.ipv6Addresses.forEach { ip ->
                    MonoValueText(text = ip, color = CyberCyan)
                }
            }
            if (result.systemDnsLabels.isNotEmpty()) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Text(
                    text = "خوادم DNS المستخدمة على الجهاز",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurface
                )
                result.systemDnsLabels.forEach { label ->
                    MonoValueText(text = label, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 2)
                }
            }
        }
    }
}

@Composable
private fun ResultKeyValueRow(
    label: String,
    value: String,
    mono: Boolean
) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (mono) {
            MonoValueText(
                text = value,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 2
            )
        } else {
            Text(
                text = value,
                style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.SemiBold),
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }
}
