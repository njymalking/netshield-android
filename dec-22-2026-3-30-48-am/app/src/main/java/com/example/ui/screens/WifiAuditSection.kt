package com.example.ui.screens

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BookmarkAdd
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.example.data.defense.AuditedWifiNetwork
import com.example.data.defense.WifiAuditReport
import com.example.data.defense.WifiSecurityLevel
import com.example.data.network.CheckSeverity
import com.example.ui.components.MonoValueText
import com.example.ui.components.SeverityPill
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald

@Composable
fun WifiAuditSection(
    report: WifiAuditReport?,
    isScanning: Boolean,
    findingsSavedCount: Int,
    onRunAudit: () -> Unit,
    onSaveFindings: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var hasLocationPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_FINE_LOCATION
            ) == PackageManager.PERMISSION_GRANTED
        )
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasLocationPermission = granted
        if (granted) onRunAudit()
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Card(
                shape = RoundedCornerShape(20.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Rounded.Wifi, contentDescription = null, tint = CyberCyan)
                        Text("تدقيق أمان الشبكات اللاسلكية (Wi-Fi)", style = MaterialTheme.typography.titleMedium)
                    }
                    Text(
                        text = "فحص دفاعي سلبي لقراءة بروتوكولات التشفير (OPEN / WEP / TKIP / WPA2 / WPA3) ومؤشرات WPS وEvil-Twin المحتملة. يشترط نظام Android إذن الموقع لعرض أسماء الشبكات القريبة.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (!hasLocationPermission) {
                        Button(
                            onClick = { permissionLauncher.launch(Manifest.permission.ACCESS_FINE_LOCATION) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("wifi_request_permission_button")
                        ) {
                            Icon(Icons.Rounded.LocationOn, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("منح إذن الموقع وبدء الفحص")
                        }
                    } else {
                        Button(
                            onClick = onRunAudit,
                            enabled = !isScanning,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("wifi_rescan_button")
                        ) {
                            Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(if (isScanning) "جاري الفحص…" else "فحص الشبكات القريبة")
                        }
                    }

                    if (isScanning) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }

                    report?.let { r ->
                        Text(r.summary, style = MaterialTheme.typography.bodySmall, color = CyberCyan)
                        if (!r.isLocationEnabled) {
                            OutlinedButton(
                                onClick = {
                                    runCatching {
                                        context.startActivity(
                                            Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)
                                                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                        )
                                    }
                                },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp)
                            ) {
                                Text("تفعيل خدمة الموقع")
                            }
                        }
                        if (r.networks.any { it.weaknesses.isNotEmpty() }) {
                            OutlinedButton(
                                onClick = onSaveFindings,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp)
                                    .testTag("wifi_save_findings_button")
                            ) {
                                Icon(Icons.Rounded.BookmarkAdd, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("حفظ نقاط الضعف في سجل الثغرات")
                            }
                        }
                    }

                    if (findingsSavedCount > 0) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Icon(Icons.Rounded.Verified, contentDescription = null, tint = CyberEmerald, modifier = Modifier.size(18.dp))
                            Text("تم حفظ $findingsSavedCount ملاحظة Wi-Fi في تبويب الثغرات.", style = MaterialTheme.typography.bodySmall, color = CyberEmerald)
                        }
                    }
                }
            }
        }

        if (report != null && report.networks.isNotEmpty()) {
            items(report.networks, key = { it.bssid.ifBlank { it.ssid + it.frequencyMhz } }) { net ->
                WifiNetworkCard(net)
            }
        }

        item { Spacer(modifier = Modifier.height(12.dp)) }
    }
}

@Composable
private fun WifiNetworkCard(net: AuditedWifiNetwork) {
    val severity = when (net.securityLevel) {
        WifiSecurityLevel.OPEN_RISK -> CheckSeverity.FAIL
        WifiSecurityLevel.WEAK -> CheckSeverity.WARN
        WifiSecurityLevel.MODERATE -> CheckSeverity.INFO
        WifiSecurityLevel.STRONG -> CheckSeverity.PASS
    }
    val borderTint = when (severity) {
        CheckSeverity.FAIL -> CyberCrimson.copy(alpha = 0.5f)
        CheckSeverity.WARN -> CyberAmber.copy(alpha = 0.45f)
        CheckSeverity.PASS -> CyberEmerald.copy(alpha = 0.35f)
        else -> MaterialTheme.colorScheme.outlineVariant
    }

    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, borderTint),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = net.ssid,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.weight(1f)
                )
                Spacer(modifier = Modifier.width(6.dp))
                SeverityPill(text = net.securityLevel.labelAr, severity = severity)
            }

            MonoValueText(
                text = "${net.bssid} • ${net.securityProtocol} • ${net.bandLabel} (CH ${net.channel}) • ${net.rssiDbm} dBm",
                color = CyberCyan,
                maxLines = 2
            )

            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                if (net.hasWps) SeverityPill(text = "WPS مفعّل", severity = CheckSeverity.WARN)
                if (net.hasTkip) SeverityPill(text = "TKIP ضعيف", severity = CheckSeverity.WARN)
                if (net.hasEvilTwinWarning) SeverityPill(text = "Evil-Twin محتمل", severity = CheckSeverity.FAIL)
                if (net.isHiddenSsid) SeverityPill(text = "SSID غير معلن", severity = CheckSeverity.INFO)
            }

            if (net.weaknesses.isNotEmpty()) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                net.weaknesses.forEach { w ->
                    Row(verticalAlignment = Alignment.Top, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Icon(Icons.Rounded.WarningAmber, contentDescription = null, tint = CyberAmber, modifier = Modifier.size(16.dp))
                        Text(w, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            } else {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = CyberEmerald, modifier = Modifier.size(16.dp))
                    Text(net.recommendation, style = MaterialTheme.typography.bodySmall, color = CyberEmerald)
                }
            }

            if (net.weaknesses.isNotEmpty()) {
                Text(
                    text = "التوصية: ${net.recommendation}",
                    style = MaterialTheme.typography.labelSmall,
                    color = CyberEmerald
                )
            }
        }
    }
}
