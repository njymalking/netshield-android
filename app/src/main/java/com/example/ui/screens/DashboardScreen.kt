package com.example.ui.screens

import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.clickable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.network.CheckSeverity
import com.example.data.network.NetworkSnapshot
import com.example.data.network.SecurityCheckItem
import com.example.ui.components.MonoValueText
import com.example.ui.components.SectionHeader
import com.example.ui.components.SecurityScoreGauge
import com.example.ui.components.SeverityPill
import com.example.ui.theme.CyberAmber
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald

@Composable
fun DashboardScreen(
    snapshot: NetworkSnapshot,
    onRefresh: () -> Unit,
    onNavigateToScanner: () -> Unit,
    onOpenForensicsLab: () -> Unit = {},
    vaultLockEnabled: Boolean = false,
    isDeviceSecure: Boolean = false,
    onToggleVaultLock: (Boolean) -> Unit = {},
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Hero Score Card with custom generated mesh banner
        item {
            HeroSecurityCard(
                snapshot = snapshot,
                onRefresh = onRefresh
            )
        }

        // Live Network Telemetry Grid
        item {
            SectionHeader(
                title = stringResource(R.string.dashboard_network_info),
                icon = Icons.Rounded.Lan,
                trailing = {
                    Surface(
                        color = if (snapshot.isConnected) {
                            MaterialTheme.colorScheme.primaryContainer
                        } else {
                            MaterialTheme.colorScheme.errorContainer
                        },
                        shape = RoundedCornerShape(99.dp)
                    ) {
                        Text(
                            text = if (snapshot.isConnected) "متصل" else "منفصل",
                            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
                            color = if (snapshot.isConnected) CyberEmerald else CyberCrimson,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                        )
                    }
                }
            )
            Spacer(modifier = Modifier.height(10.dp))
            TelemetryGrid(snapshot = snapshot)
        }

        // DNS Servers Card
        item {
            DnsServersCard(snapshot = snapshot)
        }

        // Quick Security Action Shortcuts
        item {
            SectionHeader(
                title = stringResource(R.string.dashboard_quick_actions),
                icon = Icons.Rounded.Security
            )
            Spacer(modifier = Modifier.height(10.dp))
            QuickActionsRow(
                onOpenVpn = { openSystemSettings(context, Settings.ACTION_VPN_SETTINGS) },
                onOpenNetwork = { openSystemSettings(context, Settings.ACTION_WIRELESS_SETTINGS) },
                onOpenSecurity = { openSystemSettings(context, Settings.ACTION_SECURITY_SETTINGS) },
                onQuickScan = onNavigateToScanner
            )
            Spacer(modifier = Modifier.height(10.dp))
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.45f)),
                border = BorderStroke(1.dp, CyberCyan.copy(alpha = 0.45f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onOpenForensicsLab)
                    .testTag("dashboard_forensics_lab_card")
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    modifier = Modifier.padding(14.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.FolderOpen,
                        contentDescription = null,
                        tint = CyberCyan,
                        modifier = Modifier.size(28.dp)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.forensics_dashboard_card_title),
                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Bold),
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = stringResource(R.string.forensics_dashboard_card_desc),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
            Spacer(modifier = Modifier.height(10.dp))
            VaultLockSettingCard(
                lockEnabled = vaultLockEnabled,
                isDeviceSecure = isDeviceSecure,
                onToggleLock = onToggleVaultLock
            )
        }

        // Real Device Security Posture Checks
        item {
            SectionHeader(
                title = stringResource(R.string.dashboard_device_checks),
                icon = Icons.Rounded.Shield
            )
        }

        items(snapshot.deviceChecks, key = { it.id }) { check ->
            SecurityCheckCard(item = check)
        }

        item { Spacer(modifier = Modifier.height(12.dp)) }
    }
}

@Composable
private fun HeroSecurityCard(
    snapshot: NetworkSnapshot,
    onRefresh: () -> Unit
) {
    val statusHeadline = when {
        snapshot.securityScore >= 80 -> stringResource(R.string.status_excellent)
        snapshot.securityScore >= 55 -> stringResource(R.string.status_moderate)
        else -> stringResource(R.string.status_warning)
    }

    Card(
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.6f)),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Box(modifier = Modifier.fillMaxWidth()) {
            Image(
                painter = painterResource(id = R.drawable.img_cyber_hero_1797794275963),
                contentDescription = stringResource(R.string.cd_hero_banner),
                contentScale = ContentScale.Crop,
                modifier = Modifier
                    .matchParentSize()
                    .clip(RoundedCornerShape(24.dp))
            )
            Box(
                modifier = Modifier
                    .matchParentSize()
                    .background(
                        Brush.horizontalGradient(
                            colors = listOf(
                                MaterialTheme.colorScheme.background.copy(alpha = 0.68f),
                                MaterialTheme.colorScheme.background.copy(alpha = 0.88f)
                            )
                        )
                    )
            )

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.app_name),
                            style = MaterialTheme.typography.headlineMedium,
                            color = MaterialTheme.colorScheme.onBackground
                        )
                        Text(
                            text = stringResource(R.string.app_subtitle),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(
                        onClick = onRefresh,
                        modifier = Modifier.testTag("dashboard_refresh_button")
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Refresh,
                            contentDescription = stringResource(R.string.cd_refresh_status),
                            tint = CyberCyan
                        )
                    }
                }

                Spacer(modifier = Modifier.height(16.dp))

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(16.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    SecurityScoreGauge(score = snapshot.securityScore, size = 112.dp)
                    Column(
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(
                            text = statusHeadline,
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onBackground
                        )
                        Text(
                            text = snapshot.scoreSummary,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            SeverityPill(
                                text = if (snapshot.isVpnActive) "VPN نشط" else "بدون VPN",
                                severity = if (snapshot.isVpnActive) CheckSeverity.PASS else CheckSeverity.WARN
                            )
                            SeverityPill(
                                text = if (snapshot.isPrivateDnsActive) "DNS مشفّر" else "DNS عادي",
                                severity = if (snapshot.isPrivateDnsActive) CheckSeverity.PASS else CheckSeverity.INFO
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun TelemetryGrid(snapshot: NetworkSnapshot) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            TelemetryTile(
                icon = Icons.Rounded.Wifi,
                label = "نوع الاتصال",
                value = snapshot.transportLabel,
                isMono = false,
                accent = CyberEmerald,
                modifier = Modifier.weight(1f)
            )
            TelemetryTile(
                icon = Icons.Rounded.Router,
                label = "عنوان IPv4 المحلي",
                value = snapshot.ipv4Address,
                isMono = true,
                accent = CyberCyan,
                modifier = Modifier.weight(1f)
            )
        }
        Row(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            TelemetryTile(
                icon = Icons.Rounded.Lan,
                label = "البوابة (Gateway)",
                value = snapshot.gatewayIp,
                isMono = true,
                accent = CyberCyan,
                modifier = Modifier.weight(1f)
            )
            TelemetryTile(
                icon = Icons.Rounded.Speed,
                label = "الواجهة / MTU",
                value = if (snapshot.mtu > 0) "${snapshot.interfaceName} • ${snapshot.mtu}" else snapshot.interfaceName,
                isMono = true,
                accent = CyberAmber,
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
private fun TelemetryTile(
    icon: ImageVector,
    label: String,
    value: String,
    isMono: Boolean,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            if (isMono) {
                MonoValueText(
                    text = value,
                    color = MaterialTheme.colorScheme.onSurface
                )
            } else {
                Text(
                    text = value,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun DnsServersCard(snapshot: NetworkSnapshot) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = Icons.Rounded.Dns,
                        contentDescription = null,
                        tint = CyberCyan,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = "خوادم DNS النشطة",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
                Text(
                    text = snapshot.androidVersion,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (snapshot.dnsServers.isEmpty()) {
                Text(
                    text = "لا توجد خوادم DNS معروضة حالياً.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                MonoValueText(
                    text = snapshot.dnsServers.joinToString("  •  "),
                    color = MaterialTheme.colorScheme.secondary,
                    maxLines = 2
                )
            }

            if (snapshot.isPrivateDnsActive && !snapshot.privateDnsServer.isNullOrBlank()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = "DNS الخاص: ",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    MonoValueText(
                        text = snapshot.privateDnsServer,
                        color = CyberEmerald
                    )
                }
            }
        }
    }
}

@Composable
private fun QuickActionsRow(
    onOpenVpn: () -> Unit,
    onOpenNetwork: () -> Unit,
    onOpenSecurity: () -> Unit,
    onQuickScan: () -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            FilledTonalButton(
                onClick = onQuickScan,
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .testTag("quick_scan_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.Lan,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("فحص الشبكة", maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            OutlinedButton(
                onClick = onOpenVpn,
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .testTag("open_vpn_settings_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.VpnKey,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.action_vpn_settings), maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        Row(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            OutlinedButton(
                onClick = onOpenNetwork,
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .testTag("open_network_settings_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.Dns,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("إعدادات DNS", maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            OutlinedButton(
                onClick = onOpenSecurity,
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .testTag("open_security_settings_button")
            ) {
                Icon(
                    imageVector = Icons.Rounded.Security,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.action_security_settings), maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

@Composable
private fun SecurityCheckCard(item: SecurityCheckItem) {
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
            Icon(
                imageVector = icon,
                contentDescription = item.statusText,
                tint = tint,
                modifier = Modifier
                    .padding(top = 2.dp)
                    .size(22.dp)
            )
            Column(
                verticalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier.weight(1f)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = item.title,
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    SeverityPill(text = item.statusText, severity = item.severity)
                }
                Text(
                    text = item.detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

private fun openSystemSettings(context: Context, action: String) {
    try {
        context.startActivity(Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    } catch (_: Exception) {
        try {
            context.startActivity(
                Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
        } catch (_: Exception) {
            Toast.makeText(context, "تعذّر فتح إعدادات النظام.", Toast.LENGTH_SHORT).show()
        }
    }
}
