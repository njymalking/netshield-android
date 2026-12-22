package com.example.ui.screens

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
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import com.example.data.local.ScanRecord
import com.example.ui.components.MonoValueText
import com.example.ui.state.ScopeUiState
import com.example.ui.theme.CyberCrimson
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald

private enum class ScopeHistoryTab(val labelAr: String) {
    SCOPE("النطاق المصرح"),
    HISTORY("سجل الفحوصات")
}

@Composable
fun ScopeAndHistoryScreen(
    scopeState: ScopeUiState,
    gatewayIp: String,
    records: List<ScanRecord>,
    onScopeInputChange: (String) -> Unit,
    onToggleEnforced: (Boolean) -> Unit,
    onAddTarget: (String) -> Unit,
    onRemoveTarget: (String) -> Unit,
    onDeleteRecord: (Long) -> Unit,
    onClearAllRecords: () -> Unit,
    onStartNewScan: () -> Unit,
    modifier: Modifier = Modifier
) {
    var activeTab by rememberSaveable { mutableStateOf(ScopeHistoryTab.SCOPE) }

    Column(modifier = modifier.fillMaxSize()) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp)
        ) {
            ScopeHistoryTab.entries.forEach { tab ->
                FilterChip(
                    selected = activeTab == tab,
                    onClick = { activeTab = tab },
                    label = {
                        Text(
                            if (tab == ScopeHistoryTab.HISTORY) "${tab.labelAr} (${records.size})"
                            else tab.labelAr
                        )
                    },
                    leadingIcon = {
                        Icon(
                            imageVector = if (tab == ScopeHistoryTab.SCOPE) Icons.Rounded.VerifiedUser else Icons.Rounded.History,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                    },
                    modifier = Modifier.testTag("scope_tab_${tab.name.lowercase()}")
                )
            }
        }

        if (activeTab == ScopeHistoryTab.SCOPE) {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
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
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "حارس النطاق المصرح (Fail-Closed)",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Text(
                                        text = "مفعّل دائماً ولا يمكن تعطيله. يستخدم المطابقة الحرفية التامة فقط.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                Surface(
                                    color = CyberEmerald.copy(alpha = 0.16f),
                                    shape = RoundedCornerShape(99.dp),
                                    border = BorderStroke(1.dp, CyberEmerald.copy(alpha = 0.45f)),
                                    modifier = Modifier.testTag("scope_always_active_badge")
                                ) {
                                    Text(
                                        text = "مفعّل دائماً",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = CyberEmerald,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                                    )
                                }
                            }

                            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
                                OutlinedTextField(
                                    value = scopeState.input,
                                    onValueChange = onScopeInputChange,
                                    label = { Text("إضافة نطاق أو IPv4 مصرح به") },
                                    placeholder = { Text("lab.example.com أو 192.168.1.1") },
                                    singleLine = true,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .testTag("scope_target_input")
                                )
                            }

                            if (gatewayIp.isNotBlank() && gatewayIp != "—") {
                                AssistChip(
                                    onClick = { onAddTarget(gatewayIp) },
                                    leadingIcon = {
                                        Icon(Icons.Rounded.Router, contentDescription = null, modifier = Modifier.size(16.dp))
                                    },
                                    label = { Text("إضافة البوابة ($gatewayIp)") }
                                )
                            }

                            scopeState.error?.let { err ->
                                Text(err, style = MaterialTheme.typography.bodySmall, color = CyberCrimson)
                            }

                            Button(
                                onClick = { onAddTarget(scopeState.input) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp)
                                    .testTag("scope_add_button")
                            ) {
                                Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("إضافة إلى القائمة البيضاء")
                            }
                        }
                    }
                }

                item {
                    Text(
                        text = "الأهداف المصرح بها (${scopeState.allowedTargets.size})",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                }

                if (scopeState.allowedTargets.isEmpty()) {
                    item {
                        EmptyForensicsCard(
                            icon = Icons.Rounded.VerifiedUser,
                            title = "القائمة البيضاء فارغة (منع افتراضي)",
                            subtitle = "لحمايتك لا توجد نطاقات مفعّلة مسبقاً. أضف أول نطاق أو عنوان IP مصرح لك بفحصه بالأعلى لبدء استخدام فاحص الشبكة."
                        )
                    }
                }

                items(scopeState.allowedTargets, key = { it }) { target ->
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        shape = RoundedCornerShape(14.dp),
                        border = BorderStroke(1.dp, CyberEmerald.copy(alpha = 0.28f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp)
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(Icons.Rounded.VerifiedUser, contentDescription = null, tint = CyberCyan, modifier = Modifier.size(18.dp))
                                MonoValueText(text = target, color = MaterialTheme.colorScheme.onSurface)
                            }
                            IconButton(onClick = { onRemoveTarget(target) }) {
                                Icon(Icons.Rounded.Delete, contentDescription = "إزالة $target", tint = CyberCrimson)
                            }
                        }
                    }
                }

                item { Spacer(modifier = Modifier.height(12.dp)) }
            }
        } else {
            HistoryScreen(
                records = records,
                onDeleteRecord = onDeleteRecord,
                onClearAll = onClearAllRecords,
                onStartNewScan = onStartNewScan,
                modifier = Modifier.fillMaxSize()
            )
        }
    }
}
