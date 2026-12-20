package com.example.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Science
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.local.ScanRecord
import com.example.ui.state.CryptoUiState
import com.example.ui.state.ScopeUiState

private enum class ToolsSubTab(val labelAr: String) {
    SCOPE("النطاق المصرح"),
    CRYPTO("مختبر التشفير"),
    HISTORY("سجل الفحوصات")
}

@Composable
fun ToolsHubScreen(
    scopeState: ScopeUiState,
    cryptoState: CryptoUiState,
    gatewayIp: String,
    records: List<ScanRecord>,
    onScopeInputChange: (String) -> Unit,
    onToggleEnforced: (Boolean) -> Unit,
    onAddTarget: (String) -> Unit,
    onRemoveTarget: (String) -> Unit,
    onPasswordChange: (String) -> Unit,
    onOptionsChange: (Int, Boolean, Boolean, Boolean) -> Unit,
    onGeneratePassword: () -> Unit,
    onHashInputChange: (String) -> Unit,
    onSelectHashAlgo: (String) -> Unit,
    onExpectedHashChange: (String) -> Unit,
    onToggleGuide: (String) -> Unit,
    onDeleteRecord: (Long) -> Unit,
    onClearAllRecords: () -> Unit,
    onStartNewScan: () -> Unit,
    modifier: Modifier = Modifier
) {
    var activeTab by rememberSaveable { mutableStateOf(ToolsSubTab.SCOPE) }

    Column(modifier = modifier.fillMaxSize()) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 10.dp)
        ) {
            ToolsSubTab.entries.forEach { tab ->
                val icon = when (tab) {
                    ToolsSubTab.SCOPE -> Icons.Rounded.VerifiedUser
                    ToolsSubTab.CRYPTO -> Icons.Rounded.Science
                    ToolsSubTab.HISTORY -> Icons.Rounded.History
                }
                FilterChip(
                    selected = activeTab == tab,
                    onClick = { activeTab = tab },
                    label = {
                        Text(
                            if (tab == ToolsSubTab.HISTORY) "${tab.labelAr} (${records.size})"
                            else tab.labelAr
                        )
                    },
                    leadingIcon = {
                        Icon(imageVector = icon, contentDescription = null, modifier = Modifier.size(18.dp))
                    },
                    modifier = Modifier.testTag("tools_tab_${tab.name.lowercase()}")
                )
            }
        }

        when (activeTab) {
            ToolsSubTab.SCOPE -> {
                ScopeAndHistoryScreen(
                    scopeState = scopeState,
                    gatewayIp = gatewayIp,
                    records = records,
                    onScopeInputChange = onScopeInputChange,
                    onToggleEnforced = onToggleEnforced,
                    onAddTarget = onAddTarget,
                    onRemoveTarget = onRemoveTarget,
                    onDeleteRecord = onDeleteRecord,
                    onClearAllRecords = onClearAllRecords,
                    onStartNewScan = onStartNewScan,
                    modifier = Modifier.fillMaxSize()
                )
            }
            ToolsSubTab.CRYPTO -> {
                CryptoLabScreen(
                    state = cryptoState,
                    onPasswordChange = onPasswordChange,
                    onOptionsChange = onOptionsChange,
                    onGeneratePassword = onGeneratePassword,
                    onHashInputChange = onHashInputChange,
                    onSelectHashAlgo = onSelectHashAlgo,
                    onExpectedHashChange = onExpectedHashChange,
                    onToggleGuide = onToggleGuide,
                    modifier = Modifier.fillMaxSize()
                )
            }
            ToolsSubTab.HISTORY -> {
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
}
