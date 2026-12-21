package com.example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.Policy
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.DefenseScreen
import com.example.ui.screens.FindingsScreen
import com.example.ui.screens.forensics.ForensicsLabScreen
import com.example.ui.screens.ScannerScreen
import com.example.ui.screens.ToolsHubScreen
import com.example.ui.state.NetShieldViewModel
import com.example.ui.theme.NetShieldTheme
import com.example.ui.theme.ObsidianBg

private enum class NetShieldDestination(
    val route: String,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
) {
    DASHBOARD("dashboard", R.string.nav_dashboard, Icons.Rounded.Shield, Icons.Outlined.Shield),
    DEFENSE("defense", R.string.nav_defense, Icons.Rounded.Policy, Icons.Outlined.Policy),
    SCANNER("scanner", R.string.nav_scanner, Icons.Rounded.Lan, Icons.Outlined.Lan),
    FINDINGS("findings", R.string.nav_findings, Icons.Rounded.BugReport, Icons.Outlined.BugReport),
    TOOLS("tools", R.string.nav_tools, Icons.Rounded.Build, Icons.Outlined.Build),
    FORENSICS("forensics", R.string.nav_forensics, Icons.Rounded.FolderOpen, Icons.Outlined.FolderOpen)
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.Transparent.toArgb()),
            navigationBarStyle = SystemBarStyle.dark(ObsidianBg.toArgb())
        )
        setContent {
            NetShieldTheme {
                NetShieldApp()
            }
        }
    }
}

@Composable
fun NetShieldApp(
    viewModel: NetShieldViewModel = viewModel()
) {
    val navController = rememberNavController()
    val navBackStackEntry by navController.currentBackStackEntryAsState()
    val currentDestination = navBackStackEntry?.destination

    val snapshot by viewModel.snapshot.collectAsStateWithLifecycle()
    val integrityReport by viewModel.integrityReport.collectAsStateWithLifecycle()
    val auditedApps by viewModel.auditedApps.collectAsStateWithLifecycle()
    val isAuditingApps by viewModel.isAuditingApps.collectAsStateWithLifecycle()
    val wifiReport by viewModel.wifiReport.collectAsStateWithLifecycle()
    val isScanningWifi by viewModel.isScanningWifi.collectAsStateWithLifecycle()
    val wifiFindingsSaved by viewModel.wifiFindingsSaved.collectAsStateWithLifecycle()
    val firewallState by viewModel.firewallState.collectAsStateWithLifecycle()
    val scannerState by viewModel.scannerState.collectAsStateWithLifecycle()
    val scopeState by viewModel.scopeState.collectAsStateWithLifecycle()
    val intelState by viewModel.intelState.collectAsStateWithLifecycle()
    val cryptoState by viewModel.cryptoState.collectAsStateWithLifecycle()
    val findings by viewModel.findings.collectAsStateWithLifecycle()
    val history by viewModel.scanHistory.collectAsStateWithLifecycle()

    val navigateTo: (NetShieldDestination) -> Unit = { dest ->
        navController.navigate(dest.route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 700.dp

        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
            containerColor = MaterialTheme.colorScheme.background,
            bottomBar = {
                if (!useRail) {
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface,
                        tonalElevation = 0.dp
                    ) {
                        NetShieldDestination.entries.forEach { dest ->
                            val selected = currentDestination?.hierarchy?.any { it.route == dest.route } == true
                            NavigationBarItem(
                                selected = selected,
                                onClick = { navigateTo(dest) },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = stringResource(dest.labelRes)
                                    )
                                },
                                label = {
                                    Text(
                                        text = stringResource(dest.labelRes),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                },
                                modifier = Modifier.testTag("nav_${dest.route}")
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Surface(
                color = MaterialTheme.colorScheme.background,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                Row(modifier = Modifier.fillMaxSize()) {
                    if (useRail) {
                        NavigationRail(containerColor = MaterialTheme.colorScheme.surface) {
                            NetShieldDestination.entries.forEach { dest ->
                                val selected = currentDestination?.hierarchy?.any { it.route == dest.route } == true
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { navigateTo(dest) },
                                    icon = {
                                        Icon(
                                            imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                            contentDescription = stringResource(dest.labelRes)
                                        )
                                    },
                                    label = { Text(stringResource(dest.labelRes)) },
                                    modifier = Modifier.testTag("rail_${dest.route}")
                                )
                            }
                        }
                    }

                    NavHost(
                        navController = navController,
                        startDestination = NetShieldDestination.DASHBOARD.route,
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxSize()
                    ) {
                        composable(NetShieldDestination.DASHBOARD.route) {
                            Box(contentAlignment = Alignment.TopCenter, modifier = Modifier.fillMaxSize()) {
                                DashboardScreen(
                                    snapshot = snapshot,
                                    onRefresh = viewModel::refreshSnapshot,
                                    onNavigateToScanner = { navigateTo(NetShieldDestination.SCANNER) },
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .widthIn(max = 720.dp)
                                )
                            }
                        }
                        composable(NetShieldDestination.DEFENSE.route) {
                            Box(contentAlignment = Alignment.TopCenter, modifier = Modifier.fillMaxSize()) {
                                DefenseScreen(
                                    integrityReport = integrityReport,
                                    auditedApps = auditedApps,
                                    isAuditingApps = isAuditingApps,
                                    wifiReport = wifiReport,
                                    isScanningWifi = isScanningWifi,
                                    wifiFindingsSaved = wifiFindingsSaved,
                                    firewallState = firewallState,
                                    onRunIntegrityScan = viewModel::runIntegrityScan,
                                    onRunAppAudit = viewModel::runAppAudit,
                                    onRunWifiAudit = viewModel::runWifiAudit,
                                    onSaveWifiFindings = viewModel::saveWifiFindings,
                                    onAddBlockedDomain = viewModel::addBlockedDomain,
                                    onRemoveBlockedDomain = viewModel::removeBlockedDomain,
                                    onAddBlockedIp = viewModel::addBlockedIp,
                                    onRemoveBlockedIp = viewModel::removeBlockedIp,
                                    onClearPacketLogs = viewModel::clearPacketLogs,
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .widthIn(max = 720.dp)
                                )
                            }
                        }
                        composable(NetShieldDestination.SCANNER.route) {
                            Box(contentAlignment = Alignment.TopCenter, modifier = Modifier.fillMaxSize()) {
                                ScannerScreen(
                                    state = scannerState,
                                    gatewayIp = snapshot.gatewayIp,
                                    scopeEnforced = scopeState.enforced,
                                    onSelectTool = viewModel::selectScannerTool,
                                    onHostChange = viewModel::updateHostInput,
                                    onUseGateway = viewModel::useGatewayHost,
                                    onStartScan = viewModel::runSelectedScan,
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .widthIn(max = 720.dp)
                                )
                            }
                        }
                        composable(NetShieldDestination.FINDINGS.route) {
                            Box(contentAlignment = Alignment.TopCenter, modifier = Modifier.fillMaxSize()) {
                                FindingsScreen(
                                    findings = findings,
                                    intelState = intelState,
                                    onUpdateStatus = viewModel::updateFindingStatus,
                                    onDeleteFinding = viewModel::deleteFinding,
                                    onBuildHtmlReport = viewModel::buildHtmlReport,
                                    onBuildSarifReport = viewModel::buildSarifReport,
                                    onCveInputChange = viewModel::updateCveInput,
                                    onLookupCve = viewModel::lookupCve,
                                    onSaveIntelFinding = viewModel::saveIntelFinding,
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .widthIn(max = 720.dp)
                                )
                            }
                        }
                        composable(NetShieldDestination.TOOLS.route) {
                            Box(contentAlignment = Alignment.TopCenter, modifier = Modifier.fillMaxSize()) {
                                ToolsHubScreen(
                                    scopeState = scopeState,
                                    cryptoState = cryptoState,
                                    gatewayIp = snapshot.gatewayIp,
                                    records = history,
                                    onScopeInputChange = viewModel::updateScopeInput,
                                    onAddTarget = viewModel::addScopeTarget,
                                    onRemoveTarget = viewModel::removeScopeTarget,
                                    onPasswordChange = viewModel::updatePasswordInput,
                                    onOptionsChange = viewModel::updatePasswordOptions,
                                    onGeneratePassword = viewModel::generateStrongPassword,
                                    onHashInputChange = viewModel::updateHashInput,
                                    onSelectHashAlgo = viewModel::selectHashAlgorithm,
                                    onExpectedHashChange = viewModel::updateExpectedHash,
                                    onToggleGuide = viewModel::toggleGuideCompleted,
                                    onDeleteRecord = viewModel::deleteScanRecord,
                                    onClearAllRecords = viewModel::clearAllHistory,
                                    onStartNewScan = { navigateTo(NetShieldDestination.SCANNER) },
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .widthIn(max = 720.dp)
                                )
                            }
                        }
                        composable(NetShieldDestination.FORENSICS.route) {
                            Box(contentAlignment = Alignment.TopCenter, modifier = Modifier.fillMaxSize()) {
                                ForensicsLabScreen(
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .widthIn(max = 900.dp)
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
