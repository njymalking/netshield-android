package com.example

import android.app.Activity
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material.icons.outlined.Policy
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Policy
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.data.defense.VaultLockManager
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.DefenseScreen
import com.example.ui.screens.FindingsScreen
import com.example.ui.screens.ScannerScreen
import com.example.ui.screens.ToolsHubScreen
import com.example.ui.screens.ToolsSubTab
import com.example.ui.state.ForensicsViewModel
import com.example.ui.state.NetShieldViewModel
import com.example.ui.theme.CyberCyan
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
    TOOLS("tools", R.string.nav_tools, Icons.Rounded.Build, Icons.Outlined.Build)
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
    viewModel: NetShieldViewModel = viewModel(),
    forensicsViewModel: ForensicsViewModel = viewModel()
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

    val casesWithCounts by forensicsViewModel.casesWithCounts.collectAsStateWithLifecycle()
    val allCases by forensicsViewModel.allCases.collectAsStateWithLifecycle()
    val evidenceList by forensicsViewModel.evidenceList.collectAsStateWithLifecycle()
    val custodyEvents by forensicsViewModel.custodyEvents.collectAsStateWithLifecycle()
    val forensicsState by forensicsViewModel.uiState.collectAsStateWithLifecycle()
    var activeToolsTab by rememberSaveable { mutableStateOf(ToolsSubTab.CASES) }

    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val vaultLockManager = remember(context) { VaultLockManager(context.applicationContext) }
    var isDeviceSecure by remember { mutableStateOf(vaultLockManager.isDeviceSecure()) }
    var vaultLockEnabled by remember { mutableStateOf(vaultLockManager.isLockEnabled()) }
    var isVaultUnlocked by rememberSaveable {
        mutableStateOf(!(vaultLockManager.isLockEnabled() && vaultLockManager.isDeviceSecure()))
    }
    var pendingDisableLock by rememberSaveable { mutableStateOf(false) }

    val unlockLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            if (pendingDisableLock) {
                vaultLockManager.setLockEnabled(false)
                vaultLockEnabled = false
                pendingDisableLock = false
            }
            isVaultUnlocked = true
        } else {
            pendingDisableLock = false
        }
    }

    DisposableEffect(lifecycleOwner, vaultLockManager) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                val secureNow = vaultLockManager.isDeviceSecure()
                isDeviceSecure = secureNow
                if (!secureNow) {
                    isVaultUnlocked = true
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    val navigateTo: (NetShieldDestination) -> Unit = { dest ->
        navController.navigate(dest.route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    if (vaultLockEnabled && isDeviceSecure && !isVaultUnlocked) {
        VaultLockGate(
            onUnlock = {
                val intent = vaultLockManager.createUnlockIntent(
                    title = "فتح خزنة درع الشبكة",
                    description = "أكّد هويتك باستخدام البصمة أو رمز قفل الهاتف للوصول إلى القضايا والأدلة."
                )
                if (intent != null) {
                    pendingDisableLock = false
                    unlockLauncher.launch(intent)
                } else {
                    isVaultUnlocked = true
                }
            }
        )
        return
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 700.dp

        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
            containerColor = MaterialTheme.colorScheme.background,
            bottomBar = {
                Surface(color = MaterialTheme.colorScheme.surface) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .navigationBarsPadding()
                    ) {
                        if (!useRail) {
                            NavigationBar(
                                containerColor = MaterialTheme.colorScheme.surface,
                                tonalElevation = 0.dp,
                                windowInsets = WindowInsets(0, 0, 0, 0)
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
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.45f))
                        Text(
                            text = stringResource(R.string.developer_credit),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.9f),
                            textAlign = TextAlign.Center,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 5.dp)
                                .testTag("developer_credit_footer")
                        )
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
                                    onOpenForensicsLab = {
                                        activeToolsTab = ToolsSubTab.CASES
                                        navigateTo(NetShieldDestination.TOOLS)
                                    },
                                    vaultLockEnabled = vaultLockEnabled,
                                    isDeviceSecure = isDeviceSecure,
                                    onToggleVaultLock = { enable ->
                                        if (enable) {
                                            if (vaultLockManager.isDeviceSecure()) {
                                                vaultLockManager.setLockEnabled(true)
                                                vaultLockEnabled = true
                                            }
                                        } else {
                                            val confirmIntent = vaultLockManager.createUnlockIntent(
                                                title = "تعطيل قفل الخزنة",
                                                description = "أكّد هويتك لتعطيل قفل تطبيق درع الشبكة."
                                            )
                                            if (confirmIntent != null) {
                                                pendingDisableLock = true
                                                unlockLauncher.launch(confirmIntent)
                                            } else {
                                                vaultLockManager.setLockEnabled(false)
                                                vaultLockEnabled = false
                                            }
                                        }
                                    },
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
                                    activeTab = activeToolsTab,
                                    onSelectTab = { activeToolsTab = it },
                                    casesWithCounts = casesWithCounts,
                                    allCases = allCases,
                                    evidenceList = evidenceList,
                                    custodyEvents = custodyEvents,
                                    forensicsState = forensicsState,
                                    onCreateCase = forensicsViewModel::createCase,
                                    onUpdateCase = forensicsViewModel::updateCase,
                                    onToggleArchiveCase = forensicsViewModel::setCaseArchived,
                                    onDeleteCase = forensicsViewModel::deleteCaseControlled,
                                    onSelectCaseFilter = forensicsViewModel::setCaseFilter,
                                    onOpenEvidenceForCase = { caseId ->
                                        forensicsViewModel.setCaseFilter(caseId)
                                        activeToolsTab = ToolsSubTab.EVIDENCE
                                    },
                                    onOpenCustodyForCase = { caseId ->
                                        forensicsViewModel.setCaseFilter(caseId)
                                        activeToolsTab = ToolsSubTab.CUSTODY
                                    },
                                    onOpenCustodyForEvidence = { caseId, evidenceId ->
                                        forensicsViewModel.setEvidenceFilter(caseId, evidenceId)
                                        activeToolsTab = ToolsSubTab.CUSTODY
                                    },
                                    onInspectPickedFile = forensicsViewModel::inspectPickedFile,
                                    onClearPendingInspection = forensicsViewModel::clearPendingInspection,
                                    onRegisterEvidence = forensicsViewModel::registerEvidence,
                                    onUpdateEvidence = forensicsViewModel::updateEvidence,
                                    onVerifyEvidence = forensicsViewModel::verifyEvidenceIntegrity,
                                    onDeleteEvidence = forensicsViewModel::deleteEvidenceControlled,
                                    onAppendCustodyEvent = forensicsViewModel::appendCustodyEvent,
                                    onVerifyCustodyChain = forensicsViewModel::verifyChain,
                                    onSignChainHead = forensicsViewModel::signChainHead,
                                    onExportCustodyJson = forensicsViewModel::exportCustodyJson,
                                    onClearExportedJson = forensicsViewModel::clearExportedJson,
                                    onExportCaseDossier = forensicsViewModel::exportCaseDossier,
                                    onExportCasePdf = forensicsViewModel::exportCasePdf,
                                    onClearExportedDossier = forensicsViewModel::clearExportedDossier,
                                    onAnalyzeDiskImage = forensicsViewModel::analyzeDiskImage,
                                    onLoadHexSlice = forensicsViewModel::loadHexSlice,
                                    onClearForensicsFeedback = forensicsViewModel::clearFeedback,
                                    onRunCorrelation = { forensicsViewModel.runCorrelation(findings) },
                                    onInspectFat32Entry = forensicsViewModel::inspectFat32Entry,
                                    onInspectExFatEntry = forensicsViewModel::inspectExFatEntry,
                                    onInspectNtfsEntry = forensicsViewModel::inspectNtfsEntry,
                                    onInspectZipEntry = forensicsViewModel::inspectZipEntry,
                                    onInspectSignatureHit = forensicsViewModel::inspectSignatureHit,
                                    onExportExtractedFile = forensicsViewModel::exportExtractedFile,
                                    onClearInspectedFile = forensicsViewModel::clearInspectedFile,
                                    onCreateLogicalArchive = forensicsViewModel::runLogicalAcquisition,
                                    onCollectDiagnosticSnapshot = { destUri, fileName ->
                                        forensicsViewModel.collectDiagnosticSnapshotZip(
                                            destZipUri = destUri,
                                            archiveFileName = fileName,
                                            snapshot = snapshot,
                                            scopeState = scopeState,
                                            findings = findings,
                                            scanHistory = history
                                        )
                                    },
                                    onRegisterArchiveAsEvidence = { uri ->
                                        forensicsViewModel.inspectPickedFile(uri)
                                        activeToolsTab = ToolsSubTab.EVIDENCE
                                    },
                                    scopeState = scopeState,
                                    cryptoState = cryptoState,
                                    gatewayIp = snapshot.gatewayIp,
                                    records = history,
                                    onScopeInputChange = viewModel::updateScopeInput,
                                    onToggleEnforced = viewModel::setScopeEnforced,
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
                    }
                }
            }
        }
    }
}

@Composable
private fun VaultLockGate(onUnlock: () -> Unit) {
    Surface(
        color = MaterialTheme.colorScheme.background,
        modifier = Modifier.fillMaxSize()
    ) {
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp)
        ) {
            Card(
                shape = RoundedCornerShape(24.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
                border = BorderStroke(1.dp, CyberCyan.copy(alpha = 0.45f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 420.dp)
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                    modifier = Modifier.padding(28.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Lock,
                        contentDescription = stringResource(R.string.app_name),
                        tint = CyberCyan,
                        modifier = Modifier.size(52.dp)
                    )
                    Text(
                        text = "خزنة درع الشبكة مقفلة",
                        style = MaterialTheme.typography.headlineSmall.copy(fontWeight = FontWeight.Bold),
                        color = MaterialTheme.colorScheme.onSurface,
                        textAlign = TextAlign.Center
                    )
                    Text(
                        text = "القضايا والأدلة وسلسلة الحيازة محمية بقفل النظام. أكّد هويتك للمتابعة.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Button(
                        onClick = onUnlock,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("vault_unlock_button")
                    ) {
                        Icon(Icons.Rounded.LockOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("فتح الخزنة")
                    }
                }
            }
        }
    }
}

