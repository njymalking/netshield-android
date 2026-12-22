package com.example.ui.state

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.crypto.CryptoLabEngine
import com.example.data.crypto.PasswordAnalysis
import com.example.data.defense.AppRiskAuditor
import com.example.data.defense.AuditedApp
import com.example.data.defense.DeviceIntegrityDetector
import com.example.data.defense.DeviceIntegrityReport
import com.example.data.defense.WifiAuditReport
import com.example.data.defense.WifiSecurityAuditor
import com.example.data.local.ChecklistPreferences
import com.example.data.local.FindingEntity
import com.example.data.local.FindingsRepository
import com.example.data.local.NetShieldDatabase
import com.example.data.local.RiskLevel
import com.example.data.local.ScanHistoryRepository
import com.example.data.local.ScanRecord
import com.example.data.local.ScanType
import com.example.data.network.DeviceSecurityMonitor
import com.example.data.network.DnsLookupResult
import com.example.data.network.NetworkDiagnosticsEngine
import com.example.data.network.NetworkSnapshot
import com.example.data.network.PortScanResult
import com.example.data.network.ReachabilityResult
import com.example.data.network.SslInspectionResult
import com.example.vpn.FirewallStateHolder
import com.example.vpn.FirewallUiState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import com.example.data.recon.BannerGrabResult
import com.example.data.recon.BannerGrabber
import com.example.data.recon.HttpAuditResult
import com.example.data.recon.HttpSecurityChecker
import com.example.data.recon.PriorityScoring
import com.example.data.recon.ReportExporter
import com.example.data.recon.ScopeGuard
import com.example.data.recon.ThreatIntelClient
import com.example.data.recon.ThreatIntelResult
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class ScannerTool(val labelAr: String) {
    REACHABILITY("الاتصال"),
    PORTS("المنافذ"),
    HTTP_HEADERS("HTTP"),
    SSL("SSL/TLS"),
    BANNER("البانر"),
    DNS("DNS")
}

data class ScannerUiState(
    val selectedTool: ScannerTool = ScannerTool.REACHABILITY,
    val hostInput: String = "",
    val isScanning: Boolean = false,
    val scanProgress: Float = 0f,
    val progressLabel: String = "",
    val errorMessage: String? = null,
    val reachabilityResult: ReachabilityResult? = null,
    val portScanResult: PortScanResult? = null,
    val httpAuditResult: HttpAuditResult? = null,
    val bannerResult: BannerGrabResult? = null,
    val sslResult: SslInspectionResult? = null,
    val dnsResult: DnsLookupResult? = null,
    val findingsSavedCount: Int = 0
)

data class ScopeUiState(
    val enforced: Boolean = true,
    val allowedTargets: List<String> = emptyList(),
    val input: String = "",
    val error: String? = null
)

data class ThreatIntelUiState(
    val cveInput: String = "CVE-2024-3094",
    val isLoading: Boolean = false,
    val error: String? = null,
    val result: ThreatIntelResult? = null,
    val savedConfirmation: String? = null
)

data class CryptoUiState(
    val passwordInput: String = "",
    val passwordAnalysis: PasswordAnalysis = CryptoLabEngine.analyzePassword(""),
    val generatedLength: Int = 18,
    val includeUpper: Boolean = true,
    val includeDigits: Boolean = true,
    val includeSymbols: Boolean = true,
    val hashInput: String = "",
    val hashAlgorithm: String = "SHA-256",
    val computedHash: String = "",
    val expectedHash: String = "",
    val completedGuideIds: Set<String> = emptySet()
)

class NetShieldViewModel(application: Application) : AndroidViewModel(application) {

    private val db = NetShieldDatabase.getInstance(application.applicationContext)
    private val securityMonitor = DeviceSecurityMonitor(application.applicationContext)
    private val checklistPrefs = ChecklistPreferences(application.applicationContext)
    private val scopeGuard = ScopeGuard(application.applicationContext)
    private val historyRepo = ScanHistoryRepository(db.scanRecordDao())
    private val findingsRepo = FindingsRepository(db.findingDao())

    private val _snapshot = MutableStateFlow(securityMonitor.captureSnapshot())
    val snapshot: StateFlow<NetworkSnapshot> = _snapshot.asStateFlow()

    private val _scannerState = MutableStateFlow(ScannerUiState())
    val scannerState: StateFlow<ScannerUiState> = _scannerState.asStateFlow()

    private val _scopeState = MutableStateFlow(
        ScopeUiState(
            enforced = scopeGuard.isEnforced(),
            allowedTargets = scopeGuard.getAllowlist()
        )
    )
    val scopeState: StateFlow<ScopeUiState> = _scopeState.asStateFlow()

    private val _intelState = MutableStateFlow(ThreatIntelUiState())
    val intelState: StateFlow<ThreatIntelUiState> = _intelState.asStateFlow()

    private val _cryptoState = MutableStateFlow(
        CryptoUiState(completedGuideIds = checklistPrefs.loadCompletedIds())
    )
    val cryptoState: StateFlow<CryptoUiState> = _cryptoState.asStateFlow()

    private val _integrityReport = MutableStateFlow(
        DeviceIntegrityDetector.scan(application.applicationContext)
    )
    val integrityReport: StateFlow<DeviceIntegrityReport> = _integrityReport.asStateFlow()

    private val _auditedApps = MutableStateFlow<List<AuditedApp>>(emptyList())
    val auditedApps: StateFlow<List<AuditedApp>> = _auditedApps.asStateFlow()

    private val _isAuditingApps = MutableStateFlow(false)
    val isAuditingApps: StateFlow<Boolean> = _isAuditingApps.asStateFlow()

    private val _wifiReport = MutableStateFlow<WifiAuditReport?>(null)
    val wifiReport: StateFlow<WifiAuditReport?> = _wifiReport.asStateFlow()

    private val _isScanningWifi = MutableStateFlow(false)
    val isScanningWifi: StateFlow<Boolean> = _isScanningWifi.asStateFlow()

    private val _wifiFindingsSaved = MutableStateFlow(0)
    val wifiFindingsSaved: StateFlow<Int> = _wifiFindingsSaved.asStateFlow()

    val firewallState: StateFlow<FirewallUiState> = FirewallStateHolder.state

    init {
        FirewallStateHolder.init(application.applicationContext)
    }

    val scanHistory: StateFlow<List<ScanRecord>> = historyRepo.allRecords.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    val findings: StateFlow<List<FindingEntity>> = findingsRepo.allFindings.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    fun refreshSnapshot() {
        _snapshot.value = securityMonitor.captureSnapshot()
    }

    fun runIntegrityScan() {
        viewModelScope.launch {
            val report = withContext(Dispatchers.IO) {
                DeviceIntegrityDetector.scan(getApplication<Application>().applicationContext)
            }
            _integrityReport.value = report
        }
    }

    fun runAppAudit() {
        if (_isAuditingApps.value) return
        _isAuditingApps.value = true
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                AppRiskAuditor.auditLaunchableApps(getApplication<Application>().applicationContext)
            }
            _auditedApps.value = result
            _isAuditingApps.value = false
        }
    }

    fun addBlockedDomain(domain: String): Boolean =
        FirewallStateHolder.addBlockedDomain(getApplication<Application>().applicationContext, domain)

    fun removeBlockedDomain(domain: String) =
        FirewallStateHolder.removeBlockedDomain(getApplication<Application>().applicationContext, domain)

    fun addBlockedIp(ip: String): Boolean =
        FirewallStateHolder.addBlockedIp(getApplication<Application>().applicationContext, ip)

    fun removeBlockedIp(ip: String) =
        FirewallStateHolder.removeBlockedIp(getApplication<Application>().applicationContext, ip)

    fun clearPacketLogs() = FirewallStateHolder.clearLogs()

    fun runWifiAudit() {
        if (_isScanningWifi.value) return
        _isScanningWifi.value = true
        _wifiFindingsSaved.value = 0
        viewModelScope.launch {
            val report = withContext(Dispatchers.IO) {
                WifiSecurityAuditor.scanPassive(getApplication<Application>().applicationContext)
            }
            _wifiReport.value = report
            _isScanningWifi.value = false
        }
    }

    fun saveWifiFindings() {
        val nets = _wifiReport.value?.networks ?: return
        val generated = WifiSecurityAuditor.toFindings(nets)
        if (generated.isEmpty()) return
        viewModelScope.launch {
            findingsRepo.upsertAll(generated)
            _wifiFindingsSaved.value = generated.size
        }
    }

    // ── Scope Guard Actions ──
    fun updateScopeInput(value: String) {
        _scopeState.update { it.copy(input = value, error = null) }
    }

    fun setScopeEnforced(@Suppress("UNUSED_PARAMETER") enforced: Boolean) {
        scopeGuard.setEnforced(true)
        _scopeState.update { it.copy(enforced = true) }
    }

    fun addScopeTarget(raw: String = _scopeState.value.input) {
        scopeGuard.addTarget(raw)
            .onSuccess {
                _scopeState.update { s ->
                    s.copy(
                        allowedTargets = scopeGuard.getAllowlist(),
                        input = if (raw == s.input) "" else s.input,
                        error = null
                    )
                }
            }
            .onFailure { err ->
                _scopeState.update { it.copy(error = err.message) }
            }
    }

    fun removeScopeTarget(target: String) {
        scopeGuard.removeTarget(target)
        _scopeState.update { it.copy(allowedTargets = scopeGuard.getAllowlist()) }
    }

    // ── Scanner Actions ──
    fun selectScannerTool(tool: ScannerTool) {
        _scannerState.update { it.copy(selectedTool = tool, errorMessage = null, findingsSavedCount = 0) }
    }

    fun updateHostInput(value: String) {
        _scannerState.update { it.copy(hostInput = value, errorMessage = null, findingsSavedCount = 0) }
    }

    fun useGatewayHost() {
        val gw = _snapshot.value.gatewayIp
        if (gw.isNotBlank() && gw != "—") {
            _scannerState.update { it.copy(hostInput = gw, errorMessage = null) }
        }
    }

    fun runSelectedScan() {
        val current = _scannerState.value
        if (current.isScanning) return

        val rawHost = current.hostInput.trim()
        if (rawHost.isEmpty()) {
            _scannerState.update { it.copy(errorMessage = "يرجى إدخال اسم نطاق أو عنوان IP.") }
            return
        }

        val normalized = scopeGuard.normalizeTarget(rawHost)
        if (!scopeGuard.isValidTargetSyntax(normalized)) {
            _scannerState.update { it.copy(errorMessage = "صيغة الهدف غير صالحة. أدخل نطاقاً أو عنوان IP فقط.") }
            return
        }
        if (!scopeGuard.isAllowed(normalized)) {
            _scannerState.update {
                it.copy(
                    errorMessage = "الهدف ($normalized) خارج النطاق المصرح به (Scope Guard). أضفه من تبويب النطاق أولاً."
                )
            }
            return
        }

        _scannerState.update {
            it.copy(
                isScanning = true,
                scanProgress = 0f,
                progressLabel = "جاري الاتصال والتحليل…",
                errorMessage = null,
                findingsSavedCount = 0
            )
        }

        viewModelScope.launch {
            when (current.selectedTool) {
                ScannerTool.REACHABILITY -> {
                    NetworkDiagnosticsEngine.checkReachability(normalized).onSuccess { data ->
                        _scannerState.update { it.copy(isScanning = false, reachabilityResult = data, progressLabel = "") }
                        val details = buildString {
                            appendLine("النطاق: ${data.host}")
                            appendLine("عناوين IP: ${data.resolvedIps.joinToString(", ")}")
                            appendLine("زمن DNS: ${data.dnsLatencyMs} ms")
                            if (data.reachedPort != null) {
                                appendLine("المنفذ المستجيب: ${data.reachedPort}/TCP")
                                appendLine("زمن الاتصال: ${data.tcpLatencyMs} ms")
                            }
                        }.trim()
                        saveScan(ScanType.REACHABILITY, data.host, data.summary, details, data.riskLevel, data.tcpLatencyMs)
                    }.onFailure { err ->
                        _scannerState.update { it.copy(isScanning = false, errorMessage = mapNetworkError(err), progressLabel = "") }
                    }
                }

                ScannerTool.PORTS -> {
                    val total = NetworkDiagnosticsEngine.commonPorts.size
                    NetworkDiagnosticsEngine.scanCommonPorts(normalized) { done, all ->
                        _scannerState.update {
                            it.copy(
                                scanProgress = if (all > 0) done.toFloat() / all else 0f,
                                progressLabel = "تم فحص $done من $all منفذاً"
                            )
                        }
                    }.onSuccess { data ->
                        val generated = data.items.filter { it.isOpen && it.spec.isSensitive }.map { open ->
                            val isCritPort = open.spec.port in listOf(23, 445, 3389, 3306)
                            val cvss = if (isCritPort) 8.2 else 5.3
                            val score = PriorityScoring.priorityScore(cvss, kev = false, epss = 0.0, confidence = "verified")
                            val ev = "OPEN_PORT ${data.host}:${open.spec.port}/tcp (${open.spec.service}) ${open.latencyMs}ms"
                            FindingEntity(
                                id = "port:${data.host}:${open.spec.port}",
                                host = data.host,
                                port = open.spec.port,
                                source = "port-scan",
                                title = "منفذ حسّاس مفتوح: ${open.spec.port}/TCP (${open.spec.service})",
                                description = open.spec.note,
                                remediation = "أغلق المنفذ إن لم يكن مطلوباً أو قيّد الوصول إليه بجدار حماية/VPN.",
                                cvss = cvss,
                                confidence = "verified",
                                severity = PriorityScoring.severityFromCvss(cvss),
                                status = "open",
                                priorityScore = score,
                                priorityTier = PriorityScoring.priorityTier(score),
                                evidenceCommand = "TCP connect ${data.host}:${open.spec.port}",
                                evidenceSha256 = PriorityScoring.sha256(ev)
                            )
                        }
                        if (generated.isNotEmpty()) findingsRepo.upsertAll(generated)

                        _scannerState.update {
                            it.copy(
                                isScanning = false,
                                scanProgress = 1f,
                                portScanResult = data,
                                progressLabel = "",
                                findingsSavedCount = generated.size
                            )
                        }
                        val openList = data.items.filter { it.isOpen }
                        val details = buildString {
                            appendLine("الهدف: ${data.host} (${data.resolvedIp})")
                            appendLine("المنافذ المفحوصة: $total | المدة: ${data.durationMs} ms")
                            if (openList.isEmpty()) appendLine("لا توجد منافذ مفتوحة.")
                            else openList.forEach { appendLine("- ${it.spec.port}/TCP (${it.spec.service}): ${it.spec.note}") }
                        }.trim()
                        saveScan(ScanType.PORT_SCAN, data.host, data.summary, details, data.riskLevel, data.durationMs)
                    }.onFailure { err ->
                        _scannerState.update { it.copy(isScanning = false, errorMessage = mapNetworkError(err), progressLabel = "") }
                    }
                }

                ScannerTool.HTTP_HEADERS -> {
                    HttpSecurityChecker.inspect(normalized).onSuccess { data ->
                        if (data.findings.isNotEmpty()) findingsRepo.upsertAll(data.findings)
                        _scannerState.update {
                            it.copy(
                                isScanning = false,
                                httpAuditResult = data,
                                progressLabel = "",
                                findingsSavedCount = data.findings.size
                            )
                        }
                        val details = buildString {
                            appendLine("URL: ${data.url} | HTTP ${data.statusCode} | ${data.latencyMs} ms")
                            data.serverBanner?.let { appendLine("Server: $it") }
                            data.headers.forEach { h ->
                                appendLine("- ${h.name}: ${if (h.present) h.value else "مفقودة"}")
                            }
                        }.trim()
                        saveScan(ScanType.HTTP_HEADERS, data.host, data.summary, details, data.riskLevel, data.latencyMs)
                    }.onFailure { err ->
                        _scannerState.update { it.copy(isScanning = false, errorMessage = mapNetworkError(err), progressLabel = "") }
                    }
                }

                ScannerTool.BANNER -> {
                    BannerGrabber.grab(normalized).onSuccess { data ->
                        if (data.findings.isNotEmpty()) findingsRepo.upsertAll(data.findings)
                        _scannerState.update {
                            it.copy(
                                isScanning = false,
                                bannerResult = data,
                                progressLabel = "",
                                findingsSavedCount = data.findings.size
                            )
                        }
                        val details = if (data.items.isEmpty()) "لا توجد بانرات مكشوفة."
                        else data.items.joinToString("\n") { "${it.port}/${it.service}: ${it.banner}" }
                        saveScan(ScanType.BANNER, data.host, data.summary, details, data.riskLevel)
                    }.onFailure { err ->
                        _scannerState.update { it.copy(isScanning = false, errorMessage = mapNetworkError(err), progressLabel = "") }
                    }
                }

                ScannerTool.SSL -> {
                    NetworkDiagnosticsEngine.inspectSslTls(normalized).onSuccess { data ->
                        var saved = 0
                        if (data.riskLevel == RiskLevel.HIGH || data.riskLevel == RiskLevel.WARNING) {
                            val cvss = if (data.riskLevel == RiskLevel.HIGH) 8.1 else 4.8
                            val score = PriorityScoring.priorityScore(cvss, kev = false, epss = 0.0, confidence = "verified")
                            val ev = "TLS ${data.host} protocol=${data.protocol} validUntil=${data.validUntil} days=${data.daysRemaining}"
                            findingsRepo.upsert(
                                FindingEntity(
                                    id = "tls:${data.host}",
                                    host = data.host,
                                    port = 443,
                                    source = "tls",
                                    title = "ملاحظة أمان شهادة SSL/TLS على ${data.host}",
                                    description = data.summary,
                                    remediation = "جدّد الشهادة قبل انتهائها وفعّل TLS 1.3 مع خوارزميات حديثة.",
                                    cvss = cvss,
                                    confidence = "verified",
                                    severity = PriorityScoring.severityFromCvss(cvss),
                                    status = "open",
                                    priorityScore = score,
                                    priorityTier = PriorityScoring.priorityTier(score),
                                    evidenceCommand = "TLS handshake ${data.host}:443",
                                    evidenceSha256 = PriorityScoring.sha256(ev)
                                )
                            )
                            saved = 1
                        }
                        _scannerState.update {
                            it.copy(
                                isScanning = false,
                                sslResult = data,
                                progressLabel = "",
                                findingsSavedCount = saved
                            )
                        }
                        val details = buildString {
                            appendLine("النطاق: ${data.host}")
                            appendLine("البروتوكول: ${data.protocol}")
                            appendLine("خوارزمية التشفير: ${data.cipherSuite}")
                            appendLine("الجهة المُصدرة: ${data.issuer}")
                            appendLine("الصلاحية: ${data.validFrom} ← ${data.validUntil} (${data.daysRemaining} يوم)")
                        }.trim()
                        saveScan(ScanType.SSL_TLS, data.host, data.summary, details, data.riskLevel)
                    }.onFailure { err ->
                        _scannerState.update { it.copy(isScanning = false, errorMessage = mapNetworkError(err), progressLabel = "") }
                    }
                }

                ScannerTool.DNS -> {
                    NetworkDiagnosticsEngine.lookupDns(normalized, _snapshot.value.dnsServers).onSuccess { data ->
                        _scannerState.update { it.copy(isScanning = false, dnsResult = data, progressLabel = "") }
                        val details = buildString {
                            appendLine("النطاق: ${data.host} | ${data.latencyMs} ms")
                            appendLine("IPv4: ${data.ipv4Addresses.ifEmpty { listOf("—") }.joinToString(", ")}")
                            appendLine("IPv6: ${data.ipv6Addresses.ifEmpty { listOf("—") }.joinToString(", ")}")
                        }.trim()
                        saveScan(ScanType.DNS_LOOKUP, data.host, data.summary, details, data.riskLevel, data.latencyMs)
                    }.onFailure { err ->
                        _scannerState.update { it.copy(isScanning = false, errorMessage = mapNetworkError(err), progressLabel = "") }
                    }
                }
            }
        }
    }

    // ── Threat Intel Actions ──
    fun updateCveInput(value: String) {
        _intelState.update { it.copy(cveInput = value, error = null, savedConfirmation = null) }
    }

    fun lookupCve() {
        val current = _intelState.value
        if (current.isLoading) return
        _intelState.update { it.copy(isLoading = true, error = null, savedConfirmation = null) }
        viewModelScope.launch {
            ThreatIntelClient.lookupCve(current.cveInput)
                .onSuccess { res ->
                    _intelState.update { it.copy(isLoading = false, result = res) }
                }
                .onFailure { err ->
                    _intelState.update { it.copy(isLoading = false, error = mapNetworkError(err)) }
                }
        }
    }

    fun saveIntelFinding(res: ThreatIntelResult) {
        viewModelScope.launch {
            findingsRepo.upsert(res.toFindingEntity())
            _intelState.update { it.copy(savedConfirmation = "تم حفظ ${res.cveId} في سجل الثغرات (${res.priorityTier}).") }
        }
    }

    // ── Findings Management & Reports ──
    fun updateFindingStatus(id: String, status: String) {
        viewModelScope.launch { findingsRepo.updateStatus(id, status) }
    }

    fun deleteFinding(id: String) {
        viewModelScope.launch { findingsRepo.deleteById(id) }
    }

    fun clearAllFindings() {
        viewModelScope.launch { findingsRepo.clearAll() }
    }

    fun buildHtmlReport(): String = ReportExporter.generateHtmlReport(
        findings = findings.value,
        scopeTargets = scopeGuard.getAllowlist()
    )

    fun buildSarifReport(): String = ReportExporter.generateSarifReport(findings.value)

    // ── Crypto Lab Actions ──
    fun updatePasswordInput(value: String) {
        _cryptoState.update {
            it.copy(passwordInput = value, passwordAnalysis = CryptoLabEngine.analyzePassword(value))
        }
    }

    fun updatePasswordOptions(
        length: Int = _cryptoState.value.generatedLength,
        includeUpper: Boolean = _cryptoState.value.includeUpper,
        includeDigits: Boolean = _cryptoState.value.includeDigits,
        includeSymbols: Boolean = _cryptoState.value.includeSymbols
    ) {
        _cryptoState.update {
            it.copy(
                generatedLength = length,
                includeUpper = includeUpper,
                includeDigits = includeDigits,
                includeSymbols = includeSymbols
            )
        }
    }

    fun generateStrongPassword() {
        val state = _cryptoState.value
        val pwd = CryptoLabEngine.generatePassword(
            length = state.generatedLength,
            includeUppercase = state.includeUpper,
            includeDigits = state.includeDigits,
            includeSymbols = state.includeSymbols
        )
        _cryptoState.update {
            it.copy(passwordInput = pwd, passwordAnalysis = CryptoLabEngine.analyzePassword(pwd))
        }
    }

    fun updateHashInput(value: String) {
        _cryptoState.update {
            it.copy(hashInput = value, computedHash = CryptoLabEngine.computeHash(value, it.hashAlgorithm))
        }
    }

    fun selectHashAlgorithm(algo: String) {
        _cryptoState.update {
            it.copy(hashAlgorithm = algo, computedHash = CryptoLabEngine.computeHash(it.hashInput, algo))
        }
    }

    fun updateExpectedHash(value: String) {
        _cryptoState.update { it.copy(expectedHash = value) }
    }

    fun toggleGuideCompleted(id: String) {
        val currentlyDone = _cryptoState.value.completedGuideIds.contains(id)
        checklistPrefs.setCompleted(id, !currentlyDone)
        _cryptoState.update {
            val next = it.completedGuideIds.toMutableSet()
            if (currentlyDone) next.remove(id) else next.add(id)
            it.copy(completedGuideIds = next)
        }
    }

    // ── History Actions ──
    fun deleteScanRecord(id: Long) {
        viewModelScope.launch { historyRepo.deleteById(id) }
    }

    fun clearAllHistory() {
        viewModelScope.launch { historyRepo.clearAll() }
    }

    private suspend fun saveScan(
        type: ScanType,
        target: String,
        summary: String,
        details: String,
        risk: RiskLevel,
        latencyMs: Long = -1L
    ) {
        historyRepo.save(
            ScanRecord(
                type = type.name,
                target = target,
                summary = summary,
                details = details,
                riskLevel = risk.name,
                latencyMs = latencyMs
            )
        )
    }

    private fun mapNetworkError(err: Throwable): String {
        val msg = err.localizedMessage ?: ""
        return when {
            err is IllegalArgumentException -> msg
            err is java.net.UnknownHostException -> "تعذّر تحليل اسم النطاق. تحقق من العنوان أو اتصال الإنترنت."
            err is java.net.SocketTimeoutException -> "انتهت مهلة الاتصال بالخادم."
            err is javax.net.ssl.SSLHandshakeException -> "فشلت مصافحة SSL/TLS: الشهادة غير موثوقة أو النطاق لا يطابق."
            msg.isNotBlank() -> "تعذّر إتمام الطلب: $msg"
            else -> "حدث خطأ غير متوقع."
        }
    }
}
