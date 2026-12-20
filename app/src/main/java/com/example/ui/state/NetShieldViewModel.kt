package com.example.ui.state

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.crypto.CryptoLabEngine
import com.example.data.crypto.PasswordAnalysis
import com.example.data.local.ChecklistPreferences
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
    SSL("SSL/TLS"),
    DNS("DNS")
}

data class ScannerUiState(
    val selectedTool: ScannerTool = ScannerTool.REACHABILITY,
    val hostInput: String = "cloudflare.com",
    val isScanning: Boolean = false,
    val scanProgress: Float = 0f,
    val progressLabel: String = "",
    val errorMessage: String? = null,
    val reachabilityResult: ReachabilityResult? = null,
    val portScanResult: PortScanResult? = null,
    val sslResult: SslInspectionResult? = null,
    val dnsResult: DnsLookupResult? = null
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

    private val securityMonitor = DeviceSecurityMonitor(application.applicationContext)
    private val checklistPrefs = ChecklistPreferences(application.applicationContext)
    private val historyRepo = ScanHistoryRepository(
        NetShieldDatabase.getInstance(application.applicationContext).scanRecordDao()
    )

    private val _snapshot = MutableStateFlow(securityMonitor.captureSnapshot())
    val snapshot: StateFlow<NetworkSnapshot> = _snapshot.asStateFlow()

    private val _scannerState = MutableStateFlow(ScannerUiState())
    val scannerState: StateFlow<ScannerUiState> = _scannerState.asStateFlow()

    private val _cryptoState = MutableStateFlow(
        CryptoUiState(completedGuideIds = checklistPrefs.loadCompletedIds())
    )
    val cryptoState: StateFlow<CryptoUiState> = _cryptoState.asStateFlow()

    val scanHistory: StateFlow<List<ScanRecord>> = historyRepo.allRecords.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    fun refreshSnapshot() {
        _snapshot.value = securityMonitor.captureSnapshot()
    }

    fun selectScannerTool(tool: ScannerTool) {
        _scannerState.update { it.copy(selectedTool = tool, errorMessage = null) }
    }

    fun updateHostInput(value: String) {
        _scannerState.update { it.copy(hostInput = value, errorMessage = null) }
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

        _scannerState.update {
            it.copy(
                isScanning = true,
                scanProgress = 0f,
                progressLabel = "جاري الاتصال والتحليل…",
                errorMessage = null
            )
        }

        viewModelScope.launch {
            when (current.selectedTool) {
                ScannerTool.REACHABILITY -> {
                    val result = NetworkDiagnosticsEngine.checkReachability(rawHost)
                    result.onSuccess { data ->
                        _scannerState.update {
                            it.copy(isScanning = false, reachabilityResult = data, progressLabel = "")
                        }
                        val details = buildString {
                            appendLine("النطاق: ${data.host}")
                            appendLine("عناوين IP: ${data.resolvedIps.joinToString(", ")}")
                            appendLine("زمن DNS: ${data.dnsLatencyMs} ms")
                            if (data.reachedPort != null) {
                                appendLine("المنفذ المستجيب: ${data.reachedPort}/TCP")
                                appendLine("زمن الاتصال: ${data.tcpLatencyMs} ms")
                            }
                        }.trim()
                        saveScan(
                            type = ScanType.REACHABILITY,
                            target = data.host,
                            summary = data.summary,
                            details = details,
                            risk = data.riskLevel,
                            latencyMs = data.tcpLatencyMs
                        )
                    }.onFailure { err ->
                        _scannerState.update {
                            it.copy(
                                isScanning = false,
                                errorMessage = mapNetworkError(err),
                                progressLabel = ""
                            )
                        }
                    }
                }

                ScannerTool.PORTS -> {
                    val total = NetworkDiagnosticsEngine.commonPorts.size
                    val result = NetworkDiagnosticsEngine.scanCommonPorts(rawHost) { done, all ->
                        val frac = if (all > 0) done.toFloat() / all else 0f
                        _scannerState.update {
                            it.copy(
                                scanProgress = frac,
                                progressLabel = "تم فحص $done من $all منفذاً"
                            )
                        }
                    }
                    result.onSuccess { data ->
                        _scannerState.update {
                            it.copy(
                                isScanning = false,
                                scanProgress = 1f,
                                portScanResult = data,
                                progressLabel = ""
                            )
                        }
                        val openList = data.items.filter { it.isOpen }
                        val details = buildString {
                            appendLine("الهدف: ${data.host} (${data.resolvedIp})")
                            appendLine("عدد المنافذ المفحوصة: $total")
                            appendLine("المدة الكلية: ${data.durationMs} ms")
                            if (openList.isEmpty()) {
                                appendLine("لا توجد منافذ مفتوحة.")
                            } else {
                                appendLine("المنافذ المفتوحة:")
                                openList.forEach {
                                    appendLine("- ${it.spec.port}/TCP (${it.spec.service}): ${it.spec.note}")
                                }
                            }
                        }.trim()
                        saveScan(
                            type = ScanType.PORT_SCAN,
                            target = data.host,
                            summary = data.summary,
                            details = details,
                            risk = data.riskLevel,
                            latencyMs = data.durationMs
                        )
                    }.onFailure { err ->
                        _scannerState.update {
                            it.copy(
                                isScanning = false,
                                errorMessage = mapNetworkError(err),
                                progressLabel = ""
                            )
                        }
                    }
                }

                ScannerTool.SSL -> {
                    val result = NetworkDiagnosticsEngine.inspectSslTls(rawHost)
                    result.onSuccess { data ->
                        _scannerState.update {
                            it.copy(isScanning = false, sslResult = data, progressLabel = "")
                        }
                        val details = buildString {
                            appendLine("النطاق: ${data.host}")
                            appendLine("البروتوكول: ${data.protocol}")
                            appendLine("خوارزمية التشفير: ${data.cipherSuite}")
                            appendLine("الجهة المُصدرة: ${data.issuer}")
                            appendLine("الموضوع: ${data.subject}")
                            appendLine("الصلاحية: ${data.validFrom} ← ${data.validUntil}")
                            appendLine("الأيام المتبقية: ${data.daysRemaining}")
                            appendLine("أسماء بديلة (SAN): ${data.sanCount}")
                        }.trim()
                        saveScan(
                            type = ScanType.SSL_TLS,
                            target = data.host,
                            summary = data.summary,
                            details = details,
                            risk = data.riskLevel
                        )
                    }.onFailure { err ->
                        _scannerState.update {
                            it.copy(
                                isScanning = false,
                                errorMessage = mapNetworkError(err),
                                progressLabel = ""
                            )
                        }
                    }
                }

                ScannerTool.DNS -> {
                    val result = NetworkDiagnosticsEngine.lookupDns(
                        rawHost = rawHost,
                        systemDns = _snapshot.value.dnsServers
                    )
                    result.onSuccess { data ->
                        _scannerState.update {
                            it.copy(isScanning = false, dnsResult = data, progressLabel = "")
                        }
                        val details = buildString {
                            appendLine("النطاق: ${data.host}")
                            appendLine("زمن الاستعلام: ${data.latencyMs} ms")
                            appendLine("سجلات IPv4: ${data.ipv4Addresses.ifEmpty { listOf("—") }.joinToString(", ")}")
                            appendLine("سجلات IPv6: ${data.ipv6Addresses.ifEmpty { listOf("—") }.joinToString(", ")}")
                            if (data.systemDnsLabels.isNotEmpty()) {
                                appendLine("خوادم DNS النشطة:")
                                data.systemDnsLabels.forEach { appendLine("- $it") }
                            }
                        }.trim()
                        saveScan(
                            type = ScanType.DNS_LOOKUP,
                            target = data.host,
                            summary = data.summary,
                            details = details,
                            risk = data.riskLevel,
                            latencyMs = data.latencyMs
                        )
                    }.onFailure { err ->
                        _scannerState.update {
                            it.copy(
                                isScanning = false,
                                errorMessage = mapNetworkError(err),
                                progressLabel = ""
                            )
                        }
                    }
                }
            }
        }
    }

    // Crypto Lab Actions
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
            it.copy(
                hashInput = value,
                computedHash = CryptoLabEngine.computeHash(value, it.hashAlgorithm)
            )
        }
    }

    fun selectHashAlgorithm(algo: String) {
        _cryptoState.update {
            it.copy(
                hashAlgorithm = algo,
                computedHash = CryptoLabEngine.computeHash(it.hashInput, algo)
            )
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

    // History Actions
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
            msg.isNotBlank() -> "تعذّر إتمام الفحص: $msg"
            else -> "حدث خطأ غير متوقع أثناء الفحص."
        }
    }
}
