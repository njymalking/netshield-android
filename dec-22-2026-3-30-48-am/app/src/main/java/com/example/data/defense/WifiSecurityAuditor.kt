package com.example.data.defense

import android.annotation.SuppressLint
import android.content.Context
import android.location.LocationManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import com.example.data.local.FindingEntity
import com.example.data.recon.PriorityScoring

enum class WifiSecurityLevel(val labelAr: String) {
    OPEN_RISK("مفتوحة — خطر مرتفع"),
    WEAK("تشفير ضعيف"),
    MODERATE("WPA2 — مقبول"),
    STRONG("WPA3 — قوي")
}

data class AuditedWifiNetwork(
    val ssid: String,
    val isHiddenSsid: Boolean,
    val bssid: String,
    val rssiDbm: Int,
    val frequencyMhz: Int,
    val bandLabel: String,
    val channel: Int,
    val securityProtocol: String,
    val hasWps: Boolean,
    val hasTkip: Boolean,
    val hasEvilTwinWarning: Boolean,
    val securityLevel: WifiSecurityLevel,
    val weaknesses: List<String>,
    val recommendation: String
)

data class WifiAuditReport(
    val networks: List<AuditedWifiNetwork>,
    val isWifiEnabled: Boolean,
    val isLocationEnabled: Boolean,
    val summary: String,
    val scannedAtMillis: Long = System.currentTimeMillis()
)

object WifiSecurityAuditor {

    @SuppressLint("MissingPermission")
    fun scanPassive(context: Context): WifiAuditReport {
        val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
        val locationManager = context.getSystemService(Context.LOCATION_SERVICE) as LocationManager

        val isWifiEnabled = runCatching { wifiManager.isWifiEnabled }.getOrDefault(false)
        val isLocationEnabled = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { locationManager.isLocationEnabled }.getOrDefault(false)
        } else {
            runCatching {
                locationManager.isProviderEnabled(LocationManager.GPS_PROVIDER) ||
                    locationManager.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
            }.getOrDefault(false)
        }

        if (!isWifiEnabled) {
            return WifiAuditReport(
                networks = emptyList(),
                isWifiEnabled = false,
                isLocationEnabled = isLocationEnabled,
                summary = "شبكة Wi-Fi متوقفة حالياً. فعّلها لإجراء الفحص الدفاعي."
            )
        }

        // Trigger a best-effort passive scan refresh (throttled gracefully by Android OS)
        runCatching {
            @Suppress("DEPRECATION")
            wifiManager.startScan()
        }

        val rawResults: List<ScanResult> = runCatching { wifiManager.scanResults }.getOrDefault(emptyList())

        // Detect possible Evil-Twin / mixed-security duplicate SSIDs
        val securityBySsid = mutableMapOf<String, MutableSet<String>>()
        rawResults.forEach { sr ->
            val name = extractSsid(sr)
            if (name.isNotBlank()) {
                val proto = detectProtocol(sr.capabilities.orEmpty())
                securityBySsid.getOrPut(name) { mutableSetOf() }.add(proto)
            }
        }

        val audited = rawResults.map { sr ->
            val rawSsid = extractSsid(sr)
            val isHidden = rawSsid.isBlank()
            val displaySsid = if (isHidden) "شبكة غير معلنة الاسم (Hidden SSID)" else rawSsid
            val caps = sr.capabilities.orEmpty()
            val proto = detectProtocol(caps)
            val hasWps = caps.contains("WPS", ignoreCase = true)
            val hasTkip = caps.contains("TKIP", ignoreCase = true)
            val isOpen = proto == "OPEN" || proto == "OWE" && !caps.contains("SAE", true)
            val isWeak = proto == "WEP" || hasTkip
            val isWpa3 = proto.contains("WPA3") || caps.contains("SAE", ignoreCase = true)
            val hasMixedSecurity = !isHidden && (securityBySsid[rawSsid]?.size ?: 0) > 1

            val weaknesses = mutableListOf<String>()
            when {
                proto == "OPEN" -> weaknesses.add("شبكة مفتوحة بلا تشفير؛ جميع البيانات غير المشفّرة عرضة للتنصّت وMITM.")
                proto == "WEP" -> weaknesses.add("تشفير WEP مكسور أمنياً ويمكن تجاوزه خلال دقائق.")
                hasTkip -> weaknesses.add("تشفير TKIP قديم وضعيف؛ يُنصح باستخدام AES/CCMP فقط.")
            }
            if (hasWps) weaknesses.add("ميزة WPS مفعّلة في البث؛ قد تكون عرضة لهجمات التخمين على رمز PIN.")
            if (isHidden) weaknesses.add("إخفاء اسم الشبكة (SSID) لا يوفر حماية فعلية ضد الاكتشاف ولا يُعد بديلاً للتشفير القوي.")
            if (hasMixedSecurity) weaknesses.add("تنبيه: يوجد أكثر من نقطة وصول بنفس الاسم لكن ببروتوكول تشفير مختلف (مؤشر Evil-Twin محتمل).")

            val level = when {
                proto == "OPEN" || proto == "WEP" -> WifiSecurityLevel.OPEN_RISK
                hasTkip || hasWps || hasMixedSecurity -> WifiSecurityLevel.WEAK
                isWpa3 -> WifiSecurityLevel.STRONG
                else -> WifiSecurityLevel.MODERATE
            }

            val recommendation = when (level) {
                WifiSecurityLevel.OPEN_RISK -> "تجنّب إدخال بيانات حساسة عليها أو استخدم VPN موثوق؛ وعلى شبكتك الخاصة فعّل WPA3/WPA2-AES فوراً."
                WifiSecurityLevel.WEAK -> "عطّل WPS وTKIP من إعدادات جهاز التوجيه، وانتقل إلى WPA2-AES أو WPA3."
                WifiSecurityLevel.MODERATE -> "حماية جيدة؛ يُفضّل الترقية إلى WPA3 إن كان جهاز التوجيه والأجهزة تدعمه."
                WifiSecurityLevel.STRONG -> "إعداد تشفير حديث وقوي."
            }

            AuditedWifiNetwork(
                ssid = displaySsid,
                isHiddenSsid = isHidden,
                bssid = sr.BSSID.orEmpty(),
                rssiDbm = sr.level,
                frequencyMhz = sr.frequency,
                bandLabel = bandFromFrequency(sr.frequency),
                channel = channelFromFrequency(sr.frequency),
                securityProtocol = proto,
                hasWps = hasWps,
                hasTkip = hasTkip,
                hasEvilTwinWarning = hasMixedSecurity,
                securityLevel = level,
                weaknesses = weaknesses,
                recommendation = recommendation
            )
        }.sortedWith(
            compareByDescending<AuditedWifiNetwork> {
                when (it.securityLevel) {
                    WifiSecurityLevel.OPEN_RISK -> 3
                    WifiSecurityLevel.WEAK -> 2
                    WifiSecurityLevel.MODERATE -> 1
                    WifiSecurityLevel.STRONG -> 0
                }
            }.thenByDescending { it.rssiDbm }
        )

        val riskyCount = audited.count { it.securityLevel == WifiSecurityLevel.OPEN_RISK || it.securityLevel == WifiSecurityLevel.WEAK }
        val hiddenCount = audited.count { it.isHiddenSsid }
        val summary = when {
            audited.isEmpty() -> if (!isLocationEnabled) {
                "فعّل خدمة الموقع (Location) في النظام ليسمح Android بعرض نتائج فحص Wi-Fi."
            } else {
                "لم ترصد الواجهة شبكات قريبة حالياً."
            }
            else -> "تم تحليل ${audited.size} شبكة (${riskyCount} بملاحظات ضعف، ${hiddenCount} غير معلنة الاسم)."
        }

        return WifiAuditReport(
            networks = audited,
            isWifiEnabled = true,
            isLocationEnabled = isLocationEnabled,
            summary = summary
        )
    }

    fun toFindings(networks: List<AuditedWifiNetwork>): List<FindingEntity> {
        return networks.filter { it.weaknesses.isNotEmpty() }.map { net ->
            val cvss = when {
                net.securityProtocol == "OPEN" || net.securityProtocol == "WEP" -> 8.1
                net.hasEvilTwinWarning -> 7.5
                net.hasWps || net.hasTkip -> 5.8
                else -> 3.5
            }
            val score = PriorityScoring.priorityScore(
                cvss = cvss,
                kev = false,
                epss = 0.0,
                confidence = "verified"
            )
            val evidence = "WIFI ${net.ssid} bssid=${net.bssid} proto=${net.securityProtocol} wps=${net.hasWps} tkip=${net.hasTkip}"
            FindingEntity(
                id = "wifi:${net.bssid.lowercase()}",
                host = net.ssid,
                port = null,
                source = "wifi-audit",
                title = "ملاحظة أمان Wi-Fi: ${net.ssid} (${net.securityProtocol})",
                description = net.weaknesses.joinToString("\n"),
                remediation = net.recommendation,
                cvss = cvss,
                confidence = "verified",
                severity = PriorityScoring.severityFromCvss(cvss),
                status = "open",
                priorityScore = score,
                priorityTier = PriorityScoring.priorityTier(score),
                evidenceCommand = "Passive WifiManager scan (${net.bssid})",
                evidenceSha256 = PriorityScoring.sha256(evidence)
            )
        }
    }

    private fun extractSsid(sr: ScanResult): String {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            sr.wifiSsid?.toString()?.trim()?.removeSurrounding("\"") ?: ""
        } else {
            @Suppress("DEPRECATION")
            sr.SSID?.trim() ?: ""
        }
    }

    private fun detectProtocol(caps: String): String = when {
        caps.contains("SAE", true) && caps.contains("PSK", true) -> "WPA2/WPA3"
        caps.contains("SAE", true) -> "WPA3-SAE"
        caps.contains("WPA2", true) || caps.contains("RSN", true) -> "WPA2"
        caps.contains("WPA", true) -> "WPA"
        caps.contains("WEP", true) -> "WEP"
        caps.contains("OWE", true) -> "OWE"
        else -> "OPEN"
    }

    private fun bandFromFrequency(freq: Int): String = when (freq) {
        in 2400..2500 -> "2.4 GHz"
        in 4900..5900 -> "5 GHz"
        in 5925..7125 -> "6 GHz"
        else -> "${freq} MHz"
    }

    private fun channelFromFrequency(freq: Int): Int = when (freq) {
        in 2412..2472 -> (freq - 2407) / 5
        2484 -> 14
        in 5170..5825 -> (freq - 5000) / 5
        in 5955..7115 -> (freq - 5950) / 5
        else -> 0
    }
}
