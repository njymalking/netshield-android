package com.example.data.network

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import java.net.Inet4Address
import java.net.Inet6Address

enum class CheckSeverity {
    PASS,
    WARN,
    FAIL,
    INFO
}

data class SecurityCheckItem(
    val id: String,
    val title: String,
    val statusText: String,
    val detail: String,
    val severity: CheckSeverity
)

data class NetworkSnapshot(
    val isConnected: Boolean = false,
    val transportLabel: String = "غير متصل",
    val isVpnActive: Boolean = false,
    val isValidated: Boolean = false,
    val isCaptivePortal: Boolean = false,
    val isMetered: Boolean = false,
    val isPrivateDnsActive: Boolean = false,
    val privateDnsServer: String? = null,
    val interfaceName: String = "—",
    val ipv4Address: String = "—",
    val ipv6Address: String = "—",
    val gatewayIp: String = "—",
    val dnsServers: List<String> = emptyList(),
    val mtu: Int = 0,
    val downstreamKbps: Int = 0,
    val upstreamKbps: Int = 0,
    val securityScore: Int = 0,
    val scoreSummary: String = "",
    val deviceChecks: List<SecurityCheckItem> = emptyList(),
    val securityPatch: String = "—",
    val androidVersion: String = "—",
    val capturedAtMillis: Long = System.currentTimeMillis()
)

class DeviceSecurityMonitor(private val context: Context) {

    fun captureSnapshot(): NetworkSnapshot {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val activeNetwork = cm.activeNetwork
        val caps = if (activeNetwork != null) cm.getNetworkCapabilities(activeNetwork) else null
        val linkProps = if (activeNetwork != null) cm.getLinkProperties(activeNetwork) else null

        val isConnected = caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        val isVpnActive = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val isValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val isCaptivePortal = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true
        val isMetered = caps != null && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)

        val transportLabel = when {
            caps == null -> "غير متصل"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && isVpnActive -> "Wi-Fi + VPN"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "شبكة Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) && isVpnActive -> "خلوي + VPN"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "بيانات خلوية"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "إيثرنت"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "نفق VPN"
            else -> "اتصال نشط"
        }

        val isPrivateDnsActive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProps?.isPrivateDnsActive == true
        } else {
            false
        }
        val privateDnsServer = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProps?.privateDnsServerName
        } else {
            null
        }

        val interfaceName = linkProps?.interfaceName ?: "—"
        val ipv4 = linkProps?.linkAddresses
            ?.map { it.address }
            ?.firstOrNull { it is Inet4Address && !it.isLoopbackAddress }
            ?.hostAddress ?: "—"
        val ipv6 = linkProps?.linkAddresses
            ?.map { it.address }
            ?.firstOrNull { it is Inet6Address && !it.isLoopbackAddress }
            ?.hostAddress?.substringBefore("%") ?: "—"

        val gatewayIp = linkProps?.routes
            ?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway
            ?.hostAddress
            ?: linkProps?.routes
                ?.firstOrNull { it.gateway is Inet4Address && it.gateway?.hostAddress != "0.0.0.0" }
                ?.gateway
                ?.hostAddress
            ?: "—"

        val dnsServers = linkProps?.dnsServers
            ?.mapNotNull { it.hostAddress }
            ?: emptyList()

        val mtu = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            linkProps?.mtu ?: 0
        } else {
            0
        }

        val downstreamKbps = caps?.linkDownstreamBandwidthKbps ?: 0
        val upstreamKbps = caps?.linkUpstreamBandwidthKbps ?: 0

        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val isDeviceSecure = keyguard.isDeviceSecure

        val adbEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Exception) {
            false
        }

        val devOptionsEnabled = try {
            Settings.Global.getInt(
                context.contentResolver,
                Settings.Global.DEVELOPMENT_SETTINGS_ENABLED,
                0
            ) == 1
        } catch (_: Exception) {
            false
        }

        val isAppDebuggable = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val securityPatch = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Build.VERSION.SECURITY_PATCH
        } else {
            "غير متوفر"
        }

        val checks = mutableListOf<SecurityCheckItem>()
        var score = 100

        // Check 1: Screen lock
        if (isDeviceSecure) {
            checks.add(
                SecurityCheckItem(
                    id = "screen_lock",
                    title = "قفل الشاشة الأمني",
                    statusText = "مفعّل",
                    detail = "الجهاز محمي برمز مرور أو نمط أو بصمة حيوية.",
                    severity = CheckSeverity.PASS
                )
            )
        } else {
            score -= 22
            checks.add(
                SecurityCheckItem(
                    id = "screen_lock",
                    title = "قفل الشاشة الأمني",
                    statusText = "غير مفعّل",
                    detail = "الجهاز غير محمي بقفل شاشة؛ فعّله فوراً من إعدادات الأمان.",
                    severity = CheckSeverity.FAIL
                )
            )
        }

        // Check 2: VPN Tunnel
        if (isVpnActive) {
            checks.add(
                SecurityCheckItem(
                    id = "vpn",
                    title = "نفق التشفير VPN",
                    statusText = "نشط",
                    detail = "حركة بيانات الشبكة تمر عبر نفق VPN مشفّر.",
                    severity = CheckSeverity.PASS
                )
            )
        } else {
            score -= 18
            checks.add(
                SecurityCheckItem(
                    id = "vpn",
                    title = "نفق التشفير VPN",
                    statusText = "غير نشط",
                    detail = "يُنصح باستخدام VPN موثوق خصوصاً على شبكات Wi-Fi العامة.",
                    severity = CheckSeverity.WARN
                )
            )
        }

        // Check 3: Private DNS
        if (isPrivateDnsActive) {
            val hostLabel = privateDnsServer ?: "الوضع التلقائي (DoT)"
            checks.add(
                SecurityCheckItem(
                    id = "private_dns",
                    title = "نظام DNS الخاص المشفّر",
                    statusText = "مفعّل",
                    detail = "استعلامات النطاقات محمية عبر: $hostLabel",
                    severity = CheckSeverity.PASS
                )
            )
        } else {
            score -= 14
            checks.add(
                SecurityCheckItem(
                    id = "private_dns",
                    title = "نظام DNS الخاص المشفّر",
                    statusText = "غير مفعّل",
                    detail = "تفعيل Private DNS يشفّر استعلامات المواقع ويمنع التلاعب بها.",
                    severity = CheckSeverity.WARN
                )
            )
        }

        // Check 4: Captive Portal / Network Validation
        if (isCaptivePortal) {
            score -= 15
            checks.add(
                SecurityCheckItem(
                    id = "captive",
                    title = "سلامة الشبكة الحالية",
                    statusText = "بوابة تسجيل",
                    detail = "الشبكة تتطلب تسجيل دخول (Captive Portal)؛ تجنّب المعاملات الحساسة عليها.",
                    severity = CheckSeverity.FAIL
                )
            )
        } else if (isConnected && isValidated) {
            checks.add(
                SecurityCheckItem(
                    id = "captive",
                    title = "سلامة الشبكة الحالية",
                    statusText = "موثّق",
                    detail = "تم التحقق من اتصال الإنترنت وعدم وجود بوابة اعتراضية.",
                    severity = CheckSeverity.PASS
                )
            )
        } else {
            checks.add(
                SecurityCheckItem(
                    id = "captive",
                    title = "سلامة الشبكة الحالية",
                    statusText = if (isConnected) "قيد التحقق" else "غير متصل",
                    detail = if (isConnected) "الاتصال موجود لكن لم يكتمل التحقق من الإنترنت." else "لا يوجد اتصال شبكي نشط حالياً.",
                    severity = CheckSeverity.INFO
                )
            )
        }

        // Check 5: ADB / USB Debugging
        if (adbEnabled) {
            score -= 16
            checks.add(
                SecurityCheckItem(
                    id = "adb",
                    title = "تصحيح أخطاء USB (ADB)",
                    statusText = "مفعّل",
                    detail = "إبقاء ADB مفعلاً يرفع سطح الهجوم عند التوصيل بالحواسيب.",
                    severity = CheckSeverity.WARN
                )
            )
        } else {
            checks.add(
                SecurityCheckItem(
                    id = "adb",
                    title = "تصحيح أخطاء USB (ADB)",
                    statusText = "مغلق",
                    detail = "ميزة تصحيح الأخطاء عبر USB غير مفعّلة.",
                    severity = CheckSeverity.PASS
                )
            )
        }

        // Check 6: Developer Options
        if (devOptionsEnabled) {
            score -= 5
            checks.add(
                SecurityCheckItem(
                    id = "dev_opts",
                    title = "خيارات المطوّر",
                    statusText = "مفعّلة",
                    detail = "يفضّل إيقاف خيارات المطوّر على أجهزة الاستخدام اليومي.",
                    severity = CheckSeverity.INFO
                )
            )
        } else {
            checks.add(
                SecurityCheckItem(
                    id = "dev_opts",
                    title = "خيارات المطوّر",
                    statusText = "مغلقة",
                    detail = "إعدادات النظام ضمن الوضع القياسي الآمن.",
                    severity = CheckSeverity.PASS
                )
            )
        }

        // Check 7: OS Security Patch Info
        checks.add(
            SecurityCheckItem(
                id = "patch",
                title = "التصحيح الأمني للنظام",
                statusText = securityPatch,
                detail = "إصدار Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})" +
                    if (isAppDebuggable) " • بيئة تطوير/فحص" else "",
                severity = CheckSeverity.INFO
            )
        )

        val finalScore = score.coerceIn(0, 100)
        val summary = when {
            finalScore >= 85 -> "وضع الحماية قوي؛ معظم ضوابط الشبكة والجهاز مفعّلة."
            finalScore >= 60 -> "حماية متوسطة؛ يُنصح بتفعيل VPN أو DNS الخاص لتعزيز الخصوصية."
            else -> "تم رصد نقاط ضعف في إعدادات الحماية؛ راجع التوصيات أدناه."
        }

        return NetworkSnapshot(
            isConnected = isConnected,
            transportLabel = transportLabel,
            isVpnActive = isVpnActive,
            isValidated = isValidated,
            isCaptivePortal = isCaptivePortal,
            isMetered = isMetered,
            isPrivateDnsActive = isPrivateDnsActive,
            privateDnsServer = privateDnsServer,
            interfaceName = interfaceName,
            ipv4Address = ipv4,
            ipv6Address = ipv6,
            gatewayIp = gatewayIp,
            dnsServers = dnsServers,
            mtu = mtu,
            downstreamKbps = downstreamKbps,
            upstreamKbps = upstreamKbps,
            securityScore = finalScore,
            scoreSummary = summary,
            deviceChecks = checks,
            securityPatch = securityPatch,
            androidVersion = "Android ${Build.VERSION.RELEASE}",
            capturedAtMillis = System.currentTimeMillis()
        )
    }
}
