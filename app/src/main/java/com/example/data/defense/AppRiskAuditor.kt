package com.example.data.defense

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build

enum class AppRiskLevel(val labelAr: String) {
    HIGH("مخاطر عالية"),
    MEDIUM("مخاطر متوسطة"),
    LOW("منخفضة")
}

data class AuditedApp(
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val installerPackage: String?,
    val isSideloaded: Boolean,
    val targetSdk: Int,
    val isDebuggable: Boolean,
    val sensitivePermissions: List<String>,
    val riskReasons: List<String>,
    val riskScore: Int,
    val riskLevel: AppRiskLevel
)

object AppRiskAuditor {

    private val trustedStores = setOf(
        "com.android.vending", // Google Play Store
        "com.samsung.android.app.samsungapps", // Galaxy Store
        "com.amazon.venezia",
        "com.huawei.appmarket"
    )

    private val permissionLabels = mapOf(
        "android.permission.READ_SMS" to "قراءة الرسائل (SMS)",
        "android.permission.RECEIVE_SMS" to "استقبال الرسائل (SMS)",
        "android.permission.SEND_SMS" to "إرسال الرسائل (SMS)",
        "android.permission.READ_CALL_LOG" to "سجل المكالمات",
        "android.permission.READ_CONTACTS" to "جهات الاتصال",
        "android.permission.RECORD_AUDIO" to "تسجيل الصوت",
        "android.permission.CAMERA" to "الكاميرا",
        "android.permission.ACCESS_FINE_LOCATION" to "الموقع الدقيق",
        "android.permission.ACCESS_BACKGROUND_LOCATION" to "الموقع بالخلفية",
        "android.permission.SYSTEM_ALERT_WINDOW" to "العرض فوق التطبيقات",
        "android.permission.REQUEST_INSTALL_PACKAGES" to "تثبيت تطبيقات خارجية",
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to "خدمة إمكانية الوصول",
        "android.permission.BIND_DEVICE_ADMIN" to "مسؤول الجهاز",
        "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" to "قراءة الإشعارات",
        "android.permission.READ_MEDIA_IMAGES" to "الوصول للصور"
    )

    fun auditLaunchableApps(context: Context): List<AuditedApp> {
        val pm = context.packageManager
        val mainIntent = Intent(Intent.ACTION_MAIN).apply {
            addCategory(Intent.CATEGORY_LAUNCHER)
        }
        val resolveInfos = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(mainIntent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(mainIntent, 0)
        }

        val uniquePackages = resolveInfos
            .mapNotNull { it.activityInfo?.packageName }
            .distinct()
            .filter { it != context.packageName }

        return uniquePackages.mapNotNull { pkg ->
            runCatching { inspectPackage(pm, pkg) }.getOrNull()
        }.sortedWith(compareByDescending<AuditedApp> { it.riskScore }.thenBy { it.appName.lowercase() })
    }

    private fun inspectPackage(pm: PackageManager, pkg: String): AuditedApp {
        val pkgInfo: PackageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
        }

        val appInfo = pkgInfo.applicationInfo
        val appName = appInfo?.loadLabel(pm)?.toString() ?: pkg
        val isSystem = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val isDebuggable = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val targetSdk = appInfo?.targetSdkVersion ?: 0

        val installer = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(pkg).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(pkg)
            }
        }.getOrNull()

        val isSideloaded = !isSystem && (installer == null || installer !in trustedStores)

        val requested = pkgInfo.requestedPermissions?.toSet().orEmpty()
        val hasInternet = "android.permission.INTERNET" in requested
        val sensitive = requested.mapNotNull { perm -> permissionLabels[perm] }.distinct()

        var score = 0
        val reasons = mutableListOf<String>()

        if (isSideloaded) {
            score += 24
            reasons.add("مثبّت من خارج المتاجر الرسمية (${installer ?: "مصدر غير معروف"}). ")
        }
        if (isDebuggable && !isSystem) {
            score += 20
            reasons.add("التطبيق مُجمّع بوضع Debuggable.")
        }
        if (targetSdk in 1..29 && !isSystem) {
            score += 12
            reasons.add("يستهدف إصدار Android قديم (API $targetSdk) ويتجاوز قيود خصوصية حديثة.")
        }

        // High-risk spyware / banker heuristic combinations
        val hasSms = requested.any { it.contains("SMS") }
        val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in requested
        val hasInstall = "android.permission.REQUEST_INSTALL_PACKAGES" in requested
        val hasA11y = "android.permission.BIND_ACCESSIBILITY_SERVICE" in requested
        val hasAdmin = "android.permission.BIND_DEVICE_ADMIN" in requested
        val hasAudio = "android.permission.RECORD_AUDIO" in requested
        val hasBgLoc = "android.permission.ACCESS_BACKGROUND_LOCATION" in requested
        val hasNotifListener = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" in requested

        if (hasSms && hasInternet) {
            score += 22
            reasons.add("يجمع بين صلاحية الرسائل (SMS) والإنترنت (شائع في سرقة رموز OTP).")
        }
        if (hasA11y) {
            score += 22
            reasons.add("يطلب خدمة إمكانية الوصول (قدرة قراءة الشاشة والتحكم).")
        }
        if (hasAdmin) {
            score += 20
            reasons.add("يطلب صلاحيات مسؤول الجهاز (قد يصعّب الحذف).")
        }
        if (hasOverlay && !isSystem) {
            score += 15
            reasons.add("يطلب صلاحية العرض فوق التطبيقات (مخاطر الاحتيال بالواجهات).")
        }
        if (hasInstall && !isSystem) {
            score += 18
            reasons.add("يطلب صلاحية تثبيت تطبيقات إضافية (مخاطر Droppers).")
        }
        if (hasNotifListener && hasInternet) {
            score += 14
            reasons.add("يجمع بين قراءة الإشعارات والاتصال بالإنترنت.")
        }
        if (hasAudio && hasBgLoc && !isSystem) {
            score += 12
            reasons.add("يجمع بين تسجيل الصوت والموقع في الخلفية.")
        }
        if (sensitive.size >= 5) {
            score += 10
            reasons.add("يطلب عدداً كبيراً من الصلاحيات الحساسة (${sensitive.size}).")
        }

        val finalScore = score.coerceIn(0, 100)
        val level = when {
            finalScore >= 45 -> AppRiskLevel.HIGH
            finalScore >= 20 -> AppRiskLevel.MEDIUM
            else -> AppRiskLevel.LOW
        }

        return AuditedApp(
            packageName = pkg,
            appName = appName,
            isSystemApp = isSystem,
            installerPackage = installer,
            isSideloaded = isSideloaded,
            targetSdk = targetSdk,
            isDebuggable = isDebuggable,
            sensitivePermissions = sensitive,
            riskReasons = reasons.map { it.trim() },
            riskScore = finalScore,
            riskLevel = level
        )
    }
}
