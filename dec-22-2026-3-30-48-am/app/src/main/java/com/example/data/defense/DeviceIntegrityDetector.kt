package com.example.data.defense

import android.content.Context
import android.net.ConnectivityManager
import android.os.Build
import android.provider.Settings
import com.example.data.network.CheckSeverity
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyStore
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit

data class IntegrityIndicator(
    val id: String,
    val title: String,
    val status: String,
    val detail: String,
    val severity: CheckSeverity
)

data class DeviceIntegrityReport(
    val riskScore: Int, // 0 = clean, 100 = high compromise risk
    val summary: String,
    val indicators: List<IntegrityIndicator>,
    val scannedAtMillis: Long = System.currentTimeMillis()
)

object DeviceIntegrityDetector {

    private val suPaths = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system/sd/xbin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/system/app/Superuser.apk",
        "/system/xbin/busybox"
    )

    fun scan(context: Context): DeviceIntegrityReport {
        val indicators = mutableListOf<IntegrityIndicator>()
        var riskPoints = 0

        // 1. Root / su binary check
        val foundSu = suPaths.filter { runCatching { File(it).exists() }.getOrDefault(false) }
        val testKeys = Build.TAGS?.contains("test-keys") == true
        if (foundSu.isNotEmpty() || testKeys) {
            riskPoints += 30
            val reason = buildList {
                if (foundSu.isNotEmpty()) add("مسارات موجودة: ${foundSu.joinToString(", ")}")
                if (testKeys) add("توقيع النظام: test-keys")
            }.joinToString(" • ")
            indicators.add(
                IntegrityIndicator(
                    id = "root",
                    title = "فحص الصلاحيات الجذرية (Root)",
                    status = "مؤشر رُصد",
                    detail = reason,
                    severity = CheckSeverity.FAIL
                )
            )
        } else {
            indicators.add(
                IntegrityIndicator(
                    id = "root",
                    title = "فحص الصلاحيات الجذرية (Root)",
                    status = "سليم",
                    detail = "لم يتم رصد ملفات su أو توقيع test-keys الشائع.",
                    severity = CheckSeverity.PASS
                )
            )
        }

        // 2. Frida / Xposed / Hook framework check
        val hookHits = detectHookArtifacts()
        if (hookHits.isNotEmpty()) {
            riskPoints += 35
            indicators.add(
                IntegrityIndicator(
                    id = "hooks",
                    title = "أطر الحقن والتجسّس (Frida/Xposed)",
                    status = "مشتبه به",
                    detail = "تم رصد مؤشرات: ${hookHits.joinToString(", ")}",
                    severity = CheckSeverity.FAIL
                )
            )
        } else {
            indicators.add(
                IntegrityIndicator(
                    id = "hooks",
                    title = "أطر الحقن والتجسّس (Frida/Xposed)",
                    status = "سليم",
                    detail = "لا توجد مكتبات حقن نشطة في ذاكرة العملية الحالية أو منفذ 27042.",
                    severity = CheckSeverity.PASS
                )
            )
        }

        // 3. User-installed CA certificates (MITM interception risk)
        val userCaCount = countUserInstalledCas()
        if (userCaCount > 0) {
            riskPoints += 22
            indicators.add(
                IntegrityIndicator(
                    id = "user_ca",
                    title = "شهادات الجذر المثبّتة يدوياً (CA)",
                    status = "$userCaCount شهادة",
                    detail = "وجود شهادات مستخدم قد يسمح باعتراض وفك تشفير حركة HTTPS (تحقق منها في إعدادات التشفير).",
                    severity = CheckSeverity.WARN
                )
            )
        } else {
            indicators.add(
                IntegrityIndicator(
                    id = "user_ca",
                    title = "شهادات الجذر المثبّتة يدوياً (CA)",
                    status = "سليم",
                    detail = "لا توجد شهادات CA خارجية مضافة من قِبل المستخدم.",
                    severity = CheckSeverity.PASS
                )
            )
        }

        // 4. Active HTTP Proxy redirection
        val proxyInfo = detectActiveProxy(context)
        if (proxyInfo != null) {
            riskPoints += 18
            indicators.add(
                IntegrityIndicator(
                    id = "proxy",
                    title = "وكيل اعتراض الشبكة (HTTP Proxy)",
                    status = "نشط",
                    detail = "تم رصد توجيه عبر بروكسي: $proxyInfo — قد يُستخدم لاعتراض البيانات.",
                    severity = CheckSeverity.WARN
                )
            )
        } else {
            indicators.add(
                IntegrityIndicator(
                    id = "proxy",
                    title = "وكيل اعتراض الشبكة (HTTP Proxy)",
                    status = "غير نشط",
                    detail = "لا يوجد بروكسي HTTP عام مفروض على النظام.",
                    severity = CheckSeverity.PASS
                )
            )
        }

        // 5. Enabled Accessibility Services (common spyware/trojan vector)
        val enabledA11y = runCatching {
            Settings.Secure.getString(
                context.contentResolver,
                Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            )
        }.getOrNull().orEmpty().split(":").filter { it.isNotBlank() }

        if (enabledA11y.isNotEmpty()) {
            riskPoints += 12
            val names = enabledA11y.take(3).joinToString("، ") { it.substringBefore("/") }
            indicators.add(
                IntegrityIndicator(
                    id = "a11y",
                    title = "خدمات إمكانية الوصول المفعّلة",
                    status = "${enabledA11y.size} مفعّلة",
                    detail = "راجع أن هذه الخدمات موثوقة لأنها تستطيع قراءة الشاشة: $names",
                    severity = CheckSeverity.WARN
                )
            )
        } else {
            indicators.add(
                IntegrityIndicator(
                    id = "a11y",
                    title = "خدمات إمكانية الوصول المفعّلة",
                    status = "لا توجد",
                    detail = "لا توجد خدمات خارجية تملك صلاحية قراءة الشاشة حالياً.",
                    severity = CheckSeverity.PASS
                )
            )
        }

        // 6. OS Security Patch Age
        val patchAgeDays = computePatchAgeDays()
        when {
            patchAgeDays == null -> indicators.add(
                IntegrityIndicator(
                    id = "patch_age",
                    title = "حداثة التصحيح الأمني",
                    status = "غير معروف",
                    detail = "تعذّر قراءة تاريخ التصحيح الأمني للنظام.",
                    severity = CheckSeverity.INFO
                )
            )
            patchAgeDays > 180 -> {
                riskPoints += 15
                indicators.add(
                    IntegrityIndicator(
                        id = "patch_age",
                        title = "حداثة التصحيح الأمني",
                        status = "قديم (${patchAgeDays} يوم)",
                        detail = "مضى أكثر من 6 أشهر على آخر تحديث أمني (${Build.VERSION.SECURITY_PATCH}).",
                        severity = CheckSeverity.WARN
                    )
                )
            }
            else -> indicators.add(
                IntegrityIndicator(
                    id = "patch_age",
                    title = "حداثة التصحيح الأمني",
                    status = "محدّث",
                    detail = "تاريخ التصحيح الأمني: ${Build.VERSION.SECURITY_PATCH} (منذ $patchAgeDays يوماً).",
                    severity = CheckSeverity.PASS
                )
            )
        }

        // 7. Emulator / Virtual Environment indicator
        val isEmulator = isLikelyEmulator()
        indicators.add(
            IntegrityIndicator(
                id = "emulator",
                title = "بيئة التشغيل (جهاز حقيقي / محاكي)",
                status = if (isEmulator) "محاكي" else "جهاز فعلي",
                detail = if (isEmulator) {
                    "يبدو أن التطبيق يعمل على محاكي (${Build.MODEL})."
                } else {
                    "يعمل على جهاز فعلي (${Build.MANUFACTURER} ${Build.MODEL})."
                },
                severity = CheckSeverity.INFO
            )
        )

        val clampedRisk = riskPoints.coerceIn(0, 100)
        val summary = when {
            clampedRisk >= 45 -> "تم رصد مؤشرات خطر مرتفعة تستوجب المراجعة الفورية."
            clampedRisk >= 18 -> "رُصدت تنبيهات متوسطة يُنصح بالتحقق منها."
            else -> "لم يتم رصد مؤشرات اختراق أو تلاعب واضحة على الجهاز."
        }

        return DeviceIntegrityReport(
            riskScore = clampedRisk,
            summary = summary,
            indicators = indicators
        )
    }

    private fun detectHookArtifacts(): List<String> {
        val hits = mutableListOf<String>()
        runCatching {
            val maps = File("/proc/self/maps").readText().lowercase()
            if (maps.contains("frida")) hits.add("frida")
            if (maps.contains("xposed")) hits.add("xposed")
            if (maps.contains("substrate")) hits.add("substrate")
        }
        // Check default Frida server loopback port safely
        val fridaPortOpen = runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", 27042), 180)
                true
            }
        }.getOrDefault(false)
        if (fridaPortOpen) hits.add("localhost:27042")
        return hits
    }

    private fun countUserInstalledCas(): Int = runCatching {
        val ks = KeyStore.getInstance("AndroidCAStore")
        ks.load(null, null)
        var count = 0
        val aliases = ks.aliases()
        while (aliases.hasMoreElements()) {
            val alias = aliases.nextElement()
            if (alias.startsWith("user:")) count++
        }
        count
    }.getOrDefault(0)

    private fun detectActiveProxy(context: Context): String? {
        val sysHost = System.getProperty("http.proxyHost")
        val sysPort = System.getProperty("http.proxyPort")
        if (!sysHost.isNullOrBlank()) {
            return if (!sysPort.isNullOrBlank()) "$sysHost:$sysPort" else sysHost
        }
        return runCatching {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val proxy = cm.defaultProxy ?: return null
            val host = proxy.host
            if (!host.isNullOrBlank()) "$host:${proxy.port}" else null
        }.getOrNull()
    }

    private fun computePatchAgeDays(): Long? {
        return runCatching {
            val patch = Build.VERSION.SECURITY_PATCH
            val fmt = SimpleDateFormat("yyyy-MM-dd", Locale.US)
            val date = fmt.parse(patch) ?: return null
            val diff = Date().time - date.time
            TimeUnit.MILLISECONDS.toDays(diff).coerceAtLeast(0)
        }.getOrNull()
    }

    private fun isLikelyEmulator(): Boolean {
        val fp = Build.FINGERPRINT.lowercase()
        val model = Build.MODEL.lowercase()
        val hw = Build.HARDWARE.lowercase()
        val product = Build.PRODUCT.lowercase()
        return fp.contains("generic") ||
            fp.contains("emulator") ||
            model.contains("emulator") ||
            model.contains("android sdk built for") ||
            hw.contains("goldfish") ||
            hw.contains("ranchu") ||
            product.contains("sdk_gphone")
    }
}
