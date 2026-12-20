package com.example.data.crypto

data class SecurityGuideItem(
    val id: String,
    val category: String,
    val title: String,
    val description: String,
    val priority: String
)

object SecurityGuidesData {
    val guides: List<SecurityGuideItem> = listOf(
        SecurityGuideItem(
            id = "wifi_wpa3",
            category = "أمان الشبكة والراوتر",
            title = "تفعيل تشفير WPA3 أو WPA2-AES",
            description = "تجنب تماماً بروتوكولات WEP و TKIP القديمة لأنها سهلة الكسر. استخدم WPA3 إن كان جهاز التوجيه يدعمه، وإلا استخدم WPA2 مع AES فقط.",
            priority = "أولوية قصوى"
        ),
        SecurityGuideItem(
            id = "router_defaults",
            category = "أمان الشبكة والراوتر",
            title = "تغيير كلمة مرور لوحة الراوتر وتعطيل WPS",
            description = "غيّر بيانات الدخول الافتراضية للموجّه وعطّل ميزة WPS لأنها تسمح بهجمات التخمين السريع على رمز PIN.",
            priority = "أولوية قصوى"
        ),
        SecurityGuideItem(
            id = "private_dns",
            category = "خصوصية الاتصال",
            title = "تفعيل نظام DNS الخاص المشفّر (DoT)",
            description = "فعّل Private DNS من إعدادات Android باستخدام مزوّد موثوق مثل 1dot1dot1dot1.cloudflare-dns.com أو dns.quad9.net لحماية استعلاماتك من التنصّت.",
            priority = "موصى به"
        ),
        SecurityGuideItem(
            id = "vpn_public_wifi",
            category = "خصوصية الاتصال",
            title = "استخدام VPN على الشبكات العامة",
            description = "شبكات المقاهي والمطارات معرضة لهجمات الوسيط (MITM). فعّل شبكة خاصة افتراضية موثوقة قبل إدخال أي بيانات حساسة.",
            priority = "أولوية قصوى"
        ),
        SecurityGuideItem(
            id = "device_lock",
            category = "حماية الجهاز",
            title = "تأمين قفل الشاشة والتحديثات الأمنية",
            description = "استخدم رمز مرور قوياً أو بصمة، واحرص على تثبيت تحديثات النظام الشهرية لسد الثغرات الأمنية المعروفة.",
            priority = "أولوية قصوى"
        ),
        SecurityGuideItem(
            id = "disable_adb",
            category = "حماية الجهاز",
            title = "إيقاف تصحيح أخطاء USB عند عدم الحاجة",
            description = "ترك خيار USB Debugging مفعلاً يسمح بالوصول العميق للجهاز عند توصيله بأي حاسوب غير موثوق.",
            priority = "موصى به"
        ),
        SecurityGuideItem(
            id = "mfa_passwords",
            category = "الهوية وكلمات المرور",
            title = "المصادقة الثنائية ومدير كلمات المرور",
            description = "استخدم كلمة مرور فريدة لكل حساب بطول 14 حرفاً فأكثر وفعّل التحقق بخطوتين عبر تطبيق مصادقة أو مفتاح أمان.",
            priority = "أولوية قصوى"
        ),
        SecurityGuideItem(
            id = "phishing_checks",
            category = "الهوية وكلمات المرور",
            title = "التحقق من الروابط وشهادات HTTPS",
            description = "قبل تسجيل الدخول، تأكد من اسم النطاق بدقة، وافحص شهادة SSL/TLS عبر أداة الفاحص لاكتشاف الشهادات المنتهية أو المزيفة.",
            priority = "موصى به"
        )
    )
}
