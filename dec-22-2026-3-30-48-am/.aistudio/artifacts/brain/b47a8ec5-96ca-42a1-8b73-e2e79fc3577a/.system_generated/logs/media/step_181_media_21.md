# رفع NetShield Stage 14 وبناء APK على GitHub

## أسرع طريقة على Windows

1. نزّل `NetShield_stage14_github_ready.zip` وفكّه في مجلد التنزيلات.
2. افتح PowerShell داخل المجلد الذي يحتوي `upload_stage14_to_github.ps1`.
3. شغّل:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\upload_stage14_to_github.ps1
```

إذا وضعت الأرشيف في مكان مختلف:

```powershell
.\upload_stage14_to_github.ps1 -ArchivePath "D:\Downloads\NetShield_stage14_github_ready.zip"
```

البرنامج النصي ينفذ تلقائيًا: استخراج الأرشيف، استنساخ مستودع `njymalking/netshield-android`، إنشاء فرع `stage14-build-2026-12-22`، نسخ محتويات المشروع إلى جذر المستودع دون نسخ `.git` أو ملفات الأسرار، ثم commit وpush.

يتطلب ذلك تثبيت Git for Windows وتسجيل الدخول إلى GitHub عند طلبه. لا يرفع الملف `.env` أو مفاتيح التوقيع.

## متابعة البناء

بعد نجاح `git push` افتح:

https://github.com/njymalking/netshield-android/actions

يجب أن يبدأ سير العمل `NetShield Android CI and APK Build` تلقائيًا على فرع الدمج. ينتظر تنفيذ:

- `:forensics-core:test`
- `:forensics-desktop:compileKotlin`
- `:app:testDebugUnitTest`
- `:app:assembleDebug`
- `:app:assembleRelease` مع R8 وResource Shrinking

عند نجاح التشغيل، افتح تفاصيله ثم قسم **Artifacts** ونزّل `NetShield-Stage14-APKs`. يحتوي على:

- `app-debug.apk`: نسخة الاختبار على الهاتف.
- `app-release.apk`: نسخة Release مصغّرة وموقّعة بمفتاح CI مؤقت؛ للاختبار فقط وليست صالحة للنشر في المتاجر.
- `mapping.txt`: ملف R8 المطابق لذلك البناء؛ احتفظ به خاصًا ولا تنشره.

ثبّت نسخة Debug عبر USB:

```powershell
adb install -r .\app-debug.apk
```

أو انقل APK إلى الهاتف وافتحه مع السماح بالتثبيت من المصدر الذي استخدمته.

## متطلبات إصدار المتاجر

لا تستخدم مفتاح CI المؤقت للنشر. قبل إنشاء إصدار إنتاجي، أضف keystore الخاص بك وكلمات المرور إلى GitHub Actions Secrets، واضبط توقيع Release عليها، واحتفظ بملف `mapping.txt` بشكل خاص ومطابق لنسخة الإصدار.

## تنبيه التحقق

نجحت فحوص XML وYAML وإعدادات R8 وسياسة النسخ الاحتياطي محليًا، كما اجتازت اختبارات Chain of Custody الثلاثة فحصًا محليًا بسيطًا. لم يتم تشغيل Gradle/Android SDK محليًا في بيئة إعداد الأرشيف؛ نتيجة GitHub Actions هي التي ستثبت نجاح بناء Android الفعلي.
