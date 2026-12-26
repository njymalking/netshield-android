# دليل NetShield للتحري الجنائي الرقمي العملي
**تطوير المشروع: المهندس نجم الدين الشعبي**  
**الإصدار المرجعي: Build 127 – 26 ديسمبر 2026 – 952a162**  
نسخة نصية دراسية مرافقة للدليل المصور PDF. لا تمثل اعتماداً جنائياً.

## 1. دورة العمل الجنائي
التحري الجنائي الرقمي هو جمع وحفظ وفحص وتحليل البيانات الرقمية وتوثيقها بصورة قابلة للمراجعة. تبدأ الدورة بالتفويض وتحديد النطاق، ثم إنشاء قضية وتسجيل حالة المصدر، والاستحواذ أو الاستيراد، وحساب البصمة، والتحليل على نسخة عمل، واستخراج مشتقات، والتحقق والتوثيق والتقرير. لا يكفي العثور على محتوى: يجب توثيق أصله وحدود الاستنتاج. القراءة فقط في البرنامج ليست مانع كتابة عتادياً، والمصدر الحي قد يتغير بمجرد الاتصال به.

## 2. معمارية التطبيق والتبويبات
Kotlin للمنطق، Jetpack Compose للواجهة، Room لسجل القضايا والأدلة والحيازة، ForensicsViewModel لتنسيق حالة الواجهات، وdata/forensics للمحركات. الأدلة الكبيرة تحفظ كملفات خارج سجلات Room، مع URI أو مرجع جلسة وبصمة. تبويبات الأدوات:
- القضايا، الأدلة، الحيازة.
- فحص الصور: الاستحواذ، حاوية ZIP، الأقسام والأنظمة، الملفات والمحذوفات، التواقيع المرشحة، عارض Hex، الارتباط.
- النطاق المصرح، مختبر التشفير، سجل الفحوصات.
- الاستحواذ الخارجي، تحليل أندرويد، استيراد دليل.

## 3. القضايا — CaseManagementScreen.kt
القضية حاوية التحقيق الإدارية. أنشئ قضية برمز فريد وعنوان ومحقق ووصف ومرجع تصريح وحالة وأولوية. الحالات مفتوحة، قيد التحقيق، معلقة، مغلقة. يمكن البحث والتصفية، فتح الأدلة والحيازة، تحرير البيانات، تصدير PDF أو HTML والأرشفة. يمنع الحذف المنضبط للقضايا المرتبطة بالأدلة أو الأحداث؛ الأرشفة تحفظ السجل. Room يستخدم فهارس فريدة ومفاتيح أجنبية RESTRICT.
مثال مختبري: NS-LAB-002 وLAB-EXT4-001.
    
    require(!parentCase.isArchived) {
        "لا يمكن تسجيل دليل جديد داخل قضية مؤرشفة."
    }
    require(evidenceDao.getByCode(cleanCode) == null) {
        "رمز الدليل ($cleanCode) مسجل مسبقاً."
    }

من CaseRepository.kt؛ شروط تسجيل دليل في قضية نشطة وبرمز غير مكرر.

## 4. الأدلة — EvidenceManagementScreen.kt
اختر قضية نشطة، ثم إضافة دليل، واختيار ملف للقراءة فقط. يقرأ التطبيق الاسم والحجم وMagic Bytes ويحسـب SHA-256. أدخل رمز الدليل وتسميته ونوعه وجامعه وملاحظات المصدر، ويمكن إدخال بصمة مرجعية صحيحة الصيغة وإضافة حدث جمع أولي. افتح التفاصيل وأعد التحقق. الأنواع الإدارية مثل PCAP وذاكرة لا تعني أن التطبيق يستطيع إنشاء أو تحليل كل نوع كاملاً. الحالات VERIFIED (مطابقة)، UNVERIFIED (غير متحقق)، MISMATCH (اختلاف)، MISSING_SOURCE (غير متاح). لا يعد المصدر المفقود دليلاً قاطعاً على التلاعب. حزمة ZIP المسجلة لها بصمة خارجية تختلف عن بصمة evidence.bin داخلها؛ احتفظ بالعلاقة مع الصورة الأصلية.

## 5. الحيازة — CustodyScreen.kt
سجل من تعامل مع الدليل ومتى ولماذا: جمع، ختم، فتح ختم، نقل، تحليل، تحقق، تصدير، إيداع، إرجاع. حدد القضية والدليل أو الحدث على مستوى القضية، والمنفذ والغرض والملاحظات؛ عند النقل سجل المسلم والمستلم. كل حدث يحمل sequence وpreviousHash وeventHash. السلسلة عامة، والتصفية حسب القضية للعرض. اضغط تحقق الآن ثم توقيع Keystore ثم تصدير JSON/PDF/DOCX/ZIP. التحقق يعيد حساب الأحداث بالترتيب، ويرفض التباين.

من CaseRepository.computeEventHash، مقتطف:
    
    val encoder = Base64.getUrlEncoder().withoutPadding()
    val fields = listOf(sequence.toString(), caseCode,
        evidenceCode, timestampUtc, action, actor,
        fromHolder, toHolder, purpose, notes, previousHash)
    val canonical = fields.joinToString(".") { f ->
        encoder.encodeToString(f.toByteArray(Charsets.UTF_8))
    }
    val digest = MessageDigest.getInstance("SHA-256")
        .digest(canonical.toByteArray(Charsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }

Base64URL ترميز لا تشفير. يمنع التباس الفواصل داخل الحقول ويوحد التمثيل. إذا أعيد حساب كل الأحداث بعد التلاعب فقد تتسق السلسلة داخلياً؛ لذلك نحتاج رأساً موقعاً أو بصمة مثبتة مستقلاً.

## 6. توقيع الحيازة
من CustodySigner.kt:

    val payload = "netshield-custody-head/v1|seq=$sequence|hash=$headHash"
    val payloadBytes = payload.toByteArray(Charsets.UTF_8)
    val sigBytes = Signature.getInstance(SIGNATURE_ALGO).run {
        initSign(entry.privateKey)
        update(payloadBytes)
        sign()
    }
    val verified = Signature.getInstance(SIGNATURE_ALGO).run {
        initVerify(entry.certificate.publicKey)
        update(payloadBytes)
        verify(sigBytes)
    }

الخوارزمية SHA256withECDSA؛ المفتاح الخاص في Android Keystore، وتصدر بصمة المفتاح العام للتحقق الخارجي. لا يثبت التوقيع وحده هوية الشخص القانونية أو وقتاً موثوقاً TSA. مفتاح APK ومفتاح الحيازة ومفتاح ADB مستقلة.

## 7. مركز الاستحواذ — AcquisitionSection.kt
- Diagnostic Snapshot: لقطة تشخيصية من بيانات الجهاز التي يستطيع التطبيق الوصول إليها، لا RAM أو ذاكرة كاملة.
- Native SAF: اختيار ملفات/مجلد عبر منتقي النظام، تحديد اسم ZIP والوجهة، جمعها، مراجعة البصمة والاكتمال، تسجيل الدليل أو تحليل الحاوية.
- Logical V2: اختيار ملفات أو مجلد، تفويض، حفظ في مساحة التطبيق الخاصة، متابعة تقدم وإلغاء، التحقق من مكتبة الجلسات ثم التصدير أو التسجيل. الحد 2 GiB للملف، 8 GiB إجمالاً و2000 ملف. الجزئي يحتاج إقراراً.
- USB OTG Inventory: اكتشاف وسيط Mass Storage وإذن USB؛ لا يعني التصوير.
- USB Imaging Lab: نسخ قطاعات من وسيط مختبري.
- مكتبات الصور والجلسات: تحقق من المخرجات وصدّرها واربطها بالقضية.
- Termux: مساعد نصي لأداة خارجية، ليس رفع صلاحيات تلقائياً. لا تستخدمه على مصدر غير مفوض.

SAF هو Storage Access Framework وURI معرف مستند. المنطقي يجمع الملفات المختارة المتاحة وليس كل ملفات الهاتف، ولا يضمن لقطة ذرية.

## 8. USB — التصوير الفيزيائي لوسائط مختبرية
OTG يسمح بدور USB Host. BOT هو Bulk-Only Transport، وSCSI مجموعة أوامر تخزين. يدعم المحرك INQUIRY وREAD CAPACITY(10) وREAD(10) فقط. يقيد حدود القطاع ويتحقق من CSW والوسم والبواقي وحالة النجاح. لا يوفر مانع كتابة عتادياً.
الخطوات: صل وسيط اختبار مفوض، حدّث الاكتشاف وامنح الإذن، اختر نطاقاً، تحقق من المساحة والتفويض، ابدأ، راجع التحقق في المكتبة، صدّر الصورة وmanifest. لا تفصل برنامج التشغيل إلا ضمن المختبر بعد إلغاء تحميل الوسيط، وهو لا يضمن منع الكتابة.

من UsbCapturePlan.kt:

    require(geometry.sizeBytes <= MAX_MEDIA_BYTES)
    require(startLba in 0 until geometry.blockCount)
    require(blocks in 1..(geometry.blockCount-startLba))
    val bytes: Long get() = blocks * geometry.blockSize
    val full: Boolean get() = startLba == 0L &&
        blocks == geometry.blockCount
    val scope: String get() = if (full) "FULL"
        else if (startLba == 0L) "PREFIX" else "RANGE"

FULL كامل، PREFIX بداية الوسيط، RANGE نطاق مخصص. LBA رقم القطاع؛ الإزاحة = LBA × حجم القطاع (512/4096). الوسيط حتى 128 GiB، المخصص 512 MiB، احتياطي 256 MiB، لا استئناف. 64 MiB = 131072 قطاعاً عند 512. لا تعتبر RANGE غير صفري قرصاً من LBA صفر. AcquisitionManager يحسب بصمة النقل ثم يعيد قراءة الوجهة:

    writtenHash = writeDigest.digest().hex()
    // ... destination readback
    verifiedHash = verifyDigest.digest().hex()
    if (verifiedHash != writtenHash)
        throw IOException("Output digest mismatch")

المطابقة هنا ليست قراءة ثانية للمصدر. التصدير الكبير يدعم الأجزاء 1 GiB والتحقق من ترتيبها وبصماتها.

## 9. الاستحواذ الخارجي
وصل جهاز اختبار عبر OTG وكابل بيانات، حدث USB واختر الجهاز وراجع VID/PID والواجهات، امنح الإذن، سجل التفويض وحالة المصدر ومخاطر الاتصال الحي. إذا لم يحدد جهاز لا تظهر خيارات القراءة. MTP يعرض كائنات الملفات المصرح بها؛ اختر التخزين والملف، انسخه وتحقق من خصائصه قبل/بعد وحجم المخرجات وبصمتها. لا يقدم MTP صورة خام أو محذوفات أو بيانات تطبيقات خاصة.

## 10. ADB المباشر والتصوير الخام المشروط
ADB = Android Debug Bridge. المسار المباشر USB تجريبي؛ يتطلب مصادقة مسبقة، مفتاح RSA مستقل في Keystore، وإعداداً مختبرياً منفصلاً عن جمع الأدلة لأنه يغير تفويض المصدر. يستعرض ملفات مشتركة ضمن جذر مصرح به، وينقل ملفاً محدداً حتى 512 MiB مع التحقق من هوية الجهاز والمسار وحجم الملف وبصمته قبل وبعد النقل. مسار الحاسوب المرافق tools/acquire_adb.py يعمل ضمن وصول مفوض مماثل.
مسار خام مشروط يقرأ قسماً مختبرياً محدداً من userdata فقط عند إتاحة القراءة مسبقاً وإبلاغ النظام عن وضع القراءة فقط. يقارن قراءتين، حتى 512 MiB أو قسم كامل صغير ضمن الحد. لا يرفع صلاحيات ولا يغير حالة القسم؛ لا يتجاوز التشفير، وليس صورة كاملة للهاتف أو مانع كتابة عتادياً. ما زال الاختبار الفعلي بين هاتفين معلقاً.
من ExternalAcquisitionPolicy.kt:

    if (!context.existingReadAccess || !context.destinationSeparate)
        return Decision(false, "Existing authorized read access and separate destination required")
    val size = context.expectedBytes ?: return Decision(false,
        "Acquisition size must be established")
    if (size <= 0 || context.availableBytes < size)
        return Decision(false, "Insufficient or invalid destination capacity")

هذه سياسة fail-closed ترفض العمل عند غياب الشروط؛ تمنع عمليات تثبيت التطبيق على المصدر، ROOT، فتح محمل الإقلاع، الكتابة والحذف ضمن مسار الاستحواذ.

## 11. استيراد دليل محلي
أدخل مرجع التفويض والحالة الأولية وأقر مخاطر المصدر. اختر ملفاً عادياً أو فعّل وضع استيراد حزمة NetShield/ADB الأصلية. يمكن إدخال SHA-256 مستقلة للمحتوى الداخلي. يتحقق التطبيق ثم يحتفظ بملف ZIP الأصلي كما هو، وإيصال استيراد منفصل داخل التطبيق. الحد 1 GiB، ويمكن التصدير والتسجيل. ليس تصويراً مادياً.

## 12. حاويات ZIP ومقاومة التلاعب
حاوية الاستحواذ المنطقي V1 تحوي manifest.json والملفات المختارة. افتحها في فحص الصور، تبويب ZIP؛ راجع المطابق والمتباين وغير المدرج والمفقود. ZIP العادي ليس بالضرورة حاوية جنائية. حدود ZipEvidenceInspector: 500 ملف، 64 MiB لكل ملف، 256 MiB مجموع، manifest 2 MiB، استخراج للمعاينة 4 MiB.
حزمة الدليل الخارجي/المشتق تحوي evidence.bin وacquisition.json وSHA256SUMS.txt. تستورد بوضع الحزمة الأصلية. ExternalBundleVerifier يرفض العناصر والمفاتيح المكررة والغير متوقعة، ويقارن الطول وCRC والهاش. مقتطف:

    val names=setOf("evidence.bin","acquisition.json","SHA256SUMS.txt")
    // ... check unique names, bounds, CRC
    val metaHash=hash(metadata)
    require(metaHash==expected["acquisition.json"]) {
        "Metadata digest mismatch"
    }
    // ... compute payload digest
    require(actual==declared &&
        (trustedSha256==null || actual==trustedSha256)) {
        "Evidence digest mismatch"
    }

CRC لفحص بنيوي، SHA-256 لمطابقة مرجع. إعادة حساب كل البصمات بعد التلاعب قد تجعل الحزمة متسقة داخلياً؛ قارن مرجعاً مستقلاً.

## 13. فحص صور الأقراص والأقسام
اختيار RAW/IMG/DD أو ملف ثنائي، وتحديد 512 أو 4096 بايت. تبويب الأقسام والأنظمة يعرض MBR/GPT والأقسام والإزاحات وأنظمة الملفات. GPT له GUID وترويسة ومصفوفة أقسام وCRC32، مع فحص الحدود. ‏MBR جدول أقدم. القسم نطاق قطاعات، نظام الملفات ينظم تخصيصها. Magic Bytes مؤشر وليس تحققاً شاملاً. إذا كانت الصورة نظام ملفات مستقل قد لا توجد GPT وهذا طبيعي.
DiskImageAnalyzer للفحص العام؛ AndroidPartitionAnalyzer وGptImageInspector لمسار أندرويد (GPT أو نظام مستقل)، لا تخلط بين نطاق الدعم. مثال LBA 2048 × 512 = 1048576 بايت.

## 14. الملفات والمحذوفات
FAT32: مدخلات الدليل وأسماء 8.3/LFN وcluster وسلاسل FAT. علامة الحذف لا تضمن بقاء البيانات. exFAT: مجموعات سجلات الملفات، خرائط التخصيص ومواقع العناقيد، قد يعتمد الاسترداد على افتراض استمرار الكتل. NTFS: سجلات MFT والسمات والأزمنة $SI/$FN؛ اختلافها قرينة لا إثبات تزوير. اختر صورة، ثم الملفات والمحذوفات، فلتر واختر مدخلاً، استخراج وتحليل أو محاولة استرداد، احفظ المشتق بعيداً عن الأصل، وثق الافتراضات. TRIM وإعادة التخصيص والتشفير تحد الاسترداد.
اختبار سابق: استرداد ZIP من لقطة exFAT جزئية 64 MiB، حجمه 2615854 بايت، وفك الضغط ناجح؛ لم تتوفر بصمة أصلية قبل الحذف.

## 15. Hex والتواقيع وتحليل الملف
Hex Viewer: أدخل Byte Offset واضغط عرض 256B. PDF مثلاً يبدأ غالباً 25 50 44 46. Signature Scan يبحث عن تواقيع مرشحة، وCarving يقتطع نطاقاً محدوداً، لا يثبت اكتمال الملف. بعد الاستخراج يحسب ExtractedFileAnalyzer SHA-256 وMD5 (للتوافق لا أمان التصادم)، يراجع اختلاف الامتداد والتوقيع، إنتروبيا شانون، بيانات EXIF الأساسية في JPEG، السلاسل النصية ومعاينة آمنة. الإنتروبيا 0–8 بت لكل بايت؛ ارتفاعها قد يشير إلى ضغط أو تشفير، لا يثبت أيهما.

    entropy -= p * (ln(p) / ln(2.0))

من calculateEntropy؛ p احتمال قيمة بايت. لا تشغل ملفاً مشتبه به للفحص.

## 16. تحليل أندرويد
افتح التبويب، اختر القطاع حسب الصورة ثم RAW/IMG/DD من مزود يدعم seek. يحسب البصمة قبل وبعد الفحص دون نسخة مؤقتة أو mount. يعرض الحجم والبصمة وGPT أو مؤشرات نظام مستقل ونتائج ext4/F2FS. اختر مرشحاً مؤهلاً، أدخل تصريحاً، استخرج وتحقق وصدّر ZIP، ثم سجله بالدليل. احفظ تقرير PDF أو DOCX أو JSON. البصمة تُحسب بالقراءة المتدفقة من ImageReadSource.kt:

    return RandomAccessFile(file, "r").use {
        block(ChannelImageSource(it.channel))
    }
    // Inside ImageFingerprint.sha256:
    val size = source.length()
    require(size > 0)
    val digest = MessageDigest.getInstance("SHA-256")
    source.seek(0)
    var remaining = size
    val buffer = ByteArray(65536)
    while (remaining > 0) {
        check(!cancelled()) { "Image verification cancelled" }
        val chunk = if (remaining >= buffer.size) buffer
            else ByteArray(remaining.toInt())
        source.readFully(chunk)
        digest.update(chunk)
        remaining -= chunk.size
    }
    check(source.length() == size) { "Image size changed" }

64 KiB لكل دفعة بدل تحميل الصورة كلها. التحقق يرفض اختلاف البصمة قبل/بعد.

## 17. ext4: البنية والتحليل
Superblock يصف الهندسة والميزات، وتوقيع 0xEF53 يظهر عند الإزاحة النسبية 1080. Group descriptors تحدد خرائط تخصيص الكتل والعقد وجداول inode. Inode يحمل وصف الملف وأوقاته وحجمه وروابطه؛ الدليل يربط الاسم بالرقم. Extent يربط نطاقاً منطقياً بفيزيائي. CRC32C يتحقق من البنى المدعومة: superblock، descriptor، bitmap، inode، directory، extent. حالات التخصيص ALLOCATED/FREE/UNKNOWN. Hole أو Unwritten تعاد كأصفار منطقية. فحص الدليل حتى 512 مدخلاً وعمق 4 و128 كتلة للدليل، 8 MiB للملف و64 MiB ميزانية البصمات. يرفض ميزات غير مدعومة؛ CRC32C enabled لا تعني تحقق كامل النظام.

## 18. ext4: المحذوفات
ExtDeletedInodeInspector يفحص العقد الحرة، حتى 4096 في الجولة و128 مرشحاً. مقتطف:

    if(mode and 0xf000==0x8000 && i.u16(26)==0 && deletion>0) {
        require(integrity.inode(n,i.array())) {
            "Stale inode checksum mismatch"
        }
        // ... record candidate metadata
    }

مرشح عادي، صفر روابط، dtime غير صفري، checksum صحيح عند الدعم. لا يعني اكتشاف المرشح استرداده. ExtDeletedRecovery يشترط صورة نظام كاملة، خريطة داخلية كثيفة، checksum صالح، كل الكتل حرة وغير متداخلة مع المناطق الوصفية التي يفحصها المحرك. مقتطف:

    require(n>=first && metadata.none { n in it }) {
        "Extent references filesystem metadata"
    }
    // ... verify block bitmap
    require(ExtAllocationBitmap.bit(bits,(n-first)%bpg)==
        ExtAllocationBitmap.State.FREE) {
        "Mapped block is allocated; recovery refused"
    }

بعد إعادة تحقق البصمة والمرشح تحفظ bytes وSHA-256 وinode والكتل وبصمة المصدر. اسم inode-N.bin مشتق، وليس الاسم الأصلي. قد تكون كتل حرة تعرضت لإعادة استخدام أو TRIM.

## 19. F2FS: نقاط التحقق والجداول
Flash-Friendly File System مصمم للفلاش. Superblock مزدوج، Checkpoint حزمة حالة لها نهايتان وCRC وإصدار، NAT يربط NID بموقع العقدة وإصدارها، SIT يصف تخصيص كتل المقطع، SSA يصف ملكية البيانات. Journal overlay يطبق تحديثات NAT/SIT المدعومة دون replay شامل. الاختيار يفضل نقطة تحقق أحدث صالحة ويرفض التساوي أو الالتباس. عند تعارض النسختين لا يفترض صحة واحدة؛ وعند تعذر journal يمكن إظهار عينة أساسية مع تحذير دون اعتماد استخراج مباشر. دعم محدود لبنى 4 KiB وعينة NAT/SIT.

## 20. F2FS: استخراج مباشر
F2fsDirectFile يدعم ملفات عادية حتى 1 MiB، بعناوين مباشرة وبنية inode قديمة، وحالة نظيفة ومقاطع بيانات مغلقة. مقتطف:

    require(n.getLong(24)==count.toLong()+1) {
        "Unexpected inode block accounting"
    }
    val blocks=(0 until count).map { n.u32(360+it*4) }
    require(blocks.distinct().size==count && nodeBlock !in blocks)
    // ... allocation and closed-segment checks
    require(summary[4091]==0.toByte() && b.u32(at)==nid &&
        summary[at+4].toInt() and 255==version &&
        b.getShort(at+5).toInt() and 65535==index) {
        "SSA data ownership mismatch"
    }

يقرأ الكتل وفق الترتيب والحجم الفعلي، ويقارن NID والإصدار والإزاحة. يعيد F2fsDerivedEvidence التحقق من المصدر ونقطة التحقق والعقدة قبل الحفظ، ويصدر دليل مشتقاً. لا يثبت الاسم والمسار الأصليين، ولا يدعم استرداد F2FS المحذوفات أو الملفات المشفرة أو كل الميزات الحديثة.

## 21. الارتباط والنطاق والتشفير وسجل الفحوصات
الارتباط: تشغيل ForensicCorrelationEngine؛ مؤشرات تباين الهاش، المصدر المفقود، CRC خاطئ أو ملفات ZIP مفقودة/غير مدرجة، وتوصيات وتصدير JSON. ليست حكماً على النية أو الهوية. النطاق المصرح: قائمة بيضاء لأهداف الشبكة، المنع افتراضي عند فراغها. سجل الفحوصات: نتائج فحص سابقة ومشاركة وتصفية، لا يساوي سلسلة الحيازة. مختبر التشفير: تقييم وتوليد كلمات مرور وتجزئة نصوص ومقارنتها ودليل تعليمي؛ ليس أداة لكسر تشفير الهواتف. قفل التطبيق بالبصمة أو الرمز لا يساوي تشفير كل الأدلة. النسخ الاحتياطي معطل وتوقيع APK يمنع النسخة القابلة للتصحيح.

## 22. التقارير
CaseReportExporter وCasePdfExporter لتقرير القضية HTML/PDF. CustodyDocumentExporter لتقارير الحيازة وتحليل أندرويد PDF/DOCX؛ JSON للتحقق الآلي. VerifiedReportIO يتحقق من المخرجات. اذكر المصدر والنطاق والإصدار والتوقيت UTC والبصمة والطريقة والتحذيرات والمشتقات. CI يفحص جسم PDF وXML في DOCX، لكن توافق جميع برامج العرض غير مثبت. لا تعدل نسخة مرجعية موقعة؛ اعمل على مشتق.

## 23. نتائج الاختبار EXT4
LAB-EXT4-001: 2098176 بايت؛ بصمة الصورة:
    
    bfc0134d548acfb9816493d4c40c8320631c04664b5af0b7f75825f04e7c7e02

6 ملفات حالية، 3 مرشحات، 118 inode مفحوصة، 111 حرة، 0 غير متاحة. sparse.bin: hole واحد وunwritten واحد. inode 15: 61 B، كتلة 60؛ inode 16: 52 B، كتلة 61. الحزمتان المرفقتان اجتازتا إعادة التحقق من CRC والبصمات والمحتوى ومقارنته بالكتل الأصلية بايتاً ببايت. inode 18 يشير في العينة إلى كتلة أعيد تخصيصها؛ لم يظهر دليل محفوظ، لكن رسالة سبب الرفض الفعلية غير موثقة. العينة اصطناعية وليست حذفاً حقيقياً من هاتف.

## 24. نتائج الاختبار F2FS
LAB-F2FS-001: 33554432 بايت؛ بصمة الصورة:

    b85e06947b5489f0d62737fd4a838c0836c337a88e412503af83d88c80bd6444

نسختا Superblock صالحـتان، Checkpoint 2 version 2، COMPACT Journal مع سجل NAT وSIT واحد لكل منهما. 3640 NAT و8 SIT دون تعارض عدادات في العينة. NID 5: 50 B من 4608؛ NID 6: 5147 B من 5120 و5121، مصدر NAT JOURNAL. NID 7 و8 غير مؤهلين. الحزمتان المرفقتان طابقتا الصورة وبصمات المرجع وكل 5197 بايت. لا يعد هذا اختبار استرداد محذوفات F2FS.

## 25. أسئلة المناقشة
- لماذا SHA-256؟ سلامة المحتوى مقارنة بمرجع، لا تشفير؛ MD5 لا يعتمد عليه لمقاومة التصادم.
- لماذا CRC أيضاً؟ للتحقق البنيوي من البيانات الوصفية؛ ليس إثبات الأصالة.
- لماذا سلسلة الحيازة؟ توثق التسلسل وتربط الأحداث؛ رأس موقع أو مرجع مستقل يمنع الاعتماد على اتساق داخلي وحده.
- هل التصوير الجزئي يساوي الكامل؟ لا، سجل LBA البداية وطول النطاق وسعة الوسيط.
- لماذا رفض ملف محذوف؟ قد تكون كتلته مخصصة لملف حالي أو خريطته غير سليمة؛ لا تنسب بيانات غير موثوقة إليه.
- لماذا NID 6 مثال مهم؟ جمع 4096 + 1051 بايت بالترتيب من كتلتين مع journal.
- هل ADB يفتح كل ذاكرة الهاتف؟ لا، المصادقة لا تمنح صلاحيات خام أو فك تشفير.
- كيف تمنع تعديل المصدر؟ قراءة فقط وفصل الوجهة وتحقق بصمات، لكن لا مانع كتابة عتادي.
- هل الاختبارات تثبت الاعتماد الجنائي؟ لا؛ تثبت الحالات الاصطناعية المختبرة. MTP/ADB الخام الفعلي، اختبار التلاعب والتقارير الجديدة وربط المشتقات بالحيازة ما زالت تحتاج تحققاً.

## 26. قاموس سريع
Evidence دليل؛ Artifact أثر؛ Acquisition جمع نسخة؛ Derived Evidence دليل مشتق؛ Hash تجزئة؛ CRC فحص أخطاء بنيوي؛ Manifest سجل نطاق ومحتويات وبصمات؛ Chain of Custody سجل التعامل؛ Digital Signature توقيع بمفتاح خاص؛ UTC توقيت عالمي؛ SAF منتقي مستندات؛ URI معرف؛ LBA عنوان قطاع؛ Cluster وحدة تخصيص؛ Extent نطاق كتل؛ Inode عقدة بيانات وصفية؛ MFT جدول NTFS؛ NAT عنوان عقدة؛ SIT تخصيص مقطع؛ SSA ملخص ملكية؛ EXIF بيانات JPEG؛ Entropy مقياس تنوع؛ TRIM تحرير بيانات الفلاش؛ Fail-closed رفض عند غياب الشروط.

## 27. المرجع وخطة المناقشة
[الشيفرة المرجعية](https://github.com/njymalking/netshield-android/tree/952a16288f9da98b2200b264a09fdc0a41ad0a05) – [بناء 127](https://github.com/njymalking/netshield-android/actions/runs/51856463928) – [حزم الاختبار](https://github.com/njymalking/netshield-android/tree/lab/forensic-fixtures/lab-fixtures).
المقتطفات مختصرة من ملفات المصدر وليست ملفات قابلة للتجميع مستقلة. راجع data/local/CaseRepository.kt وdata/forensics/CustodySigner.kt وImageReadSource.kt وExternalBundleVerifier.kt وacquisition/AcquisitionManager.kt وExtDeletedRecovery.kt وF2fsDirectFile.kt تحت app/src/main/java/com/example/. راجع tools/verify_custody.py وtools/verify_acquisition.py وtools/verify_usb_image.py للتحقق المستقل، وdocs/NS-020-final-validation-matrix.md لحدود الاختبار.
اعرض التفويض والقضية، ثم الدليل والحيازة، ثم مثال التحليل والاستخراج، ثم الكود الحساس والتقرير، ثم حدود الوظائف. لا تدّعِ دعم جميع الأجهزة أو تجاوز التشفير أو اعتماداً رسمياً.
