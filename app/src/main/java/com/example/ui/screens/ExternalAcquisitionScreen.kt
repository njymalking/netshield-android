package com.example.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.hardware.usb.UsbManager
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.example.data.forensics.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONObject

@Composable
fun ExternalAcquisitionScreen(modifier: Modifier = Modifier, onRegisterExport: (android.net.Uri) -> Unit = {}) {
    val context = LocalContext.current
    val manager = remember(context) { context.getSystemService(Context.USB_SERVICE) as UsbManager }
    val scope = rememberCoroutineScope()
    var devices by remember { mutableStateOf(emptyList<ExternalUsbInventory.Candidate>()) }
    var selected by remember { mutableStateOf<ExternalUsbInventory.Candidate?>(null) }
    var authorization by remember { mutableStateOf("") }
    var initialState by remember { mutableStateOf("") }
    var acknowledged by remember { mutableStateOf(false) }
    var existingAccess by remember { mutableStateOf(false) }
    var adbRoot by remember { mutableStateOf("/storage/emulated/0/Documents") }
    var adbPath by remember { mutableStateOf("") }
    var adbDirectory by remember { mutableStateOf("") }
    var adbEntries by remember { mutableStateOf(emptyList<AdbReadScope.Entry>()) }
    var rawConfirmed by remember { mutableStateOf(false) }
    var rawSize by remember { mutableStateOf(64L*1024*1024) }
    var rawInfo by remember { mutableStateOf<AdbReadScope.RawGeometry?>(null) }
    var labPreparation by remember { mutableStateOf(false) }
    var storages by remember { mutableStateOf(emptyList<Int>()) }
    var storage by remember { mutableStateOf<Int?>(null) }
    var parents by remember { mutableStateOf(listOf(-1)) }
    var entries by remember { mutableStateOf(emptyList<ExternalMtpReader.Entry>()) }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("") }
    var progress by remember { mutableStateOf(0L) }
    var expected by remember { mutableStateOf(0L) }
    val cancelled = remember { AtomicBoolean(false) }
    DisposableEffect(Unit) { onDispose { cancelled.set(true) } }
    fun policy(source: ExternalUsbInventory.Candidate, bytes: Long?) =
        ExternalAcquisitionPolicy.Context(authorization.trim(), source.deviceName,
            initialState.isNotBlank(), true, context.filesDir.usableSpace, bytes, existingAccess, acknowledged)
    fun runOperation(stage:String = "", block: suspend () -> Unit) {
        if (busy) return
        busy = true; status = ""; cancelled.set(false); progress = 0; expected = 0
        scope.launch {
            try { block() }
            catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (e: Exception) { status = stage + (e.message ?: "تعذر تنفيذ العملية") }
            finally { busy = false }
        }
    }
    val archiveRoot = remember(context) { File(context.filesDir, "external-acquisitions") }
    var saved by remember { mutableStateOf(emptyList<ExternalAcquisitionArchive.Record>()) }
    var verifiedExport by remember { mutableStateOf<android.net.Uri?>(null) }
    var exportId by remember { mutableStateOf<String?>(null) }
    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/zip")) { uri ->
        val id = exportId
        exportId = null
        if (uri != null && id != null) runOperation {
            verifiedExport = null
            val result = withContext(Dispatchers.IO) {
                val temp = File.createTempFile("external-export-", ".zip", context.cacheDir)
                try {
                    temp.outputStream().use { ExternalAcquisitionArchive.export(archiveRoot, id, it) }
                    val digest = java.security.MessageDigest.getInstance("SHA-256")
                    val expectedHash = temp.inputStream().use { input ->
                        val b = ByteArray(65536)
                        while (true) { val n = input.read(b); if (n < 0) break; digest.update(b, 0, n) }
                        digest.digest()
                    }
                    requireNotNull(context.contentResolver.openOutputStream(uri, "wt")).use { out ->
                        temp.inputStream().use { it.copyTo(out) }
                    }
                    val actualHash = requireNotNull(context.contentResolver.openInputStream(uri)).use { input ->
                        val md = java.security.MessageDigest.getInstance("SHA-256")
                        val b = ByteArray(65536)
                        while (true) { val n = input.read(b); if (n < 0) break; md.update(b, 0, n) }
                        md.digest()
                    }
                    check(java.security.MessageDigest.isEqual(expectedHash, actualHash)) { "Export readback mismatch" }
                    "تم تصدير الحزمة والتحقق من بصمتها"
                } finally { temp.delete() }
            }
            verifiedExport = uri
            status = result
        }
    }
    fun refresh() {
        devices = ExternalUsbInventory.scan(manager)
        adbEntries=emptyList(); adbDirectory=""; adbPath=""; rawInfo=null; rawConfirmed=false; existingAccess=false; acknowledged=false; initialState=""
        selected = null; storages = emptyList(); storage = null; entries = emptyList(); parents = listOf(-1)
    }
    fun listAt(id: Int, stack: List<Int>) {
        val source = selected ?: return
        val p = policy(source, null)
        runOperation {
            val result = withContext(Dispatchers.IO) {
                val usb = requireNotNull(manager.deviceList[source.deviceName]) { "الجهاز غير متصل" }
                require(usb.vendorId == source.vendorId && usb.productId == source.productId)
                ExternalMtpSession.open(manager, usb, p).use { it.list(id, stack.last()) }
            }
            storage = id; parents = stack; entries = result
            status = "عدد العناصر: ${result.size}"
        }
    }
    Column(modifier.verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("الاستحواذ الجنائي الخارجي", style = MaterialTheme.typography.titleLarge)
        Text("أجهزة اختبار مصرح بها فقط. الاتصال بجهاز حي قد يغير حالته؛ لا يوجد مانع كتابة عتادي.")
        Text("ADB: أداة الحاسوب الرسمية المرافقة tools/acquire_adb.py تنشئ حزمة ZIP من ملف مشترك مصرح به. انقلها إلى تخزين المحقق ثم اختر وضع استيراد حزمة NetShield / ADB الأصلية من شاشة استيراد الأدلة للتحقق منها وحفظها دون تغيير. الاتصال المباشر المختبري عبر USB-OTG متاح للأجهزة ذات ADB المفوض مسبقاً؛ التصوير الخام المشروط متاح في قسم userdata المختبري عند توفر قراءة مسبقة ووضع قراءة فقط.")
        Button(enabled = !busy, onClick = { runCatching { refresh() }.onFailure { status = it.message.orEmpty() } }) { Text("تحديث أجهزة USB") }
        devices.forEach { device ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text(device.deviceName + " | USB ID: " + (device.deviceId ?: "—"))
                    Text("VID: %04X | PID: %04X".format(device.vendorId, device.productId))
                    Text("MTP/PTP: ${device.possibleMtp} | ADB: ${device.possibleAdb} | USB: ${device.permissionGranted}")
                    Button(enabled = !busy && (device.possibleMtp || device.possibleAdb), onClick = {
                        selected = device; labPreparation=false; adbEntries=emptyList(); adbDirectory=""; adbPath=""; rawInfo=null; rawConfirmed=false; existingAccess=false; acknowledged=false; initialState=""; storages = emptyList(); storage = null; entries = emptyList(); parents = listOf(-1)
                    }) { Text("اختيار الجهاز") }
                }
            }
        }
        val source = selected
        if (source != null) {
            Text("المصدر: ${source.deviceName}")
            OutlinedTextField(authorization, { authorization = it }, enabled = !busy, label = { Text("مرجع التفويض") })
            OutlinedTextField(initialState, { initialState = it }, enabled = !busy, label = { Text("حالة الجهاز قبل الاتصال") })
            Row { Checkbox(acknowledged, { acknowledged = it }, enabled = !busy); Text("أقر بمخاطر تغير حالة المصدر") }
            Row { Checkbox(existingAccess, { existingAccess = it }, enabled = !busy); Text("الوصول للملفات مصرح ومتاح مسبقاً") }
            val ready = authorization.isNotBlank() && initialState.isNotBlank() && acknowledged && existingAccess
            Button(enabled = ready && !busy, onClick = {
                runCatching {
                    val usb = requireNotNull(manager.deviceList[source.deviceName])
                    require(usb.vendorId == source.vendorId && usb.productId == source.productId)
                    val intent = Intent(context.packageName + ".EXTERNAL_USB_PERMISSION").setPackage(context.packageName)
                    manager.requestPermission(usb, PendingIntent.getBroadcast(context, 831, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
                    status = "وافق على إذن USB ثم اختر عملية MTP أو ADB المناسبة"
                }.onFailure { status = it.message.orEmpty() }
            }) { Text("طلب إذن USB") }
            if(source.possibleAdb) {
                Text("ADB مباشر — مختبر تجريبي",style=MaterialTheme.typography.titleMedium)
                Text("تهيئة المفتاح مرحلة منفصلة لجهاز الاختبار فقط وقد تغير تفويضاته. لا تهيئ جهاز دليل فعلي.")
                Row { Checkbox(labPreparation,{labPreparation=it},enabled=!busy); Text("أوافق على إعداد مفتاح ADB في جهاز مختبري قبل جمع الأدلة") }
                Button(enabled=labPreparation && !busy,onClick={
                    labPreparation=false
                    existingAccess=false; initialState=""; acknowledged=false
                    adbEntries=emptyList(); adbDirectory=""; adbPath=""
                    runOperation("تهيئة ADB • ") {
                        status="وافق على مفتاح ADB على الجهاز المختبري إن ظهر طلب المصادقة"
                        withContext(Dispatchers.IO) { NativeAdbUsb.prepareLab(manager,source,true) { cancelled.get() } }
                        status="تم الاتصال المختبري؛ لم تُقرأ ملفات. سجل حالة المصدر الجديدة قبل الاكتساب."
                        existingAccess=false; initialState=""
                    }
                }) { Text("تهيئة مفتاح المختبر فقط") }
                OutlinedTextField(adbRoot,{adbRoot=it.take(1024); adbDirectory=""; adbEntries=emptyList(); adbPath=""},enabled=!busy,textStyle=LocalTextStyle.current.copy(textDirection=androidx.compose.ui.text.style.TextDirection.Ltr),label={Text("المجلد المشترك المصرح")},modifier=Modifier.fillMaxWidth())
                fun browse(path:String) {
                    val root=adbRoot.trim(); val auth=authorization.trim(); val state=initialState
                    adbEntries=emptyList(); adbDirectory=""; adbPath=""
                    runOperation("استعراض المجلد • ") {
                        val result=withContext(Dispatchers.IO) {
                            val job=kotlin.coroutines.coroutineContext[kotlinx.coroutines.Job]
                            NativeAdbUsb.listDirectory(manager,source,root,path,auth,state,true,true) { cancelled.get() || job?.isActive==false }
                        }
                        adbDirectory=path; adbEntries=result
                        status="عدد العناصر المسموح بعرضها: "+result.size
                    }
                }
                Button(enabled=ready && !busy,onClick={browse(adbRoot.trim())}) { Text("استعراض المجلد المصرح") }
                if(adbDirectory.isNotBlank()) {
                    Text(adbDirectory)
                    if(adbDirectory!=adbRoot.trim()) OutlinedButton(enabled=ready && !busy,onClick={browse(adbDirectory.substringBeforeLast('/'))}) { Text("المجلد السابق") }
                    adbEntries.forEach { entry ->
                        OutlinedButton(enabled=ready && !busy,onClick={ if(entry.directory) browse(entry.path) else adbPath=entry.path },modifier=Modifier.fillMaxWidth()) {
                            Text((if(entry.directory) "مجلد: " else "ملف: ")+entry.path.substringAfterLast('/'))
                        }
                    }
                }
                OutlinedTextField(adbPath,{adbPath=it.take(1024)},enabled=!busy,textStyle=LocalTextStyle.current.copy(textDirection=androidx.compose.ui.text.style.TextDirection.Ltr),label={Text("المسار الكامل للملف")},modifier=Modifier.fillMaxWidth())
                Button(enabled=ready && !busy && adbPath.isNotBlank(),onClick={
                    val auth=authorization.trim(); val state=initialState; val r=adbRoot.trim(); val p=adbPath.trim()
                    runOperation("قراءة الملف • ") {
                        val record=withContext(Dispatchers.IO) {
                            val job=kotlin.coroutines.coroutineContext[kotlinx.coroutines.Job]
                            NativeAdbUsb.acquire(manager,source,archiveRoot,r,p,auth,state,true,true,{cancelled.get() || job?.isActive==false}) { n,total -> progress=n; expected=total }
                        }
                        saved=withContext(Dispatchers.IO) { ExternalAcquisitionArchive.list(archiveRoot) }
                        status="تم حفظ الملف عبر ADB والتحقق: "+record.sha256
                    }
                }) { Text("قراءة الملف عبر ADB والتحقق منه") }
                HorizontalDivider()
                Text("تصوير userdata الخام — مختبري مشروط",style=MaterialTheme.typography.titleMedium)
                Text("لا يرفع التطبيق الصلاحيات ولا يغير وضع القسم. يتطلب وصولاً مصرحاً مسبقاً وقسم بيانات يبلغ النظام أنه للقراءة فقط. قد تكون البيانات مشفرة.")
                Row { Checkbox(rawConfirmed,{rawConfirmed=it; rawInfo=null},enabled=!busy); Text("أؤكد أن قسم userdata المختبري مصرح بفحصه بالكامل") }
                Button(enabled=ready && rawConfirmed && !busy,onClick={
                    rawInfo=null
                    runOperation {
                        rawInfo=withContext(Dispatchers.IO) { NativeAdbUsb.probeRaw(manager,source,true) { cancelled.get() } }
                        status=if(rawInfo?.readOnly==true) "تمت قراءة هندسة القسم؛ ستُعاد جميع الفحوص قبل التصوير" else "القسم لا يبلغ عن وضع القراءة فقط؛ التصوير مرفوض"
                    }
                }) { Text("فحص إمكانية القراءة الخام") }
                rawInfo?.let { g ->
                    Text(g.canonicalPath+" | "+g.bytes+" B | sector "+g.sectorBytes+" B")
                    Text(if(g.readOnly) "قراءة فقط حسب النظام (ليس مانع كتابة عتادياً)" else "غير مؤهل للتصوير")
                    listOf(64L,256L,512L,0L).forEach { mib ->
                        val bytes=mib*1024*1024
                        val valid=runCatching { AdbReadScope.plan(g,bytes) }.isSuccess
                        Row { RadioButton(selected=rawSize==bytes,enabled=valid && !busy,onClick={rawSize=bytes})
                            Text(if(mib==0L) "القسم كاملاً (حتى 512 MiB)" else "أول "+mib+" MiB من القسم") }
                    }
                    Button(enabled=ready && rawConfirmed && !busy && runCatching { AdbReadScope.plan(g,rawSize) }.isSuccess,onClick={
                        val auth=authorization.trim(); val state=initialState; val size=rawSize
                        rawConfirmed=false; rawInfo=null
                        runOperation {
                            val record=withContext(Dispatchers.IO) {
                                val job=kotlin.coroutines.coroutineContext[kotlinx.coroutines.Job]
                                NativeAdbUsb.captureRaw(manager,source,archiveRoot,size,g,auth,state,true,true,true,{cancelled.get() || job?.isActive==false}) { n,total -> progress=n; expected=total }
                            }
                            saved=withContext(Dispatchers.IO) { ExternalAcquisitionArchive.list(archiveRoot) }
                            status="تم حفظ صورة القسم أو النطاق ومطابقة القراءتين: "+record.sha256
                        }
                    }) { Text("تصوير النطاق والتحقق بقراءتين") }
                }
            }
            Button(enabled = source.possibleMtp && ready && !busy, onClick = {
                val p = policy(source, null)
                runOperation {
                    storages = withContext(Dispatchers.IO) {
                        val usb = requireNotNull(manager.deviceList[source.deviceName])
                        require(usb.vendorId == source.vendorId && usb.productId == source.productId)
                        ExternalMtpSession.open(manager, usb, p).use { it.storageIds() }
                    }
                    entries = emptyList(); storage = null; parents = listOf(-1)
                    status = "وحدات التخزين: ${storages.size}"
                }
            }) { Text("قراءة وحدات التخزين") }
            storages.forEach { id -> Button(enabled = ready && !busy, onClick = { listAt(id, listOf(-1)) }) { Text("Storage %08X".format(id)) } }
            val id = storage
            if (id != null && parents.size > 1) Button(enabled = ready && !busy, onClick = { listAt(id, parents.dropLast(1)) }) { Text("المجلد السابق") }
            entries.forEach { entry ->
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(8.dp)) {
                        Text(entry.name)
                        Text(if (entry.directory) "مجلد" else "${entry.bytes} bytes")
                        Button(enabled = ready && !busy && (entry.directory || entry.bytes > 0), onClick = {
                            if (entry.directory && id != null) listAt(id, parents + entry.handle)
                            else {
                                val p = policy(source, entry.bytes)
                                val state = initialState
                                runOperation {
                                    expected = entry.bytes
                                    val result = withContext(Dispatchers.IO) {
                                        val usb = requireNotNull(manager.deviceList[source.deviceName])
                                        require(usb.vendorId == source.vendorId && usb.productId == source.productId)
                                        val dir = File(context.filesDir, "external-acquisitions/${UUID.randomUUID()}")
                                        check(dir.mkdirs())
                                        val target = File(dir, "evidence.bin")
                                        try {
                                            val start = java.time.Instant.now().toString()
                                            val copy = ExternalMtpSession.open(manager, usb, p).use { session ->
                                                session.copy(entry, p, target, { cancelled.get() }, { n -> progress = n })
                                            }
                                            val metadata = JSONObject().put("source", source.deviceName)
                                                .put("vendorId", source.vendorId).put("productId", source.productId)
                                                .put("authorization", p.authorizationReference).put("initialState", state)
                                                .put("method", "MTP logical").put("originalName", entry.name)
                                                .put("storageId", entry.storageId).put("objectHandle", entry.handle)
                                                .put("bytes", copy.bytes).put("sha256", copy.sha256)
                                                .put("startedUtc", start).put("completedUtc", java.time.Instant.now().toString())
                                                .put("limitation", "Live source; no hardware write blocker; destination readback only")
                                            File(dir, "acquisition.json").writeText(metadata.toString(2))
                                            "تم التحقق: ${copy.bytes} bytes\nSHA-256: ${copy.sha256}\n${dir.name}"
                                        } catch (e: Exception) {
                                            dir.deleteRecursively()
                                            throw e
                                        }
                                    }
                                    status = result
                                }
                            }
                        }) { Text(if (entry.directory) "فتح المجلد" else "استخراج نسخة متحقق منها") }
                    }
                }
            }
        }
        if (busy) {
            if (expected > 0) { LinearProgressIndicator(progress = { (progress.toDouble() / expected).toFloat().coerceIn(0f, 1f) }); Text("$progress / $expected bytes") }
            else CircularProgressIndicator()
            Button(onClick = { cancelled.set(true); status = "طلب الإلغاء؛ ينتظر انتهاء القراءة الحالية" }) { Text("إلغاء النسخ") }
        }
        if (status.isNotBlank()) Text(status)
        Text("الاستحواذات المحفوظة", style = MaterialTheme.typography.titleLarge)
        Button(enabled = !busy, onClick = { runOperation {
            saved = withContext(Dispatchers.IO) { ExternalAcquisitionArchive.list(archiveRoot) }
            status = "عدد السجلات: ${saved.size}"
        } }) { Text("تحديث سجل الاستحواذات") }
        saved.forEach { record ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text(record.name)
                    Text("${record.bytes} bytes")
                    Text(record.sha256)
                    Button(enabled = !busy, onClick = { runOperation {
                        withContext(Dispatchers.IO) { ExternalAcquisitionArchive.verify(archiveRoot, record.id) }
                        status = "بصمة النسخة المحفوظة مطابقة"
                    } }) { Text("إعادة التحقق") }
                    Button(enabled = !busy && exportId == null, onClick = {
                        exportId = record.id
                        exportLauncher.launch("NetShield-${record.id}.zip")
                    }) { Text("تصدير حزمة الأدلة ZIP") }
                }
            }
        }
        verifiedExport?.let { uri ->
            Button(enabled = !busy, onClick = { onRegisterExport(uri) }) { Text("تسجيل الحزمة المتحقق منها كدليل") }
        }
        Text("تسجيل الحزمة المصدرة يتم عبر شاشة الأدلة واختيار القضية. لا يشمل الاستخراج الملفات المحذوفة. عند فشل التصدير لا تعتمد الملف الناتج.")
    }
}
