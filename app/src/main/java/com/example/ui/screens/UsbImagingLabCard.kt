package com.example.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.RadioButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.example.data.forensics.acquisition.AcquisitionProgress
import com.example.data.forensics.acquisition.AcquisitionStage
import com.example.data.forensics.acquisition.usb.UsbDeviceEnumerator
import com.example.data.forensics.acquisition.usb.UsbImagingLab
import com.example.data.forensics.acquisition.usb.UsbCaptureMode
import com.example.data.forensics.acquisition.usb.UsbStorageCompatibility
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun UsbImagingLabCard() {
    val context = LocalContext.current.applicationContext
    val owner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val enumerator = remember(context) { UsbDeviceEnumerator(context) }
    var inventory by remember { mutableStateOf(enumerator.inventory()) }
    var authorized by remember { mutableStateOf(false) }
    var allowLabDetach by remember { mutableStateOf(false) }
    var unmountedConfirmed by remember { mutableStateOf(false) }
    var mode by remember { mutableStateOf(UsbCaptureMode.PREFIX_64_MIB) }
    var customStart by remember { mutableStateOf("0") }
    var customBlocks by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    val cancel = remember { AtomicBoolean(false) }
    val progressFlow = remember { MutableStateFlow<AcquisitionProgress?>(null) }
    val progress by progressFlow.collectAsState()

    DisposableEffect(owner, cancel) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) cancel.set(true)
        }
        owner.lifecycle.addObserver(observer)
        onDispose {
            cancel.set(true)
            owner.lifecycle.removeObserver(observer)
        }
    }

    LaunchedEffect(owner, enumerator) {
        owner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                inventory = enumerator.inventory()
                delay(1500)
            }
        }
    }

    Card(modifier = Modifier.fillMaxWidth().testTag("usb_imaging_lab_card")) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("تصوير USB — مختبر تجريبي", style = MaterialTheme.typography.titleMedium)
            Text("للوسائط الاختبارية المملوكة أو المصرح بها فقط. لا تستخدم أدلة حقيقية قبل اختبار الأداة ومانع الكتابة المادي. الحفظ في مساحة التطبيق الداخلية الخاصة. تصوير كامل حتى 128 GiB بشرط توفر المساحة، أو نطاق جزئي محدد بالقطاعات. التصدير متاح من مكتبة الصور، والاستئناف غير متاح حالياً.",
                style = MaterialTheme.typography.bodySmall)
            Text("لا تخرج من هذه الشاشة أثناء العمل؛ الإلغاء تعاوني وقد يتأخر حتى انتهاء طلب USB.",
                style = MaterialTheme.typography.bodySmall)
            Text("نطاق التصوير")
            UsbCaptureMode.entries.forEach { option ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = mode == option, enabled = !busy, onClick = { mode = option; authorized = false })
                    Text(when(option) {
                        UsbCaptureMode.FULL -> "الوسيط بالكامل (حتى 128 GiB)"
                        UsbCaptureMode.CUSTOM_RANGE -> "نطاق LBA مخصص (حتى 512 MiB)"
                        else -> "أول ${requireNotNull(option.prefixBytes) / (1024 * 1024)} MiB فقط — جزئي"
                    })
                }
            }
            if(mode==UsbCaptureMode.CUSTOM_RANGE) {
                OutlinedTextField(value=customStart,onValueChange={ customStart=it.take(12); authorized=false },enabled=!busy,
                    label={ Text("قطاع البداية LBA") },singleLine=true,modifier=Modifier.fillMaxWidth())
                OutlinedTextField(value=customBlocks,onValueChange={ customBlocks=it.take(12); authorized=false },enabled=!busy,
                    label={ Text("عدد القطاعات") },singleLine=true,modifier=Modifier.fillMaxWidth())
                Text("النطاق يُفحص وفق حجم القطاع الفعلي عند فتح الوسيط. ليس صورة كاملة؛ تبدأ الصورة الناتجة من القطاع المحدد.")
            }
            val rangeValid=mode!=UsbCaptureMode.CUSTOM_RANGE || (customStart.toLongOrNull()?.let { it>=0 }==true && customBlocks.toLongOrNull()?.let { it>0 }==true)
            Text("المساحة المتاحة: ${android.os.StatFs(context.filesDir.absolutePath).availableBytes / (1024 * 1024)} MiB. احتياطي 256 MiB.", style = MaterialTheme.typography.bodySmall)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = authorized, onCheckedChange = { authorized = it }, enabled = !busy)
                Text("أؤكد أن الوسيط مختبري وأن لدي تفويضاً لفحصه.")
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = allowLabDetach, enabled = !busy, onCheckedChange = {
                    allowLabDetach = it
                    unmountedConfirmed = false
                    authorized = false
                })
                Text("السماح بفصل برنامج تشغيل USB عند تعذر الاتصال الآمن — مختبري فقط")
            }
            if (allowLabDetach) {
                Text("ألغِ تحميل الوسيط من إعدادات النظام أولاً دون نزعه. قد يفصل هذا الخيار برنامج تشغيل النظام؛ لا يضمن منع الكتابة أو سلامة الوسيط.", color = MaterialTheme.colorScheme.error)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = unmountedConfirmed, enabled = !busy, onCheckedChange = { unmountedConfirmed = it })
                    Text("أؤكد إلغاء تحميل الوسيط وإغلاق التطبيقات التي تستخدمه.")
                }
            }
            val candidates = inventory.devices.filter {
                it.hasPermission && it.compatibility == UsbStorageCompatibility.BOT_CANDIDATE
            }
            if (candidates.isEmpty()) Text("امنح إذن USB للوسيط من بطاقة الاكتشاف أولاً.")
            candidates.forEach { device ->
                OutlinedButton(
                    enabled = authorized && rangeValid && !busy && (!allowLabDetach || unmountedConfirmed),
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        if (busy || !authorized || (allowLabDetach && !unmountedConfirmed)) return@OutlinedButton
                        val chosenMode = mode
                        val chosenStart = customStart.toLongOrNull() ?: 0L
                        val chosenBlocks = customBlocks.toLongOrNull() ?: 0L
                        val chosenDetach = allowLabDetach
                        allowLabDetach = false
                        unmountedConfirmed = false
                        authorized = false
                        busy = true
                        cancel.set(false)
                        progressFlow.value = null
                        message = "جاري فحص توافق الوسيط…"
                        scope.launch {
                            try {
                                val result = withContext(Dispatchers.IO) {
                                    val worker = currentCoroutineContext()
                                    var lastUpdate = 0L
                                    UsbImagingLab.acquire(context, device, true, chosenMode, {
                                        worker.ensureActive()
                                        if (cancel.get()) throw CancellationException("Cancelled")
                                    }, { update ->
                                        val now = android.os.SystemClock.elapsedRealtime()
                                        if (now - lastUpdate >= 150L || update.processedBytes == 0L ||
                                            update.processedBytes == update.expectedBytes) {
                                            progressFlow.value = update
                                            lastUpdate = now
                                        }
                                    }, allowLabDetach = chosenDetach, customStart=chosenStart, customBlocks=chosenBlocks)
                                }
                                message = result.message
                            } catch (e: CancellationException) {
                                message = "أُلغي الاستحواذ؛ لا تعتمد أي ملف جزئي."
                                throw e
                            } catch (e: Exception) {
                                message = "فشل التصوير التجريبي: ${e.message ?: e.javaClass.simpleName}"
                            } finally {
                                busy = false
                            }
                        }
                    }
                ) { Text(if (mode == UsbCaptureMode.FULL) "تصوير كامل للجهاز ${device.deviceId}" else "تصوير نطاق جزئي للجهاز ${device.deviceId}") }
            }
            if (busy) {
                progress?.let { p ->
                    Text(if (p.stage == AcquisitionStage.VERIFY) "التحقق من المخرجات" else "قراءة الوسيط")
                    LinearProgressIndicator(progress = { p.fraction.toFloat() }, modifier = Modifier.fillMaxWidth())
                    Text("${p.processedBytes} / ${p.expectedBytes} B")
                }
                OutlinedButton(onClick = { cancel.set(true) }) { Text("إلغاء") }
            }
            message?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        }
    }
}
