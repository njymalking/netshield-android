package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.example.data.forensics.acquisition.usb.SavedUsbImage
import com.example.data.forensics.acquisition.usb.UsbImageLibrary
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

@Composable
internal fun UsbImageLibraryCard() {
    val context = LocalContext.current.applicationContext
    val library = remember(context) { UsbImageLibrary(context) }
    val scope = rememberCoroutineScope()
    var sessions by remember { mutableStateOf<List<SavedUsbImage>>(emptyList()) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var pending by remember { mutableStateOf<String?>(null) }
    val cancel = remember { AtomicBoolean(false) }
    val progress = remember { kotlinx.coroutines.flow.MutableStateFlow<Pair<Long, Long>?>(null) }
    val counts by progress.collectAsState()

    fun refresh() {
        scope.launch { sessions = withContext(Dispatchers.IO) { library.list() } }
    }
    fun operation(block: (check: () -> Unit) -> String) {
        if (busy) return
        busy = true
        cancel.set(false)
        progress.value = null
        message = "جاري التحقق؛ قد تستغرق الصور الكبيرة وقتاً."
        scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    val job = currentCoroutineContext()
                    block {
                        job.ensureActive()
                        if (cancel.get()) throw CancellationException("Cancelled")
                    }
                }
                message = result
            } catch (e: CancellationException) {
                message = "أُلغي العمل؛ لا تعتمد أي مخرجات تصدير جزئية."
                currentCoroutineContext().ensureActive()
            } catch (e: Exception) {
                message = "لم تكتمل العملية: ${e.message ?: e.javaClass.simpleName}. لا تعتمد أي ملفات تصدير جزئية."
            } finally {
                busy = false
                refresh()
            }
        }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri: Uri? ->
        val id = pending
        pending = null
        if (id != null && uri != null) operation { check ->
            var lastUpdate = 0L
            val name = library.export(id, uri, check) { done, total ->
                val now = android.os.SystemClock.elapsedRealtime()
                if (now - lastUpdate >= 150L || done == total) {
                    progress.value = done to total
                    lastUpdate = now
                }
            }
            "تم التصدير والتحقق من الأجزاء والسجل في المجلد: $name"
        }
    }
    LaunchedEffect(Unit) { sessions = withContext(Dispatchers.IO) { library.list() } }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("مكتبة صور USB المختبرية", style = MaterialTheme.typography.titleMedium)
            Text("تحقق من الصورة المحفوظة أو صدّرها إلى مجلد جديد على التخزين الداخلي المشترك. الصور فوق 1 GiB تصدّر كأجزاء مرتبة. لا تستخدم وسيط الأدلة كوجهة. لا تحذف الصورة الأصلية.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton(onClick = { refresh() }, enabled = !busy) { Text("تحديث الجلسات") }
            if (sessions.isEmpty()) Text("لا توجد جلسات محفوظة.")
            sessions.forEach { s ->
                HorizontalDivider()
                Text("جلسة: ${s.id}")
                Text("${s.size} B")
                if (s.eligible) {
                    Text(if (s.full) "صورة كاملة للوسيط حسب السجل" else "صورة جزئية مقصودة — ليست صورة كاملة")
                    s.sourceCapacity?.let { Text("حجم الوسيط: $it B") }
                    s.capturedBlocks?.let { Text("LBA ${s.startLba}..${s.startLba+it-1}") }
                    Text("تحتاج إعادة تحقق")
                } else Text("ناقصة أو غير متسقة — التصدير غير متاح")
                s.sha256?.let { Text("SHA-256: $it", style = MaterialTheme.typography.bodySmall) }
                OutlinedButton(enabled = !busy && pending == null && s.eligible, onClick = {
                    operation { check -> "البصمة المطابقة: ${library.verify(s.id, check)}" }
                }) { Text("إعادة التحقق") }
                OutlinedButton(enabled = !busy && pending == null && s.eligible, onClick = {
                    pending = s.id
                    picker.launch(null)
                }) { Text("تصدير صورة وأجزاء") }
            }
            if (busy) {
                counts?.let { (done, total) ->
                    LinearProgressIndicator(progress = { (done.toDouble() / total).toFloat().coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
                    Text("البيانات المكتوبة: $done / $total B — قد يستمر التحقق بعد اكتمال الكتابة.")
                }
                OutlinedButton(onClick = { cancel.set(true) }) { Text("إلغاء") }
            }
            message?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        }
    }
}
