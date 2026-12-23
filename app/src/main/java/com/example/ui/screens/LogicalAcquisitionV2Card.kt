package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.example.data.forensics.acquisition.logical.LogicalAcquisitionV2
import com.example.data.forensics.acquisition.logical.LogicalV2Progress
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun LogicalAcquisitionV2Card() {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val owner = LocalLifecycleOwner.current
    var files by remember { mutableStateOf<List<Uri>>(emptyList()) }
    var tree by remember { mutableStateOf<Uri?>(null) }
    var authorized by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    val cancel = remember { AtomicBoolean(false) }
    DisposableEffect(owner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) cancel.set(true)
        }
        owner.lifecycle.addObserver(observer)
        onDispose { cancel.set(true); owner.lifecycle.removeObserver(observer) }
    }
    val updates = remember { MutableStateFlow<LogicalV2Progress?>(null) }
    val progress by updates.collectAsState()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) {
        files = it
        authorized = false
    }
    val folder = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) {
        tree = it
        authorized = false
    }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("الاستحواذ المنطقي المتقدم V2", style = MaterialTheme.typography.titleMedium)
            Text("يجمع الملفات المختارة فقط داخل مساحة التطبيق الخاصة، بحد 2 GiB لكل ملف و8 GiB إجمالاً و2000 ملف. ليس تصويراً كاملاً للهاتف. لا يغطي بيانات التطبيقات الخاصة. تصدير جلسات V2 وإدارتها لاحقاً؛ استخدم ZIP التقليدي إذا احتجت إلى ملف قابل للمشاركة الآن.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton(enabled = !busy, onClick = { picker.launch(arrayOf("*/*")) }) { Text("اختيار ملفات") }
            OutlinedButton(enabled = !busy, onClick = { folder.launch(null) }) { Text("اختيار مجلد") }
            Text("ملفات: ${files.size} — مجلد: ${if (tree == null) "غير محدد" else "محدد"}")
            OutlinedButton(enabled = !busy, onClick = { files = emptyList(); tree = null; authorized = false }) { Text("مسح الاختيار") }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = authorized, onCheckedChange = { authorized = it }, enabled = !busy)
                Text("أؤكد أنني مخول بجمع البيانات المختارة.")
            }
            OutlinedButton(enabled = !busy && authorized && (files.isNotEmpty() || tree != null), onClick = {
                val selected = files.toList()
                val selectedTree = tree
                busy = true
                authorized = false
                cancel.set(false)
                updates.value = null
                message = "جاري الاستحواذ والتحقق…"
                scope.launch {
                    try {
                        val result = withContext(Dispatchers.IO) {
                            val job = currentCoroutineContext()
                            var last = 0L
                            LogicalAcquisitionV2.acquire(context, selected, selectedTree, true, {
                                job.ensureActive()
                                if (cancel.get()) throw CancellationException("Cancelled")
                            }, { update ->
                                val now = android.os.SystemClock.elapsedRealtime()
                                if (now - last >= 150L || update.phase == "VERIFY") {
                                    updates.value = update
                                    last = now
                                }
                            })
                        }
                        message = "جلسة: ${result.id}\n${if (result.complete) "اكتملت ضمن الاختيار" else "استحواذ جزئي"}\nملفات متحققة: ${result.files}، بايتات: ${result.bytes}، تجاوزات: ${result.skipped}"
                    } catch (e: CancellationException) {
                        message = "أُلغي الاستحواذ؛ لا تعتمد الجلسة غير المكتملة."
                        currentCoroutineContext().ensureActive()
                    } catch (e: Exception) {
                        message = "لم تكتمل العملية: ${e.message ?: e.javaClass.simpleName}"
                    } finally { busy = false }
                }
            }) { Text("بدء الاستحواذ المتقدم") }
            if (busy) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                progress?.let { Text("ملفات متحققة: ${it.files} — بايتات معالجة: ${it.bytes} — ${it.phase}") }
                OutlinedButton(onClick = { cancel.set(true) }) { Text("إلغاء") }
            }
            message?.let { Text(it) }
        }
    }
}
