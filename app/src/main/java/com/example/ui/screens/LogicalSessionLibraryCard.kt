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
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.data.forensics.acquisition.logical.LogicalLibraryProgress
import com.example.data.forensics.acquisition.logical.LogicalSavedSession
import com.example.data.forensics.acquisition.logical.LogicalSessionLibrary
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun LogicalSessionLibraryCard() {
    val context = LocalContext.current.applicationContext
    val owner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val library = remember(context) { LogicalSessionLibrary(context) }
    var sessions by remember { mutableStateOf<List<LogicalSavedSession>>(emptyList()) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var pending by remember { mutableStateOf<String?>(null) }
    var selectedId by remember { mutableStateOf<String?>(null) }
    val cancelled = remember { AtomicBoolean(false) }
    val progress = remember { MutableStateFlow<LogicalLibraryProgress?>(null) }
    val counts by progress.collectAsState()
    DisposableEffect(owner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) cancelled.set(true)
        }
        owner.lifecycle.addObserver(observer)
        onDispose { cancelled.set(true); owner.lifecycle.removeObserver(observer) }
    }
    fun refresh() {
        scope.launch {
            try { sessions = withContext(Dispatchers.IO) { library.list() } }
            catch (e: CancellationException) { throw e }
            catch (_: Exception) { message = "تعذّر تحديث الجلسات." }
        }
    }
    fun operation(block: (check: () -> Unit) -> String) {
        if (busy) return
        busy = true
        cancelled.set(false)
        progress.value = null
        message = "جاري العمل…"
        scope.launch {
            try {
                message = withContext(Dispatchers.IO) {
                    val job = currentCoroutineContext()
                    block {
                        job.ensureActive()
                        if (cancelled.get()) throw CancellationException()
                    }
                }
            } catch (e: CancellationException) {
                message = "أُلغيت العملية؛ لا تعتمد مخرجات تصدير غير مكتملة."
                currentCoroutineContext().ensureActive()
            } catch (e: Exception) {
                message = "لم تكتمل العملية: ${e.message ?: e.javaClass.simpleName}"
            } finally { busy = false }
        }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri: Uri? ->
        val id = pending
        pending = null
        if (id != null && uri != null) operation { check ->
            val name = library.export(id, uri, check) { progress.value = it }
            "تم التصدير والتحقق من الملفات والسجل في: $name. راجع حالة اكتمال الاختيار في السجل."
        }
    }
    LaunchedEffect(Unit) { sessions = withContext(Dispatchers.IO) { library.list() } }
    Card(modifier = Modifier.fillMaxWidth().testTag("logical_v2_library")) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("مكتبة جلسات الاستحواذ V2", style = MaterialTheme.typography.titleMedium)
            Text("آخر 100 جلسة. التحقق من المحتوى مستقل عن اكتمال الاختيار. التصدير إلى مجلد جديد بالتخزين الداخلي المشترك فقط، دون حذف الأصل.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton(enabled = !busy, onClick = { refresh() }) { Text("تحديث المكتبة (${sessions.size})") }
            if (sessions.isEmpty()) Text("لا توجد جلسات محفوظة.")
            // Show a compact recent list; only the expanded session displays actions.
            sessions.forEach { s ->
                HorizontalDivider()
                OutlinedButton(enabled = !busy && pending == null, onClick = {
                    selectedId = if (selectedId == s.id) null else s.id
                }, modifier = Modifier.fillMaxWidth()) { Text("جلسة ${s.id.take(8)} — ${if (s.eligible || s.reason == "NO_VERIFIED_FILES") "${s.count} ملف" else "غير متحققة"}") }
                if (selectedId == s.id) {
                    Text(s.id, style = MaterialTheme.typography.bodySmall)
                    Text(when {
                        !s.eligible -> "غير صالحة للتصدير أو لم يُنهَ سجلها."
                        s.complete -> "مكتملة حسب السجل — تحتاج إعادة تحقق."
                        else -> "جزئية حسب السجل — تجاوزات: ${s.skipped}."
                    })
                    if (!s.eligible) Text(when (s.reason) {
                        "MANIFEST_MISSING" -> "لم يُحفظ السجل النهائي؛ ربما انقطعت العملية."
                        "SESSION_PATH_INVALID" -> "مسار الجلسة غير صالح."
                        "MANIFEST_PATH_OR_SIZE_INVALID" -> "مسار السجل أو حجمه غير صالح."
                        "MANIFEST_ID_OR_SCHEMA_INVALID" -> "معرف الجلسة أو نوع السجل غير مطابق."
                        "MANIFEST_RECORDS_INVALID" -> "بيانات السجل غير متسقة."
                        "PAYLOAD_LAYOUT_INVALID" -> "ملفات الجلسة ناقصة أو زائدة أو أحجامها غير مطابقة."
                        "NO_VERIFIED_FILES" -> "لم ينجح استحواذ أي ملف؛ تجاوزات: ${s.skipped}."
                        else -> "تعذرت قراءة سجل الجلسة."
                    }, style = MaterialTheme.typography.bodySmall)
                    Text(if (s.eligible || s.reason == "NO_VERIFIED_FILES") "${s.size} B" else "الحجم غير مؤكد")
                    OutlinedButton(enabled = s.eligible && !busy, onClick = {
                        operation { check ->
                            val result = library.verify(s.id, check) { progress.value = it }
                            "تطابقت بصمات ${result.count} ملف. ${if (result.complete) "مكتملة ضمن الاختيار" else "الجلسة تبقى جزئية"}."
                        }
                    }) { Text("إعادة تحقق") }
                    OutlinedButton(enabled = s.eligible && !busy && pending == null, onClick = {
                        pending = s.id
                        picker.launch(null)
                    }) { Text("تصدير الجلسة") }
                }
            }
            if (busy) {
                counts?.let { p ->
                    LinearProgressIndicator(progress = { p.files.toFloat() / p.totalFiles.coerceAtLeast(1) }, modifier = Modifier.fillMaxWidth())
                    Text("${p.files}/${p.totalFiles} ملف متحقق — ${p.bytes}/${p.totalBytes} B")
                } ?: LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                OutlinedButton(onClick = { cancelled.set(true) }) { Text("إلغاء") }
            }
            message?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        }
    }
}
