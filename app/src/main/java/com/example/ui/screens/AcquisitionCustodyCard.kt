package com.example.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.example.data.forensics.acquisition.SessionEvidenceRef
import com.example.data.forensics.acquisition.SessionKind
import com.example.data.forensics.acquisition.logical.LogicalSessionLibrary
import com.example.data.forensics.acquisition.usb.UsbImageLibrary
import com.example.data.local.CaseRepository
import com.example.data.local.NetShieldDatabase
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.Job

private data class LinkableSession(val ref: SessionEvidenceRef, val label: String, val partial: Boolean)

@Composable
internal fun AcquisitionCustodyCard() {
    val context = LocalContext.current.applicationContext
    val repository = remember(context) { CaseRepository(NetShieldDatabase.getInstance(context)) }
    val scope = rememberCoroutineScope()
    val cases by repository.allCases.collectAsState(initial = emptyList())
    val evidence by repository.allEvidence.collectAsState(initial = emptyList())
    val registered = evidence.map { it.sourceUri }.toSet()
    var sessions by remember { mutableStateOf<List<LinkableSession>>(emptyList()) }
    var chosenCase by remember { mutableStateOf<Long?>(null) }
    var chosen by remember { mutableStateOf<LinkableSession?>(null) }
    var caseMenu by remember { mutableStateOf(false) }
    var sessionMenu by remember { mutableStateOf(false) }
    var code by remember { mutableStateOf("") }
    var actor by remember { mutableStateOf("") }
    var partialAccepted by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var task by remember { mutableStateOf<Job?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    val activeCases = cases.filterNot { it.isArchived }
    val parent = activeCases.firstOrNull { it.id == chosenCase }
    val selected = chosen?.takeIf { candidate ->
        sessions.any { it.ref == candidate.ref } && candidate.ref.toString() !in registered
    }
    suspend fun load() {
        sessions = withContext(Dispatchers.IO) {
            val logical = LogicalSessionLibrary(context).list().filter { it.eligible }.map {
                LinkableSession(SessionEvidenceRef(SessionKind.LOGICAL, it.id),
                    "V2 — ${it.id.take(8)} — ${it.count} ملف — ${if (it.complete) "مكتملة" else "جزئية"}", !it.complete)
            }
            val usb = UsbImageLibrary(context).list().filter { it.eligible }.take(100).map {
                LinkableSession(SessionEvidenceRef(SessionKind.USB, it.id),
                    "USB ${if (it.full) "كامل" else "نطاق جزئي"} — ${it.id.take(8)} — ${it.size} B", !it.full)
            }
            logical + usb
        }
    }
    LaunchedEffect(Unit) {
        try { load() } catch (e: CancellationException) { throw e }
        catch (_: Exception) { message = "تعذر تحميل جلسات الاستحواذ." }
    }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("ربط جلسة استحواذ بالقضية", style = MaterialTheme.typography.titleMedium)
            Text("يسجل Manifest كدليل مرجعي ويعيد التحقق من كل محتوى الجلسة. البصمة والحجم في بطاقة الدليل تخص السجل، لا صورة القرص. يحتفظ سجل الحيازة بحجم المحتوى وبصمة RAW إن وجدت. التسجيل لا يثبت اكتمال المصدر أو الحماية المادية من الكتابة.", style = MaterialTheme.typography.bodySmall)
            OutlinedButton(enabled = !busy, onClick = {
                scope.launch {
                    try { load() } catch (e: CancellationException) { throw e }
                    catch (_: Exception) { message = "تعذر تحديث الجلسات." }
                }
            }) { Text("تحديث الجلسات") }
            Box {
                OutlinedButton(enabled = !busy && activeCases.isNotEmpty(), onClick = { caseMenu = true }) {
                    Text(parent?.caseCode ?: "اختيار القضية")
                }
                DropdownMenu(expanded = caseMenu, onDismissRequest = { caseMenu = false }) {
                    activeCases.forEach { c ->
                        DropdownMenuItem(text = { Text("${c.caseCode} — ${c.title}") }, onClick = {
                            chosenCase = c.id
                            actor = c.investigatorName
                            caseMenu = false
                        })
                    }
                }
            }
            if (activeCases.isEmpty()) Text("أنشئ قضية غير مؤرشفة أولاً.")
            Box {
                OutlinedButton(enabled = !busy && sessions.any { it.ref.toString() !in registered }, onClick = { sessionMenu = true }) {
                    Text(selected?.label ?: "اختيار جلسة غير مسجلة")
                }
                DropdownMenu(expanded = sessionMenu, onDismissRequest = { sessionMenu = false }) {
                    sessions.filter { it.ref.toString() !in registered }.forEach { s ->
                        DropdownMenuItem(text = { Text(s.label) }, onClick = {
                            chosen = s
                            partialAccepted = false
                            sessionMenu = false
                        })
                    }
                }
            }
            selected?.let { Text(it.ref.id, style = MaterialTheme.typography.bodySmall) }
            OutlinedTextField(value = code, onValueChange = { code = it }, enabled = !busy,
                label = { Text("رمز الدليل (EV-001)") }, singleLine = true)
            OutlinedTextField(value = actor, onValueChange = { actor = it }, enabled = !busy,
                label = { Text("اسم المسجل / المحقق") }, singleLine = true)
            if (selected?.partial == true) Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = partialAccepted, onCheckedChange = { partialAccepted = it }, enabled = !busy)
                Text("أقر بأن الجلسة جزئية وأن النقص سيبقى موثقاً.")
            }
            OutlinedButton(enabled = !busy && parent != null && selected != null &&
                code.isNotBlank() && actor.isNotBlank() && (selected.partial.not() || partialAccepted),
                onClick = {
                    val caseId = parent?.id ?: return@OutlinedButton
                    val session = selected ?: return@OutlinedButton
                    busy = true
                    message = "جاري إعادة قراءة الجلسة والتحقق قبل التسجيل…"
                    val accepted = partialAccepted
                    task = scope.launch {
                        try {
                            val saved = repository.registerAcquisitionSession(context, caseId, session.ref,
                                code, actor, accepted).getOrThrow()
                            message = "تم تسجيل ${saved.evidenceCode} وتوثيق التسجيل والتحقق في سلسلة الحيازة."
                            chosen = null
                            code = ""
                            partialAccepted = false
                        } catch (e: CancellationException) {
                            message = "أُلغي العمل؛ تحقق من سجل القضية."
                            throw e
                        } catch (e: Exception) { message = "فشل التسجيل: ${e.message ?: e.javaClass.simpleName}" }
                        finally { busy = false; task = null }
                    }
                }) { Text("تحقق وسجل الدليل") }
            if (busy) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                OutlinedButton(onClick = { task?.cancel() }) { Text("إلغاء") }
            }
            message?.let { Text(it) }
        }
    }
}
