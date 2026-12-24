package com.example.ui.screens

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.example.data.forensics.*
import kotlinx.coroutines.*
import java.io.File

@Composable
fun LocalEvidenceImportScreen(modifier: Modifier = Modifier, onRegister: (Uri) -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val root = File(context.filesDir, "external-acquisitions")
    var auth by remember { mutableStateOf("") }
    var state by remember { mutableStateOf("") }
    var acknowledged by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("") }
    var record by remember { mutableStateOf<ExternalAcquisitionArchive.Record?>(null) }
    var verified by remember { mutableStateOf<Uri?>(null) }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null && !busy && acknowledged && auth.isNotBlank() && state.isNotBlank()) {
            val authorization = auth
            val initial = state
            busy = true
            record = null
            verified = null
            scope.launch {
                try {
                    record = withContext(Dispatchers.IO) {
                        val metadata = context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use {
                            check(it.moveToFirst() && !it.isNull(1)) { "Unknown file size" }
                            (it.getString(0) ?: "document") to it.getLong(1)
                        } ?: error("Document metadata unavailable")
                        val job = coroutineContext[Job]
                        LocalEvidenceImport.acquire(root, metadata.first, initial,
                            ExternalAcquisitionPolicy.Context(authorization, uri.toString(), true, true,
                                context.filesDir.usableSpace, metadata.second, true, true),
                            { requireNotNull(context.contentResolver.openInputStream(uri)) }, { job?.isActive == false })
                    }
                    status = "تم الاستيراد والتحقق"
                } catch (e: CancellationException) { throw e }
                catch (e: Exception) { status = "تعذر الاستيراد: " + e.message }
                finally { busy = false }
            }
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/zip")) { uri ->
        val selected = record
        if (uri != null && selected != null && !busy) {
            busy = true
            verified = null
            scope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        val temp = File.createTempFile("local-evidence-", ".zip", context.cacheDir)
                        try {
                            temp.outputStream().use { ExternalAcquisitionArchive.export(root, selected.id, it) }
                            val digest = java.security.MessageDigest.getInstance("SHA-256")
                            temp.inputStream().use { input ->
                                requireNotNull(context.contentResolver.openOutputStream(uri, "wt")).use { out ->
                                    val buffer = ByteArray(65536)
                                    while (true) {
                                        ensureActive()
                                        val n = input.read(buffer)
                                        if (n < 0) break
                                        check(n > 0)
                                        digest.update(buffer, 0, n)
                                        out.write(buffer, 0, n)
                                    }
                                }
                            }
                            val expected = digest.digest()
                            var count = 0L
                            requireNotNull(context.contentResolver.openInputStream(uri)).use { input ->
                                val buffer = ByteArray(65536)
                                while (true) {
                                    ensureActive()
                                    val n = input.read(buffer)
                                    if (n < 0) break
                                    check(n > 0 && n.toLong() <= temp.length() - count)
                                    count += n
                                    digest.update(buffer, 0, n)
                                }
                            }
                            check(count == temp.length() && java.security.MessageDigest.isEqual(expected, digest.digest()))
                        } finally { temp.delete() }
                    }
                    verified = uri
                    status = "تم حفظ الحزمة والتحقق منها"
                } catch (e: CancellationException) { throw e }
                catch (e: Exception) { status = "فشل التصدير؛ قد تبقى حزمة غير مكتملة: " + e.message }
                finally { busy = false }
            }
        }
    }
    Column(modifier.verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("استيراد دليل محلي", style = MaterialTheme.typography.headlineSmall)
        Text("استيراد ملف متاح ومصرح به فقط، وليس تصويراً فيزيائياً أو استحواذاً على هاتف آخر.")
        OutlinedTextField(auth, { auth = it }, label = { Text("مرجع التفويض") }, enabled = !busy)
        OutlinedTextField(state, { state = it }, label = { Text("الحالة الأولية للمصدر") }, enabled = !busy)
        Row { Checkbox(acknowledged, { acknowledged = it }, enabled = !busy); Text("أقر بصلاحية القراءة ومخاطر تغير المصدر") }
        Button(onClick = { pick.launch(arrayOf("*/*")) }, enabled = !busy && acknowledged && auth.isNotBlank() && state.isNotBlank()) { Text("اختيار ملف واستيراده") }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        Text(status)
        record?.let {
            Text(it.name)
            Text("SHA-256: " + it.sha256)
            Text("الحجم: " + it.bytes)
            Button(onClick = { save.launch("netshield-" + it.id + ".zip") }, enabled = !busy) { Text("تصدير حزمة الدليل") }
        }
        verified?.let { uri -> Button(onClick = { onRegister(uri) }, enabled = !busy) { Text("تسجيل الحزمة كدليل") } }
    }
}
