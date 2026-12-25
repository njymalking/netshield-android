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
    var bundleMode by remember { mutableStateOf(false) }
    var trustedHash by remember { mutableStateOf("") }
    var auth by remember { mutableStateOf("") }
    var state by remember { mutableStateOf("") }
    var acknowledged by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("") }
    var record by remember { mutableStateOf<ExternalAcquisitionArchive.Record?>(null) }
    var verified by remember { mutableStateOf<Uri?>(null) }
    var catalog by remember { mutableStateOf<List<ExternalAcquisitionArchive.Record>>(emptyList()) }
    var refresh by remember { mutableStateOf(0) }
    LaunchedEffect(refresh) {
        catalog = withContext(Dispatchers.IO) { ExternalAcquisitionArchive.list(root) }
    }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null && !busy && acknowledged && auth.isNotBlank() && state.isNotBlank()) {
            val authorization = auth
            val initial = state
            val asBundle = bundleMode
            val trusted = trustedHash.trim().lowercase().takeIf { it.isNotEmpty() }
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
                        val policy=ExternalAcquisitionPolicy.Context(authorization, uri.toString(), true, true,
                            context.filesDir.usableSpace, metadata.second, true, true)
                        val open={ requireNotNull(context.contentResolver.openInputStream(uri)) }
                        if(asBundle) ExternalBundleImport.acquire(root,metadata.first,initial,policy,trusted,open) { job?.isActive==false }
                        else LocalEvidenceImport.acquire(root,metadata.first,initial,policy,open) { job?.isActive==false }
                    }
                    refresh++
                    status = if(asBundle) "تم التحقق من محتوى الحزمة الأصلية وحفظها دون تغيير" else "تم الاستيراد والتحقق"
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
                            val job = coroutineContext[Job]
                            check(context.cacheDir.usableSpace > selected.bytes) { "Insufficient temporary storage" }
                            temp.outputStream().use { ExternalAcquisitionArchive.export(root, selected.id, it) { job?.isActive == false } }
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
        Row { Checkbox(bundleMode,{ bundleMode=it },enabled=!busy); Text("استيراد حزمة NetShield / ADB أصلية والتحقق من محتوياتها") }
        if(bundleMode) {
            Text("حزمة ZIP حتى 1 GiB. التحقق من الاتساق لا يثبت الأصالة. يمكن إدخال بصمة المحتوى المسجلة مستقلاً.")
            OutlinedTextField(trustedHash,{ trustedHash=it.take(64) },enabled=!busy,label={ Text("SHA-256 للمحتوى (اختياري)") })
        }
        val hashValid=!bundleMode || trustedHash.isBlank() || trustedHash.trim().matches(Regex("[0-9a-fA-F]{64}"))
        Button(onClick = { pick.launch(if(bundleMode) arrayOf("application/zip","application/octet-stream") else arrayOf("*/*")) },
            enabled = !busy && acknowledged && auth.isNotBlank() && state.isNotBlank() && hashValid) {
            Text(if(bundleMode) "اختيار حزمة والتحقق منها" else "اختيار ملف واستيراده")
        }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        Text(status)
        Text("الأدلة المحفوظة", style = MaterialTheme.typography.titleMedium)
        Button(onClick = { refresh++ }, enabled = !busy) { Text("تحديث القائمة") }
        Text("عدد السجلات: " + catalog.size)
        catalog.forEach { item ->
            OutlinedButton(enabled = !busy, onClick = {
                busy = true
                record = null
                verified = null
                scope.launch {
                    try {
                        record = withContext(Dispatchers.IO) {
                            val job = coroutineContext[Job]
                            ExternalAcquisitionArchive.verify(root, item.id) { job?.isActive == false }
                        }
                        status = "تم التحقق من الدليل المحفوظ"
                    } catch (e: CancellationException) { throw e }
                    catch (e: Exception) { status = "تعذر التحقق: " + e.message }
                    finally { busy = false }
                }
            }) { Text(item.name + " — " + item.bytes + " B — " + item.id.take(8)) }
        }
        record?.let {
            Text(it.name)
            Text(if(it.originalBundle) "بصمة ZIP الأصلية SHA-256: " + it.sha256 else "SHA-256: " + it.sha256)
            Text("الحجم: " + it.bytes)
            Button(onClick = { save.launch("netshield-" + it.id + ".zip") }, enabled = !busy) { Text(if(it.originalBundle) "تصدير ZIP الأصلي دون تغيير" else "تصدير حزمة الدليل") }
        }
        verified?.let { uri -> Button(onClick = { onRegister(uri) }, enabled = !busy) { Text("تسجيل الحزمة كدليل") } }
    }
}
