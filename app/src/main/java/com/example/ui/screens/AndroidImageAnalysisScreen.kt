package com.example.ui.screens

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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.ensureActive
import java.io.File
import java.security.MessageDigest
import org.json.JSONObject
import org.json.JSONArray
import java.time.Instant

@Composable
fun AndroidImageAnalysisScreen(modifier: Modifier = Modifier, onRegister: (android.net.Uri) -> Unit = {}) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var sector by remember { mutableStateOf(512) }
    var busy by remember { mutableStateOf(false) }
    var report by remember { mutableStateOf("") }
    var status by remember { mutableStateOf("") }
    var format by remember { mutableStateOf("pdf") }
    var verifiedUri by remember { mutableStateOf<android.net.Uri?>(null) }
    var json by remember { mutableStateOf("") }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val uri = result.data?.data
        if (uri != null && !busy && report.isNotBlank()) {
            val snapshot = report
            val selectedFormat = format
            val jsonSnapshot = json
            verifiedUri = null
            busy = true
            scope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        val bytes = if (selectedFormat == "json") jsonSnapshot.toByteArray(Charsets.UTF_8)
                            else CustodyDocumentExporter.renderAnalysis(snapshot.lines(), selectedFormat)
                        VerifiedReportIO.write(bytes, { requireNotNull(context.contentResolver.openOutputStream(uri, "wt")) },
                            { requireNotNull(context.contentResolver.openInputStream(uri)) })
                    }
                    verifiedUri = uri
                    status = "تم حفظ التقرير والتحقق من مطابقته"
                } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Exception) { status = "تعذر حفظ التقرير: " + e.message }
                finally { busy = false }
            }
        }
    }
    val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null && !busy) {
            busy = true
            report = ""
            json = ""
            verifiedUri = null
            status = "جارٍ نسخ الصورة وفحصها"
            val selectedSector = sector
            scope.launch {
                try {
                    val output = withContext(Dispatchers.IO) {
                        val temp = File.createTempFile("android-image-", ".img", context.cacheDir)
                        try {
                            val digest = MessageDigest.getInstance("SHA-256")
                            var count = 0L
                            context.contentResolver.openInputStream(uri)!!.use { input ->
                                temp.outputStream().use { output ->
                                    val buffer = ByteArray(65536)
                                    while (true) {
                                        ensureActive()
                                        val n = input.read(buffer)
                                        if (n < 0) break
                                        check(n > 0)
                                        check(temp.parentFile!!.usableSpace > n + 32L * 1024 * 1024) { "مساحة التخزين غير كافية" }
                                        output.write(buffer, 0, n)
                                        digest.update(buffer, 0, n)
                                        count += n
                                    }
                                }
                            }
                            check(count > 0 && temp.length() == count)
                            val hash = digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
                            val verify = MessageDigest.getInstance("SHA-256")
                            temp.inputStream().use { input ->
                                val buffer = ByteArray(65536)
                                while (true) {
                                    ensureActive()
                                    val n = input.read(buffer)
                                    if (n < 0) break
                                    check(n > 0)
                                    verify.update(buffer, 0, n)
                                }
                            }
                            check(hash == verify.digest().joinToString("") { "%02x".format(it.toInt() and 255) })
                            val analyzedAt = Instant.now().toString()
                            val gpt = GptImageInspector.inspect(temp, selectedSector)
                            val findings = AndroidPartitionAnalyzer.inspect(temp, selectedSector)
                            val rendered = buildString {
                                appendLine("درع الشبكة — تقرير تحليل صورة أندرويد")
                                appendLine("الملخص التنفيذي")
                                appendLine("وقت التحليل UTC: " + analyzedAt)
                                appendLine("الحجم: $count بايت")
                                appendLine("SHA-256: $hash")
                                appendLine("حجم القطاع: $selectedSector")
                                appendLine("GPT الرئيسي: " + (gpt.primary?.toString() ?: "غير متاح"))
                                appendLine("GPT الاحتياطي: " + (gpt.backup?.toString() ?: "غير متاح"))
                                gpt.warnings.forEach { appendLine("تحذير: $it") }
                                appendLine("عدد الأقسام المقبولة: " + findings.size)
                                findings.forEach { f ->
                                    appendLine()
                                    appendLine("القسم رقم " + f.partition.index)
                                    appendLine("الاسم: " + f.partition.name)
                                    appendLine("LBA: " + f.partition.firstLba + " - " + f.partition.lastLba)
                                    appendLine("الإزاحة: " + f.byteOffset)
                                    appendLine("مكتمل داخل الصورة: " + f.partition.withinImage)
                                    appendLine("التوقيعات: " + f.signatures.joinToString())
                                    f.ext?.let { appendLine("ext: $it") }
                                    f.f2fs?.let { appendLine("F2FS: $it") }
                                    f.warnings.forEach { appendLine("تحذير: $it") }
                                }
                                if (findings.isEmpty()) appendLine("مؤشرات عند بداية الصورة: " + AndroidImageProbe.inspect(temp).joinToString())
                                appendLine("فحص أولي لنسخة محلية؛ لا يثبت الأصالة أو اكتمال المصدر ولا يستخرج الملفات.")
                            }
                            val structured = JSONObject().put("schema", "netshield-image-analysis/v1")
                                .put("analyzedAtUtc", analyzedAt)
                                .put("imageBytes", count).put("imageSha256", hash).put("sectorSize", selectedSector)
                                .put("warnings", JSONArray(gpt.warnings))
                                .put("partitions", JSONArray(findings.map { f -> JSONObject()
                                    .put("index", f.partition.index).put("name", f.partition.name)
                                    .put("firstLba", f.partition.firstLba).put("lastLba", f.partition.lastLba)
                                    .put("byteOffset", f.byteOffset).put("withinImage", f.partition.withinImage)
                                    .put("signatures", JSONArray(f.signatures.map { it.filesystem }))
                                    .put("extGeometry", f.ext?.let { JSONObject().put("blockSize", it.blockSize).put("inodeSize", it.inodeSize).put("blocks", it.blocks).put("extents", it.extents).put("has64Bit", it.has64Bit).put("exceedsImage", it.exceedsImage) } ?: JSONObject.NULL)
                                    .put("f2fsGeometry", f.f2fs?.let { geometry -> JSONObject().put("copiesAgree", geometry.copiesAgree ?: JSONObject.NULL).put("primary", geometry.primary?.let { JSONObject().put("blockSize", it.blockSize).put("blocksPerSegment", it.blocksPerSegment).put("blockCount", it.blockCount).put("segmentCount", it.segmentCount).put("exceedsImage", it.exceedsImage) } ?: JSONObject.NULL).put("secondary", geometry.secondary?.let { JSONObject().put("blockSize", it.blockSize).put("blocksPerSegment", it.blocksPerSegment).put("blockCount", it.blockCount).put("segmentCount", it.segmentCount).put("exceedsImage", it.exceedsImage) } ?: JSONObject.NULL) } ?: JSONObject.NULL)
                                    .put("warnings", JSONArray(f.warnings)) }))
                                .put("reportText", rendered).put("limitation", "Preliminary analysis; not source authenticity or file recovery")
                            rendered to structured.toString(2)
                        } finally { temp.delete() }
                    }
                    report = output.first
                    json = output.second
                    status = "اكتمل الفحص الأولي"
                } catch (e: Exception) { status = "تعذر التحليل: " + e.message }
                finally { busy = false }
            }
        }
    }
    Column(modifier.verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("تحليل صور أندرويد", style = MaterialTheme.typography.headlineSmall)
        Text("اختر صورة جنائية مصرحاً بفحصها. تُنشأ نسخة مؤقتة محلية ويُحذف الملف المؤقت بعد الفحص. يلزم توفر مساحة بحجم الصورة.")
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf(512, 4096).forEach { size ->
                FilterChip(selected = sector == size, onClick = { sector = size }, enabled = !busy, label = { Text("$size بايت") })
            }
        }
        Button(onClick = { pick.launch(arrayOf("*/*")) }, enabled = !busy) { Text("اختيار صورة RAW / IMG / DD") }
        if (busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (status.isNotBlank()) Text(status)
        if (report.isNotBlank()) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("pdf", "docx", "json").forEach { f ->
                    FilterChip(selected = format == f, onClick = { format = f }, enabled = !busy, label = { Text(f.uppercase()) })
                }
            }
            Button(onClick = {
                save.launch(android.content.Intent(android.content.Intent.ACTION_CREATE_DOCUMENT).apply {
                    addCategory(android.content.Intent.CATEGORY_OPENABLE)
                    type = when (format) {
                        "pdf" -> "application/pdf"
                        "docx" -> "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                        else -> "application/json"
                    }
                    putExtra(android.content.Intent.EXTRA_TITLE, "netshield-android-analysis.$format")
                })
            }, enabled = !busy) { Text("حفظ تقرير التحليل") }
            verifiedUri?.let { uri -> Button(onClick = { onRegister(uri) }, enabled = !busy) { Text("تسجيل التقرير المتحقق منه كدليل مشتق") } }
            report.lines().filter { it.isNotBlank() }.forEach { line ->
                if (line.startsWith("القسم رقم") || line.startsWith("درع الشبكة") || line == "الملخص التنفيذي")
                    Text(line, style = MaterialTheme.typography.titleMedium)
                else Text(line)
            }
        }
    }
}
