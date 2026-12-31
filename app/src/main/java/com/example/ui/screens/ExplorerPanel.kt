package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.example.data.forensics.*
import kotlinx.coroutines.*

@Composable
internal fun ExplorerPanel(uri: Uri, report: DiskImageAnalysisReport, archive: ZipContainerReport?) {
    val context = LocalContext.current.applicationContext
    var index by remember { mutableStateOf<ImageIndex?>(null) }
    var failed by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        try {
            index = withContext(Dispatchers.IO) {
                val job = currentCoroutineContext().job
                ExplorerReader(context) { !job.isActive }.read(uri,report,archive)
            }
        } catch (e:CancellationException) { throw e }
        catch (_:Exception) { failed=true }
    }
    Column(Modifier.fillMaxWidth(), verticalArrangement=Arrangement.spacedBy(8.dp)) {
        Text("مستكشف الأدلة",style=MaterialTheme.typography.titleLarge)
        Text(uri.lastPathSegment.orEmpty().substringAfterLast('/'),style=MaterialTheme.typography.labelMedium)
        val data = index
        if (failed) Text("تعذر فحص المصدر أو تغيّرت بياناته. أعد اختيار الصورة.",color=MaterialTheme.colorScheme.error)
        else if (data==null) {
            Text("قراءة الفهرس والآثار المتاحة…")
            LinearProgressIndicator(Modifier.fillMaxWidth())
        } else ExplorerResults(data,report.takeIf { archive==null })
    }
}

@Composable
private fun Choices(labels: List<String>, selected: String, change: (String)->Unit) {
    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),horizontalArrangement=Arrangement.spacedBy(6.dp)) {
        labels.forEach { name -> FilterChip(selected==name,{ change(name) },{ Text(name) }) }
    }
}

@Composable
private fun ExplorerResults(data: ImageIndex, disk: DiskImageAnalysisReport?) {
    val tree="الملفات"
    val types="حسب النوع"
    val recent="أحدث تعديل"
    val time="الخط الزمني"
    val hash="مطابقة SHA-256"
    val parts="الأقسام"
    var tab by remember { mutableStateOf(tree) }
    var dir by remember { mutableStateOf("") }
    var kind by remember { mutableStateOf("الكل") }
    var hashes by remember { mutableStateOf<Set<String>?>(null) }
    var status by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(false) }
    val ctx=LocalContext.current.applicationContext
    val scope=rememberCoroutineScope()
    val picker=rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { ref ->
        if (ref!=null) scope.launch {
            hashes=null
            loading=true
            status="قراءة القائمة…"
            try {
                val set=withContext(Dispatchers.IO) {
                    requireNotNull(ctx.contentResolver.openInputStream(ref)).use(::referenceHashes)
                }
                hashes=set
                status="${ref.lastPathSegment?.substringAfterLast('/')} • ${set.size} بصمة مرجعية"
            } catch (e:CancellationException) { throw e }
            catch (_:Exception) { status="تعذر قراءة القائمة أو تجاوزت الحد أو احتوت أسطرًا غير صالحة." }
            finally { loading=false }
        }
    }
    val timeline=remember(data) { data.timeline() }
    val groups=remember(data) { data.traces.groupBy { it.group } }
    val categories=remember(data) { data.files.filterNot { it.folder }.groupBy { it.kind } }
    val labels=buildList {
        add(tree)
        if (disk!=null && (disk.partitions.isNotEmpty() || disk.filesystems.isNotEmpty())) add(parts)
        if (categories.isNotEmpty()) add(types)
        if (data.files.any { !it.folder && it.modified!=null }) add(recent)
        if (timeline.isNotEmpty()) add(time)
        if (data.files.any { it.hash!=null }) add(hash)
        addAll(groups.keys.sorted())
    }
    Text("${data.files.size} عنصر • ${data.traces.size} أثر • فحص محدود للقراءة فقط",style=MaterialTheme.typography.labelLarge)
    Text("تظهر النتائج المقروءة فقط. غياب نتيجة لا يثبت غياب النشاط.",style=MaterialTheme.typography.bodySmall)
    var details by remember { mutableStateOf(false) }
    TextButton({ details=!details }) { Text("نطاق الفحص والتنبيهات (${data.notes.size})") }
    if (details) {
        Text("التصنيف بالامتداد. قد تكون أوقات FAT وexFAT محلية رغم علامة Z. تواريخ ZIP من البيان أو الأرشيف. سجل USB يصف التثبيت. آثار LNK لا تثبت الفتح. تُقرأ نسخة مؤقتة خاصة من قاعدة المتصفح دون WAL وتُحذف بعد الفحص.",style=MaterialTheme.typography.bodySmall)
        data.notes.forEach { Text(it,style=MaterialTheme.typography.bodySmall) }
    }
    Choices(labels,tab) { tab=it }
    if (tab==parts && disk!=null) {
        val gaps=remember(disk) { partitionGaps(disk) }
        Text("${disk.detectedScheme} • حجم القطاع ${disk.sectorSize} B")
        disk.partitions.forEach { p ->
            Text("#${p.index}  ${p.name}  ${p.typeName}\nLBA ${p.startLba} • ${p.sectorCount} قطاع • ${p.byteLength} B")
        }
        disk.filesystems.forEach { Text("${it.fsType} • ${it.volumeLabel} @${it.volumeOffset}") }
        disk.warnings.forEach { Text(it,color=MaterialTheme.colorScheme.error) }
        Text("المساحات غير المخصصة بين حدود الأقسام داخل الصورة",style=MaterialTheme.typography.titleSmall)
        if (gaps.isEmpty()) Text("لا توجد فجوات يمكن تأكيدها من جدول الأقسام.")
        gaps.forEach { Text("LBA ${it.first} – ${it.last} • ${(it.last-it.first+1)*disk.sectorSize} B") }
        return
    }
    if (tab==tree) {
        Row(Modifier.horizontalScroll(rememberScrollState())) {
            TextButton({dir=""}) { Text("الجذر") }
            var path=""
            for (segment in dir.split('/').filter(String::isNotEmpty)) {
                path=if (path.isBlank()) segment else "$path/$segment"
                val dest=path
                TextButton({dir=dest}) { Text("‹ $segment") }
            }
        }
        if (dir.isNotEmpty()) TextButton({dir=dir.substringBeforeLast('/',"")}) { Text("صعود مستوى") }
    }
    if (tab==types) Choices(listOf("الكل")+categories.keys.sorted(),kind) { kind=it }
    if (tab==hash) {
        Text("اختر ملفًا نصيًا من مصدر موثوق، بصمة SHA-256 في بداية كل سطر، حتى 8 ملايين محرف. تُقارن البصمات الكاملة فقط (${data.files.count { it.hash!=null }}).")
        OutlinedButton({ picker.launch(arrayOf("*/*")) },enabled=!loading) { Text("اختيار قائمة مرجعية") }
        Text(status)
        if (hashes==null) return
    }
    val rows=remember(data,tab,dir,kind,hashes) {
        when(tab) {
            tree -> data.children(dir)
            recent -> data.recent()
            types -> if (kind=="الكل") data.files.filterNot { it.folder } else categories[kind].orEmpty()
            hash -> data.files.filter { it.hash!=null && hashes?.contains(it.hash)==true }
            else -> emptyList()
        }
    }
    val events=if (tab==time) timeline else groups[tab].orEmpty()
    var page by remember(tab,dir,kind,hashes) { mutableIntStateOf(0) }
    val count=rows.size+events.size
    Row(horizontalArrangement=Arrangement.spacedBy(8.dp)) {
        TextButton({page--},enabled=page>0) { Text("السابق") }
        Text("${if (count==0) 0 else page*16+1}–${minOf(count,page*16+16)} / $count",Modifier.padding(top=12.dp))
        TextButton({page++},enabled=(page+1)*16<count) { Text("التالي") }
    }
    if (count==0) Text(if (tab==hash) "لا تطابق ضمن الملفات المفحوصة." else "لا توجد عناصر مقروءة هنا.")
    for (f in rows.drop(page*16).take(16)) key(f,tab,page) {
        var open by remember { mutableStateOf(false) }
        OutlinedCard(onClick={ if (f.folder) dir=f.path else open=!open },modifier=Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(4.dp)) {
                Text((if (f.folder) "▸  " else "")+f.name,style=MaterialTheme.typography.titleSmall)
                Text(listOfNotNull(f.kind,f.size?.let { "$it B" },f.modified,if(f.deleted) "محذوف" else null).joinToString(" • "),style=MaterialTheme.typography.bodySmall)
                if (tab!=tree || open) Text(f.path,style=MaterialTheme.typography.bodySmall)
                if (open || f.folder) {
                    Text(f.metadata,style=MaterialTheme.typography.bodySmall)
                    f.created?.let { Text("الإنشاء $it") }
                    f.changed?.let { Text("تغيير البيانات الوصفية $it") }
                    f.accessed?.let { Text("الوصول $it") }
                    f.hash?.let { Text("SHA-256\n$it",style=MaterialTheme.typography.bodySmall) }
                }
            }
        }
    }
    events.drop(page*16).take(16).forEach { e ->
        OutlinedCard(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(12.dp)) {
                Text(listOfNotNull(e.group,e.utc).joinToString(" • "),style=MaterialTheme.typography.titleSmall)
                if (e.detail.isNotEmpty()) Text(e.detail)
                Text(e.source,style=MaterialTheme.typography.bodySmall)
            }
        }
    }
}
