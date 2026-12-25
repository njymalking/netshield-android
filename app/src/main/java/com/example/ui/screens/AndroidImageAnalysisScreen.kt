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
    var imageUri by remember { mutableStateOf<android.net.Uri?>(null) }
    var candidates by remember { mutableStateOf(emptyList<ExtDerivedEvidence.Candidate>()) }
    var deletedCandidates by remember { mutableStateOf(emptyList<ExtDeletedRecovery.Selection>()) }
    var f2fsCandidates by remember { mutableStateOf(emptyList<F2fsDerivedEvidence.Selection>()) }
    var selectedF2fs by remember { mutableStateOf<F2fsDerivedEvidence.Selection?>(null) }
    var selectedDeleted by remember { mutableStateOf<ExtDeletedRecovery.Selection?>(null) }
    var selected by remember { mutableStateOf<ExtDerivedEvidence.Candidate?>(null) }
    var query by remember { mutableStateOf("") }
    var authorization by remember { mutableStateOf("") }
    var derived by remember { mutableStateOf<ExternalAcquisitionArchive.Record?>(null) }
    var derivedUri by remember { mutableStateOf<android.net.Uri?>(null) }
    val archiveRoot = File(context.filesDir,"external-acquisitions")
    val exportDerived = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/zip")) { uri ->
        val record = derived
        if (uri != null && record != null && !busy) {
            if (uri == imageUri) {
                status = "لا يمكن حفظ الدليل فوق الصورة المصدر"
            } else {
                busy = true
                derivedUri = null
                scope.launch {
                    try {
                        withContext(Dispatchers.IO) {
                            val job = coroutineContext[kotlinx.coroutines.Job]
                            val output = java.io.ByteArrayOutputStream()
                            ExternalAcquisitionArchive.export(archiveRoot,record.id,output) { job?.isActive == false }
                            VerifiedReportIO.write(output.toByteArray(),
                                { requireNotNull(context.contentResolver.openOutputStream(uri,"wt")) },
                                { requireNotNull(context.contentResolver.openInputStream(uri)) })
                        }
                        derivedUri = uri
                        status = "تم حفظ حزمة الدليل المشتق والتحقق منها"
                    } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                    catch (e: Exception) { status = "تعذر تصدير الدليل: " + e.message }
                    finally { busy = false }
                }
            }
        }
    }
    val save = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val uri = result.data?.data
        if (uri != null && uri == imageUri) { status = "لا يمكن حفظ التقرير فوق الصورة المصدر" }
        else if (uri != null && !busy && report.isNotBlank()) {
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
            imageUri = null
            candidates = emptyList()
            deletedCandidates = emptyList()
            selectedDeleted = null
            f2fsCandidates = emptyList()
            selectedF2fs = null
            selected = null
            derived = null
            derivedUri = null
            query = ""
            authorization = ""
            verifiedUri = null
            status = "جارٍ قراءة الصورة والتحقق منها"
            val selectedSector = sector
            scope.launch {
                try {
                    val output = withContext(Dispatchers.IO) {
                        val descriptor = requireNotNull(context.contentResolver.openFileDescriptor(uri, "r"))
                        android.os.ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { stream ->
                            val source = ChannelImageSource(stream.channel)
                            val job = coroutineContext[kotlinx.coroutines.Job]
                            val (count, hash) = ImageFingerprint.sha256(source) { job?.isActive == false }
                            val analyzedAt = Instant.now().toString()
                            val gpt = GptImageInspector.inspect(source, selectedSector)
                            val findings = AndroidPartitionAnalyzer.inspect(source, selectedSector)
                            val roots = findings.filter { it.ext != null }.associate { f ->
                                f.partition.index to runCatching {
                                    ExtRootDirectoryInspector.inspect(source, f.byteOffset,
                                        (f.partition.lastLba - f.partition.firstLba + 1) * selectedSector, recursive = true, cancelled = { job?.isActive == false })
                                }
                            }
                            val standalone = if (findings.isEmpty() && AndroidImageProbe.inspect(source).any { it.filesystem == "ext-family" })
                                runCatching { ExtRootDirectoryInspector.inspect(source, 0, count, recursive = true, cancelled = { job?.isActive == false }) } else null
                            val deleted = findings.filter { it.ext != null }.take(8).associate { f ->
                                f.partition.index to runCatching {
                                    ExtDeletedInodeInspector.inspect(source,f.byteOffset,
                                        (f.partition.lastLba-f.partition.firstLba+1)*selectedSector,cancelled = { job?.isActive == false })
                                }
                            }
                            val standaloneDeleted = if (standalone != null)
                                runCatching { ExtDeletedInodeInspector.inspect(source,0,count,cancelled = { job?.isActive == false }) } else null
                            fun deletedJson(result: Result<ExtDeletedInodeInspector.Result>): JSONObject {
                                val scan=result.getOrNull() ?: return JSONObject().put("error",result.exceptionOrNull()?.message ?: "Unavailable")
                                return JSONObject().put("scanned",scan.scanned).put("free",scan.free)
                                    .put("unavailable",scan.unavailable).put("firstInode",scan.firstInode)
                                    .put("nextInode",scan.nextInode ?: JSONObject.NULL).put("limitation",scan.limitation)
                                    .put("candidates",JSONArray(scan.candidates.map { c -> JSONObject().put("inode",c.inode)
                                        .put("inodeByteOffset",c.inodeByteOffset).put("bytes",c.size ?: JSONObject.NULL)
                                        .put("deletionEpoch",c.deletionEpoch).put("modifiedEpoch",c.modifiedEpoch)
                                        .put("mode",c.mode).put("generation",c.generation).put("extentHeaderPresent",c.extentHeaderPresent) }))
                            }
                            fun StringBuilder.appendDeleted(result: Result<ExtDeletedInodeInspector.Result>) {
                                result.onSuccess { scan ->
                                    appendLine("مسح آثار الحذف: " + scan.scanned + " | غير مخصصة: " + scan.free + " | غير متاحة: " + scan.unavailable)
                                    appendLine("مرشحات غير مؤكدة: " + scan.candidates.size + " | بداية: " + scan.firstInode + " | التالي: " + (scan.nextInode ?: "—"))
                                    scan.candidates.forEach { c ->
                                        appendLine("inode " + c.inode + " | offset " + c.inodeByteOffset + " | bytes " + (c.size ?: "?") + " | dtime " + c.deletionEpoch + " | extent header " + c.extentHeaderPresent)
                                    }
                                    appendLine(scan.limitation)
                                }.onFailure { appendLine("مسح آثار الحذف غير متاح: " + it.message) }
                            }
                            val standaloneF2fs = if(findings.isEmpty() && AndroidImageProbe.inspect(source).any { it.filesystem=="F2FS" })
                                F2fsCheckpointInspector.inspect(source,0,count) { job?.isActive==false } else null
                            fun f2fsJson(result: F2fsCheckpointInspector.Result): JSONObject {
                                fun layout(g: F2fsCheckpointInspector.Layout?): Any = g?.let { JSONObject()
                                    .put("blockCount",it.blockCount).put("segmentCount",it.segmentCount)
                                    .put("checkpoint",it.checkpoint).put("sit",it.sit).put("nat",it.nat)
                                    .put("ssa",it.ssa).put("main",it.main).put("mainSegments",it.mainSegments)
                                    .put("rootInode",it.rootInode).put("nodeInode",it.nodeInode).put("metaInode",it.metaInode)
                                    .put("uuid",it.uuid).put("checkpointPayload",it.checkpointPayload)
                                    .put("featureFlags",it.featureFlags).put("superChecksum",it.superChecksum) } ?: JSONObject.NULL
                                return JSONObject().put("primary",layout(result.primary)).put("secondary",layout(result.secondary))
                                    .put("copiesAgree",result.copiesAgree ?: JSONObject.NULL).put("selectedPack",result.selectedPack ?: JSONObject.NULL)
                                    .put("warnings",JSONArray(result.warnings))
                                    .put("baseTableSample",result.tables?.let { t -> JSONObject()
                                        .put("status",t.status).put("natEntriesScanned",t.natEntriesScanned)
                                        .put("sitEntriesScanned",t.sitEntriesScanned).put("nonzeroNatEntries",t.nonzeroNatEntries)
                                        .put("invalidNatEntries",t.invalidNatEntries).put("sitCountMismatches",t.sitCountMismatches)
                                        .put("warning",t.warning).put("journalFormat",t.journalFormat)
                                        .put("natJournalEntries",t.natJournalEntries).put("sitJournalEntries",t.sitJournalEntries)
                                        .put("nodes",JSONArray(t.nodes.map { n -> JSONObject()
                                            .put("nid",n.nid).put("ino",n.ino).put("block",n.block).put("version",n.version)
                                            .put("footerMatches",n.footerMatches).put("sitBit",n.sitBit ?: JSONObject.NULL)
                                            .put("natSource",n.natSource).put("sitSource",n.sitSource)
                                            .put("mode",n.mode ?: JSONObject.NULL).put("bytes",n.size ?: JSONObject.NULL)
                                            .put("links",n.links ?: JSONObject.NULL).put("directSha256",n.directSha256 ?: JSONObject.NULL)
                                            .put("directBlocks",JSONArray(n.directBlocks)) })) } ?: JSONObject.NULL)
                                    .put("packs",JSONArray(result.packs.map { p ->
                                        JSONObject().put("index",p.index).put("startBlock",p.startBlock).put("status",p.status)
                                            .put("version",p.version ?: JSONObject.NULL).put("totalBlocks",p.totalBlocks ?: JSONObject.NULL)
                                            .put("flags",p.flags ?: JSONObject.NULL).put("userBlocks",p.userBlocks ?: JSONObject.NULL)
                                            .put("validBlocks",p.validBlocks ?: JSONObject.NULL).put("freeSegments",p.freeSegments ?: JSONObject.NULL)
                                            .put("validNodes",p.validNodes ?: JSONObject.NULL).put("validInodes",p.validInodes ?: JSONObject.NULL)
                                            .put("nextNid",p.nextNid ?: JSONObject.NULL).put("sitBitmapBytes",p.sitBitmapBytes ?: JSONObject.NULL)
                                            .put("natBitmapBytes",p.natBitmapBytes ?: JSONObject.NULL).put("warning",p.warning ?: JSONObject.NULL) }))
                            }
                            fun StringBuilder.appendF2fs(r: F2fsCheckpointInspector.Result) {
                                appendLine("F2FS — فحص بنية النظام ونقاط التحقق")
                                appendLine("Superblock primary: "+r.primary)
                                appendLine("Superblock secondary: "+r.secondary)
                                appendLine("Selected checkpoint: "+(r.selectedPack ?: "—"))
                                r.packs.forEach { appendLine(it.toString()) }
                                r.tables?.let { t ->
                                    appendLine("F2FS — عينة جداول نقطة التحقق: "+t.status)
                                    appendLine("Journal: "+t.journalFormat+" | NAT: "+t.natJournalEntries+" | SIT: "+t.sitJournalEntries)
                                    appendLine("NAT: "+t.natEntriesScanned+" | nonzero: "+t.nonzeroNatEntries+" | invalid: "+t.invalidNatEntries)
                                    appendLine("SIT: "+t.sitEntriesScanned+" | mismatches: "+t.sitCountMismatches)
                                    t.nodes.forEach { appendLine(it.toString()) }
                                    appendLine(t.warning)
                                }
                                r.warnings.forEach { appendLine("تحذير F2FS: "+it) }
                            }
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
                                    roots[f.partition.index]?.let { result ->
                                        result.onSuccess { root ->
                                            appendLine("سجلات الملفات والمجلدات الأولية: " + root.entries.size)
                                            root.entries.forEach { appendLine("inode " + it.inode + " | " + it.path + " | type " + it.type + " | bytes " + (it.size ?: "?") + " | SHA-256 " + (it.sha256 ?: "—") + " | " + (it.warning ?: "") + " | inode allocation " + it.inodeAllocation + " | data allocation " + it.dataAllocation + " | holes " + it.holeBlocks + " | unwritten " + it.unwrittenBlocks) }
                                            appendLine(root.limitation)
                                        }.onFailure { appendLine("تعذر قراءة المجلد الجذري: " + it.message) }
                                    }
                                    deleted[f.partition.index]?.let { appendDeleted(it) }
                                    if (f.ext != null && f.partition.index !in deleted) appendLine("لم يُمسح القسم ضمن حد ثمانية أقسام")
                                    f.f2fs?.let { appendLine("F2FS: $it") }
                                    f.f2fsCheckpoint?.let { appendF2fs(it) }
                                    f.warnings.forEach { appendLine("تحذير: $it") }
                                }
                                if (findings.isEmpty()) appendLine("مؤشرات عند بداية الصورة: " + AndroidImageProbe.inspect(source).joinToString())
                                standalone?.onSuccess { root ->
                                    root.entries.forEach { appendLine("inode " + it.inode + " | " + it.path + " | type " + it.type + " | bytes " + (it.size ?: "?") + " | SHA-256 " + (it.sha256 ?: "—") + " | " + (it.warning ?: "") + " | inode allocation " + it.inodeAllocation + " | data allocation " + it.dataAllocation + " | holes " + it.holeBlocks + " | unwritten " + it.unwrittenBlocks) }
                                    appendLine(root.limitation)
                                }?.onFailure { appendLine("تعذر قراءة المجلد الجذري: " + it.message) }
                                standaloneDeleted?.let { appendDeleted(it) }
                                standaloneF2fs?.let { appendF2fs(it) }
                                appendLine("فحص أولي لمصدر قابل للقراءة العشوائية؛ لا يثبت الأصالة أو اكتمال المصدر ولا يستخرج الملفات.")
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
                                    .put("extGeometry", f.ext?.let { JSONObject().put("blockSize", it.blockSize).put("inodeSize", it.inodeSize).put("blocks", it.blocks).put("extents", it.extents).put("has64Bit", it.has64Bit).put("exceedsImage", it.exceedsImage).put("checksum",it.checksum) } ?: JSONObject.NULL)
                                    .put("f2fsGeometry", f.f2fs?.let { geometry -> JSONObject().put("copiesAgree", geometry.copiesAgree ?: JSONObject.NULL).put("primary", geometry.primary?.let { JSONObject().put("blockSize", it.blockSize).put("blocksPerSegment", it.blocksPerSegment).put("blockCount", it.blockCount).put("segmentCount", it.segmentCount).put("exceedsImage", it.exceedsImage) } ?: JSONObject.NULL).put("secondary", geometry.secondary?.let { JSONObject().put("blockSize", it.blockSize).put("blocksPerSegment", it.blocksPerSegment).put("blockCount", it.blockCount).put("segmentCount", it.segmentCount).put("exceedsImage", it.exceedsImage) } ?: JSONObject.NULL) } ?: JSONObject.NULL)
                                    .put("warnings", JSONArray(f.warnings)) }))
                                .put("extRootDirectories", JSONArray(roots.map { (index, result) ->
                                    JSONObject().put("partitionIndex", index)
                                        .put("entries", JSONArray(result.getOrNull()?.entries?.map { JSONObject().put("inode", it.inode).put("name", it.name).put("type", it.type).put("path", it.path).put("bytes", it.size ?: JSONObject.NULL).put("sha256", it.sha256 ?: JSONObject.NULL).put("warning", it.warning ?: JSONObject.NULL).put("inodeAllocation", it.inodeAllocation).put("dataAllocation", it.dataAllocation).put("holeBlocks", it.holeBlocks).put("unwrittenBlocks", it.unwrittenBlocks).put("mode", it.mode ?: JSONObject.NULL).put("links", it.links ?: JSONObject.NULL).put("modifiedEpoch", it.modifiedEpoch ?: JSONObject.NULL).put("deletionEpoch", it.deletionEpoch ?: JSONObject.NULL) } ?: emptyList<JSONObject>()))
                                        .put("limitation", result.getOrNull()?.limitation ?: result.exceptionOrNull()?.message ?: "Unavailable")
                                }))
                                .put("standaloneExtRoot", standalone?.getOrNull()?.let { root -> JSONObject().put("entries", JSONArray(root.entries.map { JSONObject().put("inode", it.inode).put("name", it.name).put("type", it.type).put("path", it.path).put("bytes", it.size ?: JSONObject.NULL).put("sha256", it.sha256 ?: JSONObject.NULL).put("warning", it.warning ?: JSONObject.NULL).put("inodeAllocation", it.inodeAllocation).put("dataAllocation", it.dataAllocation).put("holeBlocks", it.holeBlocks).put("unwrittenBlocks", it.unwrittenBlocks).put("mode", it.mode ?: JSONObject.NULL).put("links", it.links ?: JSONObject.NULL).put("modifiedEpoch", it.modifiedEpoch ?: JSONObject.NULL).put("deletionEpoch", it.deletionEpoch ?: JSONObject.NULL) })).put("limitation", root.limitation) } ?: JSONObject.NULL)
                                .put("extDeletedInodeScans",JSONArray(deleted.map { (index,result) -> deletedJson(result).put("partitionIndex",index) }))
                                .put("standaloneExtDeletedScan",standaloneDeleted?.let { deletedJson(it) } ?: JSONObject.NULL)
                                .put("standaloneF2fsCheckpoint",standaloneF2fs?.let { f2fsJson(it) } ?: JSONObject.NULL)
                                .put("f2fsCheckpoints",JSONArray(findings.mapNotNull { f -> f.f2fsCheckpoint?.let { f2fsJson(it).put("partitionIndex",f.partition.index) } }))
                                .put("deletedScanPartitionLimit",8)
                                .put("reportText", rendered).put("limitation", "Preliminary analysis; not source authenticity or file recovery")
                            check(ImageFingerprint.sha256(source) { job?.isActive == false } == (count to hash)) { "Image changed during analysis" }
                            val available = findings.flatMap { f ->
                                roots[f.partition.index]?.getOrNull()?.entries.orEmpty()
                                    .filter(ExtDerivedEvidence::eligible).map { e ->
                                        ExtDerivedEvidence.Candidate(f.partition.index,f.byteOffset,
                                            (f.partition.lastLba-f.partition.firstLba+1)*selectedSector,hash,e)
                                    }
                            } + standalone?.getOrNull()?.entries.orEmpty().filter(ExtDerivedEvidence::eligible)
                                .map { e -> ExtDerivedEvidence.Candidate(null,0,count,hash,e) }
                            val recoverable = findings.filter { it.ext?.checksum == "VALID" && it.ext?.exceedsImage == false }.flatMap { f ->
                                deleted[f.partition.index]?.getOrNull()?.candidates.orEmpty().filter(ExtDeletedRecovery::eligible)
                                    .map { ExtDeletedRecovery.Selection(f.partition.index,f.byteOffset,
                                        (f.partition.lastLba-f.partition.firstLba+1)*selectedSector,hash,it) }
                            } + standaloneDeleted?.getOrNull()?.candidates.orEmpty().filter(ExtDeletedRecovery::eligible)
                                .filter { ExtSuperblockInspector.inspect(source,0,count).let { g -> g.checksum=="VALID" && !g.exceedsImage } }
                                .map { ExtDeletedRecovery.Selection(null,0,count,hash,it) }
                            fun f2fsSelections(r: F2fsCheckpointInspector.Result?,index: Int?,at: Long,length: Long): List<F2fsDerivedEvidence.Selection> {
                                if(r?.copiesAgree!=true) return emptyList()
                                val version=r.packs.firstOrNull { it.index==r.selectedPack }?.version ?: return emptyList()
                                return r.tables?.nodes.orEmpty().filter(F2fsDerivedEvidence::eligible)
                                    .map { F2fsDerivedEvidence.Selection(index,at,length,hash,version,it) }
                            }
                            val f2fsFiles=findings.flatMap { f -> f2fsSelections(f.f2fsCheckpoint,f.partition.index,f.byteOffset,
                                (f.partition.lastLba-f.partition.firstLba+1)*selectedSector) }+
                                f2fsSelections(standaloneF2fs,null,0,count)
                            Triple(rendered,structured.toString(2),Triple(available,recoverable,f2fsFiles))
                        }
                    }
                    report = output.first
                    json = output.second
                    candidates = output.third.first
                    deletedCandidates = output.third.second
                    f2fsCandidates = output.third.third
                    imageUri = uri
                    status = "اكتمل الفحص الأولي"
                } catch (e: kotlinx.coroutines.CancellationException) { throw e } catch (e: Exception) { status = "تعذر التحليل: " + e.message }
                finally { busy = false }
            }
        }
    }
    Column(modifier.verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("تحليل صور أندرويد", style = MaterialTheme.typography.headlineSmall)
        Text("اختر صورة جنائية مصرحاً بفحصها من مزود يدعم القراءة العشوائية. لا تُنشأ نسخة مؤقتة؛ تُحسب البصمة قبل الفحص وبعده. المصادر غير القابلة للبحث غير مدعومة.")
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
            if (candidates.isNotEmpty()) {
                Text("استخراج ملف مشتق", style = MaterialTheme.typography.titleMedium)
                Text("الملفات المؤهلة: " + candidates.size + " — حتى 8 MiB للملف. خرائط التخصيص مؤشرات غير مثبتة ببصمات البيانات الوصفية.")
                OutlinedTextField(value = query,onValueChange = { query = it },label = { Text("البحث في المسار") },enabled = !busy,modifier = Modifier.fillMaxWidth())
                val matches = candidates.filter { it.entry.path.contains(query,ignoreCase = true) }
                Text("النتائج: " + matches.size + " (عرض أول 50)")
                matches.take(50).forEach { candidate ->
                    OutlinedButton(onClick = { selected = candidate; selectedDeleted = null; selectedF2fs = null; derived = null; derivedUri = null },enabled = !busy,modifier = Modifier.fillMaxWidth()) {
                        Text((if (selected == candidate) "✓ " else "") + (candidate.partitionIndex?.let { "P$it " } ?: "") + candidate.entry.path + " | " + candidate.entry.size + " B")
                    }
                }
                selected?.let { candidate ->
                    Text("المحدد: " + candidate.entry.path + "\nSHA-256: " + candidate.entry.sha256)
                    OutlinedTextField(value = authorization,onValueChange = { authorization = it.take(512) },label = { Text("مرجع تصريح الفحص") },enabled = !busy,modifier = Modifier.fillMaxWidth())
                    Button(onClick = {
                        val sourceUri = imageUri
                        val auth = authorization.trim()
                        if (sourceUri != null && auth.isNotEmpty()) {
                            busy = true
                            derived = null
                            derivedUri = null
                            status = "جارٍ استخراج الملف وإعادة التحقق من الصورة"
                            scope.launch {
                                try {
                                    derived = withContext(Dispatchers.IO) {
                                        val job = coroutineContext[kotlinx.coroutines.Job]
                                        val descriptor = requireNotNull(context.contentResolver.openFileDescriptor(sourceUri,"r"))
                                        android.os.ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { stream ->
                                            ExtDerivedEvidence.acquire(archiveRoot,ChannelImageSource(stream.channel),candidate,auth) { job?.isActive == false }
                                        }
                                    }
                                    status = "تم حفظ الدليل المشتق في التخزين الخاص"
                                } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                                catch (e: Exception) { status = "تعذر الاستخراج: " + e.message }
                                finally { busy = false }
                            }
                        }
                    },enabled = !busy && authorization.isNotBlank()) { Text("استخراج الملف والتحقق منه") }
                }
            } else Text("لا توجد ملفات حالية مؤهلة للاستخراج وفق الشروط الحالية.")
            if (deletedCandidates.isNotEmpty()) {
                Text("استرداد محتمل لآثار الحذف",style = MaterialTheme.typography.titleMedium)
                Text("مرشحات للفحص: " + deletedCandidates.size + " (أول 50). لا يمكن إثبات المحتوى الأصلي؛ تُرفض الكتل المخصصة أو الخرائط غير السليمة.")
                deletedCandidates.take(50).forEach { candidate ->
                    OutlinedButton(onClick = { selectedDeleted = candidate; selected = null; selectedF2fs = null; derived = null; derivedUri = null },enabled = !busy,modifier = Modifier.fillMaxWidth()) {
                        Text((if(selectedDeleted==candidate) "✓ " else "") + "inode " + candidate.inode.inode + " | " + (candidate.partitionIndex?.let { "P$it" } ?: "RAW") + " | " + candidate.inode.size + " B")
                    }
                }
                selectedDeleted?.let { candidate ->
                    OutlinedTextField(value = authorization,onValueChange = { authorization = it.take(512) },label = { Text("مرجع تصريح الاسترداد") },enabled = !busy,modifier = Modifier.fillMaxWidth())
                    Button(onClick = {
                        val sourceUri=imageUri
                        val auth=authorization.trim()
                        if(sourceUri!=null && auth.isNotEmpty()) {
                            busy=true; derived=null; derivedUri=null
                            status="جارٍ التحقق من المرشح ومحاولة الاسترداد"
                            scope.launch {
                                try {
                                    derived=withContext(Dispatchers.IO) {
                                        val job=coroutineContext[kotlinx.coroutines.Job]
                                        val descriptor=requireNotNull(context.contentResolver.openFileDescriptor(sourceUri,"r"))
                                        android.os.ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { stream ->
                                            ExtDeletedRecovery.acquire(archiveRoot,ChannelImageSource(stream.channel),candidate,auth) { job?.isActive==false }
                                        }
                                    }
                                    status="تم حفظ محتوى مسترد محتمل؛ لا توجد بصمة أصلية لإثبات المطابقة"
                                } catch(e: kotlinx.coroutines.CancellationException) { throw e }
                                catch(e: Exception) { status="رُفض الاسترداد أو تعذر: " + e.message }
                                finally { busy=false }
                            }
                        }
                    },enabled = !busy && authorization.isNotBlank()) { Text("محاولة استرداد المرشح") }
                }
            }
            if(f2fsCandidates.isNotEmpty()) {
                Text("استخراج مرشحات F2FS المباشرة",style=MaterialTheme.typography.titleMedium)
                Text("عدد المرشحات: "+f2fsCandidates.size+" (أول 50). حتى 1 MiB، دون إثبات الاسم أو المسار الأصلي.")
                f2fsCandidates.take(50).forEach { c ->
                    OutlinedButton(onClick={ selectedF2fs=c; selected=null; selectedDeleted=null; derived=null; derivedUri=null },
                        enabled=!busy,modifier=Modifier.fillMaxWidth()) {
                        Text((if(selectedF2fs==c) "✓ " else "")+"NID "+c.node.nid+" | "+c.node.size+" B")
                    }
                }
                selectedF2fs?.let { c ->
                    Text("SHA-256: "+c.node.directSha256)
                    OutlinedTextField(value=authorization,onValueChange={ authorization=it.take(512) },
                        label={ Text("مرجع تصريح الاستخراج") },enabled=!busy,modifier=Modifier.fillMaxWidth())
                    Button(onClick={
                        val sourceUri=imageUri
                        val auth=authorization.trim()
                        if(sourceUri!=null && auth.isNotEmpty()) {
                            busy=true; derived=null; derivedUri=null
                            status="جارٍ التحقق من مرشح F2FS واستخراجه"
                            scope.launch {
                                try {
                                    derived=withContext(Dispatchers.IO) {
                                        val job=coroutineContext[kotlinx.coroutines.Job]
                                        val descriptor=requireNotNull(context.contentResolver.openFileDescriptor(sourceUri,"r"))
                                        android.os.ParcelFileDescriptor.AutoCloseInputStream(descriptor).use { stream ->
                                            F2fsDerivedEvidence.acquire(archiveRoot,ChannelImageSource(stream.channel),c,auth) { job?.isActive==false }
                                        }
                                    }
                                    status="تم حفظ مرشح F2FS والتحقق من محتواه"
                                } catch(e: kotlinx.coroutines.CancellationException) { throw e }
                                catch(e: Exception) { status="تعذر استخراج F2FS: "+e.message }
                                finally { busy=false }
                            }
                        }
                    },enabled=!busy && authorization.isNotBlank()) { Text("استخراج المرشح والتحقق منه") }
                }
            }
                derived?.let { record ->
                    Text("الدليل المحفوظ: " + record.id + "\nSHA-256: " + record.sha256)
                    Button(onClick = { exportDerived.launch("netshield-derived-" + record.id + ".zip") },enabled = !busy) { Text("تصدير حزمة الدليل ZIP") }
                }
                derivedUri?.let { uri -> Button(onClick = { onRegister(uri) },enabled = !busy) { Text("تسجيل حزمة الدليل المشتق المتحقق منها") } }
            report.lines().filter { it.isNotBlank() }.forEach { line ->
                if (line.startsWith("القسم رقم") || line.startsWith("درع الشبكة") || line == "الملخص التنفيذي")
                    Text(line, style = MaterialTheme.typography.titleMedium)
                else Text(line)
            }
        }
    }
}
