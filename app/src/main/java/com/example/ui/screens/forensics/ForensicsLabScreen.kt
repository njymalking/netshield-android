package com.example.ui.screens.forensics

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.Verified
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.text.font.FontFamily
import com.example.data.forensics.AndroidUriRandomAccessEvidence
import com.example.data.forensics.EvidenceCatalog
import com.example.data.forensics.EvidenceRecord
import com.example.forensics.core.EvidenceHasher
import com.example.forensics.core.image.DiskImageAnalysis
import com.example.forensics.core.image.DiskImageAnalyzer
import com.example.forensics.core.image.HexLine
import com.example.forensics.core.image.HexViewer
import com.example.forensics.core.image.FileSystemBootSectorAnalyzer
import com.example.forensics.core.image.Fat32DirectoryAnalyzer
import com.example.forensics.core.image.Fat32DirectoryReport
import com.example.forensics.core.image.NtfsMftAnalyzer
import com.example.forensics.core.image.NtfsMftReport
import com.example.forensics.core.image.NtfsMftStreamAnalyzer
import com.example.forensics.core.image.NtfsMftStreamReport
import com.example.forensics.core.image.NtfsDirectoryIndexAnalyzer
import com.example.forensics.core.image.NtfsMetadataTimelineAnalyzer
import com.example.forensics.core.image.NtfsMetadataTimelineReport
import com.example.forensics.core.image.NtfsDirectoryIndexReport
import com.example.forensics.core.image.FileSystemBootSectorReport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

private data class ImageInspection(
    val evidenceName: String,
    val analysis: DiskImageAnalysis,
    val hexLines: List<HexLine>,
    val filesystemResults: List<Pair<Int, Result<FileSystemBootSectorReport>>>,
    val fat32RootResults: List<Pair<Int, Result<Fat32DirectoryReport>>>,
    val ntfsMftResults: List<Pair<Int, Result<NtfsMftReport>>>,
    val ntfsMftStreamResults: List<Pair<Int, Result<NtfsMftStreamReport>>>,
    val ntfsDirectoryIndexResults: List<Pair<Int, Result<NtfsDirectoryIndexReport>>>,
    val ntfsTimelineResults: List<Pair<Int, Result<NtfsMetadataTimelineReport>>>
)

@Composable
fun ForensicsLabScreen(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val catalog = remember { EvidenceCatalog(context) }
    val records = remember { mutableStateListOf<EvidenceRecord>().apply { addAll(catalog.list()) } }
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("استورد ملف دليل لبدء تسجيله والتحقق من بصمته.") }
    var verifyingId by remember { mutableStateOf<String?>(null) }
    var analyzingId by remember { mutableStateOf<String?>(null) }
    var inspection by remember { mutableStateOf<ImageInspection?>(null) }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null && !busy) {
            busy = true
            message = "جارٍ حساب SHA-256 وقراءة ترويسة الملف..."
            scope.launch {
                runCatching {
                    val persistedAccess = runCatching {
                        context.contentResolver.takePersistableUriPermission(uri, android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    }.isSuccess
                    val record = withContext(Dispatchers.IO) { catalog.import(uri) }
                    record to persistedAccess
                }.onSuccess { (record, persistedAccess) ->
                    records.add(0, record)
                    message = if (persistedAccess) {
                        "تم تسجيل الدليل والتحقق من بصمته الأولية: ${record.sha256}"
                    } else {
                        "تم تسجيل الدليل، لكن مزود الملف لم يمنح صلاحية وصول دائمة. قد تحتاج إلى إعادة استيراده قبل تحليله لاحقًا."
                    }
                }.onFailure { error -> message = "فشل الاستيراد: ${error.message ?: "خطأ غير معروف"}" }
                busy = false
            }
        }
    }

    Column(modifier = modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("NetShield Digital Forensics Lab", style = MaterialTheme.typography.headlineSmall)
        Text("تحليل صور الأقراص · MBR / GPT / FAT32 root / NTFS MFT + I30 directory indexes / Hex / Signatures", style = MaterialTheme.typography.titleMedium)
        Text("تُقرأ الأدلة من مصدرها بصلاحية قراءة فقط. يدعم التحليل الحالي جداول MBR/GPT وترويسات FAT32/NTFS، ومجلد FAT32 الجذر، وتعداد سجلات NTFS MFT مع التحقق من امتداداتها، وتحليل فهارس المجلدات \$I30 وربط الأسماء بسجلات MFT وأرقامها التسلسلية ومراجع FILE_NAME، إضافة إلى Hex ومسح التواقيع. تُعرض الروابط غير المحسومة منفصلة، ولا تُقرأ محتويات الملفات ولا يُعدّل الأصل.", style = MaterialTheme.typography.bodyMedium)
        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
            Column(Modifier.fillMaxWidth().padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Outlined.FolderOpen, contentDescription = null)
                    Text("استيراد Evidence File", style = MaterialTheme.typography.titleMedium)
                }
                Button(onClick = { picker.launch(arrayOf("*/*")) }, enabled = !busy) { Text("اختيار ملف دليل") }
                if (busy) CircularProgressIndicator()
                Text(message, style = MaterialTheme.typography.bodySmall)
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("سجل الأدلة (${records.size})", style = MaterialTheme.typography.titleMedium)
            Text("SHA-256", style = MaterialTheme.typography.labelMedium)
        }
        if (records.isEmpty()) {
            Text("لا توجد أدلة مسجلة بعد.", style = MaterialTheme.typography.bodyMedium)
        } else {
            LazyColumn(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(records, key = { it.id }) { record ->
                    Card(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(record.name, style = MaterialTheme.typography.titleSmall)
                            Text("${record.detectedFormat} · ${formatBytes(record.sizeBytes)} · ${record.mimeType}", style = MaterialTheme.typography.bodySmall)
                            Text("SHA-256: ${record.sha256}", style = MaterialTheme.typography.bodySmall)
                            Text("تاريخ التسجيل: ${DateFormat.getDateTimeInstance().format(Date(record.importedAt))}", style = MaterialTheme.typography.labelSmall)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(enabled = !busy, onClick = {
                                    busy = true
                                    verifyingId = record.id
                                    scope.launch {
                                        val result = withContext(Dispatchers.IO) { runCatching { catalog.verify(record) } }
                                        message = result.fold(
                                            { if (it == "MATCH") "نجح التحقق: البصمة والحجم مطابقان للسجل." else "تحذير: البصمة أو الحجم لا يطابق السجل!" },
                                            { "تعذر التحقق: ${it.message}" }
                                        )
                                        busy = false
                                        verifyingId = null
                                    }
                                }) {
                                    Icon(Icons.Outlined.Verified, contentDescription = null)
                                    Text(if (verifyingId == record.id) "جارٍ التحقق..." else "إعادة التحقق")
                                }
                                OutlinedButton(enabled = !busy, onClick = {
                                    busy = true
                                    analyzingId = record.id
                                    message = "جارٍ التحقق من SHA-256 ثم تحليل الصورة، وإعادة التحقق بعد التحليل..."
                                    scope.launch {
                                        val result = withContext(Dispatchers.IO) {
                                            runCatching {
                                                AndroidUriRandomAccessEvidence(context.contentResolver, Uri.parse(record.uri)).use { source ->
                                                    val hashBefore = EvidenceHasher.calculate(source)
                                                    check(hashBefore.bytesRead == record.sizeBytes && hashBefore.hex.equals(record.sha256, true)) {
                                                        "فشل تحقق SHA-256 قبل التحليل؛ أُوقف التحليل لحماية سلامة الدليل."
                                                    }
                                                    val parsed = DiskImageAnalyzer.analyze(source)
                                                    val hex = HexViewer.render(source, 0L, minOf(source.sizeBytes, 512L).toInt())
                                                    val filesystemResults = parsed.partitions
                                                        .filter { it.type.equals("07", true) || it.type.equals("0B", true) || it.type.equals("0C", true) }
                                                        .map { partition ->
                                                            partition.index to runCatching {
                                                                FileSystemBootSectorAnalyzer.analyze(source, partition.startOffsetBytes, partition.lengthBytes)
                                                            }
                                                        }
                                                    val fat32RootResults = parsed.partitions
                                                        .filter { it.type.equals("0B", true) || it.type.equals("0C", true) }
                                                        .map { partition ->
                                                            partition.index to runCatching {
                                                                Fat32DirectoryAnalyzer.analyze(source, partition.startOffsetBytes, partition.lengthBytes)
                                                            }
                                                        }
                                                    val ntfsMftResults = filesystemResults.mapNotNull { (partitionIndex, parsedFs) ->
                                                        if (parsedFs.getOrNull()?.filesystem != "NTFS") null
                                                        else {
                                                            val partition = parsed.partitions.first { it.index == partitionIndex }
                                                            partitionIndex to runCatching {
                                                                NtfsMftAnalyzer.analyze(source, partition.startOffsetBytes, partition.lengthBytes)
                                                            }
                                                        }
                                                    }
                                                    val ntfsMftStreamResults = filesystemResults.mapNotNull { (partitionIndex, parsedFs) ->
                                                        if (parsedFs.getOrNull()?.filesystem != "NTFS") null
                                                        else {
                                                            val partition = parsed.partitions.first { it.index == partitionIndex }
                                                            partitionIndex to runCatching {
                                                                NtfsMftStreamAnalyzer.analyze(source, partition.startOffsetBytes, partition.lengthBytes)
                                                            }
                                                        }
                                                    }
                                                    val ntfsDirectoryIndexResults = filesystemResults.mapNotNull { (partitionIndex, parsedFs) ->
                                                        if (parsedFs.getOrNull()?.filesystem != "NTFS") null
                                                        else {
                                                            val partition = parsed.partitions.first { it.index == partitionIndex }
                                                            partitionIndex to runCatching {
                                                                NtfsDirectoryIndexAnalyzer.analyze(source, partition.startOffsetBytes, partition.lengthBytes)
                                                            }
                                                        }
                                                    }
                                                    val ntfsTimelineResults = filesystemResults.mapNotNull { (partitionIndex, parsedFs) ->
                                                        if (parsedFs.getOrNull()?.filesystem != "NTFS") null
                                                        else {
                                                            val partition = parsed.partitions.first { it.index == partitionIndex }
                                                            partitionIndex to runCatching {
                                                                NtfsMetadataTimelineAnalyzer.analyze(source, partition.startOffsetBytes, partition.lengthBytes)
                                                            }
                                                        }
                                                    }
                                                    val hashAfter = EvidenceHasher.calculate(source)
                                                    check(hashAfter.bytesRead == record.sizeBytes && hashAfter.hex.equals(record.sha256, true)) {
                                                        "تغيرت بصمة الدليل أثناء التحليل أو بعده؛ لا تعتمد نتائج التحليل."
                                                    }
                                                    ImageInspection(record.name, parsed, hex, filesystemResults, fat32RootResults, ntfsMftResults, ntfsMftStreamResults, ntfsDirectoryIndexResults, ntfsTimelineResults)
                                                }
                                            }
                                        }
                                        result.onSuccess {
                                            inspection = it
                                            message = "اكتمل تحليل ${record.name}. بصمة SHA-256 مطابقة قبل التحليل وبعده؛ لم يُعدّل المصدر."
                                        }.onFailure {
                                            message = "تعذر تحليل الصورة: ${it.message ?: "مصدر غير مدعوم"}"
                                        }
                                        busy = false
                                        analyzingId = null
                                    }
                                }) {
                                    Text(if (analyzingId == record.id) "جارٍ التحليل..." else "تحليل الصورة")
                                }
                            }
                        }
                    }
                }
            }
        }
        inspection?.let { result ->
            Card(Modifier.fillMaxWidth()) {
                Column(
                    Modifier.fillMaxWidth().heightIn(max = 360.dp).verticalScroll(rememberScrollState()).padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text("نتيجة تحليل الصورة: ${result.evidenceName}", style = MaterialTheme.typography.titleMedium)
                    Text("المخطط: ${result.analysis.partitionScheme} · حجم الصورة: ${formatBytes(result.analysis.imageSizeBytes)} · حجم القطاع: ${result.analysis.sectorSizeBytes} B", style = MaterialTheme.typography.bodySmall)
                    Text("الأقسام المكتشفة (${result.analysis.partitions.size})", style = MaterialTheme.typography.titleSmall)
                    if (result.analysis.partitions.isEmpty()) {
                        Text("لم يُكتشف جدول أقسام MBR/GPT صالح. قد تكون الصورة لقسم منفرد أو نظام ملفات أو تنسيقًا آخر.", style = MaterialTheme.typography.bodySmall)
                    }
                    result.analysis.partitions.forEach { partition ->
                        Text(
                            "#${partition.index} · ${partition.source} · ${partition.typeName} · LBA ${partition.startLba}–${partition.endLba} · Offset ${partition.startOffsetBytes} B · Size ${formatBytes(partition.lengthBytes)}${if (partition.label.isNotBlank()) " · ${partition.label}" else ""}",
                            style = MaterialTheme.typography.bodySmall
                        )
                        partition.warnings.forEach { warning ->
                            Text("تحذير القسم: $warning", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall)
                        }
                    }
                    Text("تحليل ترويسات أنظمة الملفات (${result.filesystemResults.size})", style = MaterialTheme.typography.titleSmall)
                    if (result.filesystemResults.isEmpty()) {
                        Text("لم تُكتشف أقسام FAT32 أو NTFS مرشحة ضمن أنواع أقسام MBR/GPT المدعومة.", style = MaterialTheme.typography.bodySmall)
                    }
                    result.filesystemResults.forEach { (partitionIndex, parsedFs) ->
                        parsedFs.fold(
                            onSuccess = { fs ->
                                Text("القسم #$partitionIndex · ${fs.filesystem} · ${fs.bytesPerSector} B/sector · ${fs.sectorsPerCluster} sectors/cluster · ${formatBytes(fs.volumeSizeBytes)}", style = MaterialTheme.typography.bodySmall)
                                fs.fat32?.let { fat -> Text("FAT32 · Root cluster ${fat.rootDirectoryCluster} · Volume label: ${fat.volumeLabel}", style = MaterialTheme.typography.labelSmall) }
                                fs.ntfs?.let { ntfs -> Text("NTFS · MFT cluster ${ntfs.mftCluster} · Record ${ntfs.fileRecordSizeBytes} B · MFT offset ${ntfs.mftRecordOffsetBytes}", style = MaterialTheme.typography.labelSmall) }
                                fs.warnings.forEach { Text("تحذير نظام الملفات: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                            },
                            onFailure = { error -> Text("القسم #$partitionIndex · تعذر تحليل ترويسة نظام الملفات: ${error.message}", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                    Text("محتويات المجلد الجذر FAT32 (${result.fat32RootResults.size})", style = MaterialTheme.typography.titleSmall)
                    if (result.fat32RootResults.isEmpty()) {
                        Text("لا توجد أقسام FAT32 مرشحة لعرض المجلد الجذر.", style = MaterialTheme.typography.bodySmall)
                    }
                    result.fat32RootResults.forEach { (partitionIndex, rootResult) ->
                        rootResult.fold(
                            onSuccess = { root ->
                                Text("القسم #$partitionIndex · Root cluster ${root.rootCluster} · Clusters visited ${root.clustersVisited} · Entries ${root.entries.size}", style = MaterialTheme.typography.bodySmall)
                                root.entries.take(100).forEach { entry ->
                                    Text("${if (entry.isDirectory) "مجلد" else "ملف"} · ${entry.name} · ${formatBytes(entry.sizeBytes)} · Cluster ${entry.firstCluster} · Entry offset ${entry.entryOffsetBytes} B", style = MaterialTheme.typography.labelSmall)
                                }
                                if (root.entries.size > 100) Text("عُرض أول 100 سجل فقط في الواجهة.", style = MaterialTheme.typography.labelSmall)
                                root.warnings.forEach { Text("تحذير FAT32: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                                Text("لا يشمل هذا العرض المجلدات الفرعية أو استخراج الملفات.", style = MaterialTheme.typography.labelSmall)
                            },
                            onFailure = { error -> Text("القسم #$partitionIndex · تعذر تحليل المجلد الجذر: ${error.message}", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                    Text("تحليل سجل NTFS MFT الأول (${result.ntfsMftResults.size})", style = MaterialTheme.typography.titleSmall)
                    if (result.ntfsMftResults.isEmpty()) {
                        Text("لا توجد أقسام NTFS تم التحقق منها لتحليل سجل MFT.", style = MaterialTheme.typography.bodySmall)
                    }
                    result.ntfsMftResults.forEach { (partitionIndex, mftResult) ->
                        mftResult.fold(
                            onSuccess = { mft ->
                                Text("القسم #$partitionIndex · Record #${mft.recordNumber} · Sequence ${mft.sequenceNumber} · ${if (mft.inUse) "In use" else "Not in use"} · ${if (mft.directory) "Directory" else "File record"}", style = MaterialTheme.typography.bodySmall)
                                Text("Offset ${mft.recordOffsetBytes} B · Size ${mft.recordSizeBytes} B · Used ${mft.bytesInUse} B · Attributes ${mft.attributes.size}", style = MaterialTheme.typography.labelSmall)
                                mft.attributes.forEach { attribute ->
                                    Text("${attribute.typeName} · ID ${attribute.attributeId} · ${if (attribute.nonResident) "Non-resident" else "Resident"}${attribute.name?.let { " · $it" } ?: ""}", style = MaterialTheme.typography.labelSmall)
                                    attribute.fileName?.let { Text("اسم الملف: $it", style = MaterialTheme.typography.labelSmall) }
                                    attribute.dataSizeBytes?.let { dataSize ->
                                        Text("Data ${formatBytes(dataSize)} · Allocated ${formatBytes(attribute.allocatedSizeBytes ?: 0)} · Initialized ${formatBytes(attribute.initializedSizeBytes ?: 0)}", style = MaterialTheme.typography.labelSmall)
                                    }
                                    attribute.dataRuns.take(12).forEach { run ->
                                        Text("VCN ${run.startingVcn} · ${run.clusterCount} clusters · ${if (run.sparse) "Sparse" else "LCN ${run.startingLcn}"}", style = MaterialTheme.typography.labelSmall)
                                    }
                                    if (attribute.dataRuns.size > 12) Text("عُرضت أول 12 خريطة عنقودية فقط لهذه السمة.", style = MaterialTheme.typography.labelSmall)
                                    attribute.warnings.forEach { Text("تحذير السمة: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                                }
                                mft.warnings.forEach { Text("تحذير MFT: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                            },
                            onFailure = { error -> Text("القسم #$partitionIndex · تعذر تحليل سجل MFT الأول: ${error.message}", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                    Text("تعداد سجلات NTFS MFT (${result.ntfsMftStreamResults.size})", style = MaterialTheme.typography.titleSmall)
                    result.ntfsMftStreamResults.forEach { (partitionIndex, streamResult) ->
                        streamResult.fold(
                            onSuccess = { stream ->
                                Text("القسم #$partitionIndex · examined ${stream.recordsExamined} · parsed ${stream.recordsParsed} · skipped ${stream.recordsSkipped} · mapped ${formatBytes(stream.mappedStreamBytes)}", style = MaterialTheme.typography.bodySmall)
                                Text("MFT Data size ${formatBytes(stream.mftDataSizeBytes)} · available records ${stream.recordsAvailableInMappedRange} · truncated ${stream.truncatedByLimit}", style = MaterialTheme.typography.labelSmall)
                                Text("اكتمال تدفق MFT: ${if (stream.mftStreamComplete) "مكتمل ضمن البيانات المعلنة" else "جزئي / توجد امتدادات غير محلولة"} · مراجع الامتداد ${stream.extensionReferencesResolved}/${stream.extensionReferencesSeen} · غير المحلول ${stream.unresolvedExtensionReferences}", style = MaterialTheme.typography.labelSmall)
                                stream.extensionResolutions.take(32).forEach { resolution ->
                                    Text("Extension record ${resolution.recordNumber} · seq ${resolution.sequenceNumber} · VCN ${resolution.lowestVcn} · ${resolution.status} · runs ${resolution.runsMerged}", style = MaterialTheme.typography.labelSmall)
                                    Text(resolution.detail, style = MaterialTheme.typography.labelSmall, color = if (resolution.status == "RESOLVED") MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error)
                                }
                                stream.records.take(100).forEach { entry ->
                                    Text("#${entry.slotNumber} · ${if (entry.inUse) "نشط" else "غير نشط"} · ${if (entry.directory) "مجلد" else "ملف"} · ${entry.fileName ?: "بدون اسم"} · الحجم ${entry.realSizeBytes?.let { formatBytes(it) } ?: "غير متاح"} · Parent ${entry.parentRecordNumber ?: "?"} · Sequence ${entry.sequenceNumber}", style = MaterialTheme.typography.labelSmall)
                                }
                                if (stream.records.size > 100) Text("عُرض أول 100 سجل فقط في الواجهة.", style = MaterialTheme.typography.labelSmall)
                                if (stream.attributeListReferences.isNotEmpty()) {
                                    Text("مراجع ATTRIBUTE_LIST (${stream.attributeListReferences.size})", style = MaterialTheme.typography.labelSmall)
                                    stream.attributeListReferences.take(32).forEach { ref ->
                                        Text("Type 0x${ref.attributeType.toString(16)} · VCN ${ref.lowestVcn} · Record ${ref.referencedRecordNumber} · Sequence ${ref.referencedSequenceNumber} · Attribute ID ${ref.attributeId}", style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                                stream.warnings.forEach { Text("تحذير MFT Stream: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                            },
                            onFailure = { error -> Text("القسم #$partitionIndex · تعذر تعداد سجلات MFT: ${error.message}", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                    Text("فهارس مجلدات NTFS \$I30 وشجرة الملفات (${result.ntfsDirectoryIndexResults.size})", style = MaterialTheme.typography.titleSmall)
                    result.ntfsDirectoryIndexResults.forEach { (partitionIndex, indexResult) ->
                        indexResult.fold(
                            onSuccess = { index ->
                                Text("القسم #$partitionIndex · MFT records ${index.mftRecordsExamined} · directories ${index.directoryRecordsExamined} · indexes ${index.directoriesWithIndex}", style = MaterialTheme.typography.bodySmall)
                                Text("Index entries: root ${index.rootIndexEntries} · allocation ${index.allocationIndexEntries} · buffers ${index.allocationBuffersVisited}", style = MaterialTheme.typography.labelSmall)
                                Text("روابط MFT: متحقق منها ${index.verifiedLinks} · غير محسومة ${index.unresolvedLinks} · MFT ${if (index.mftStreamComplete) "مكتمل" else "جزئي"}", style = MaterialTheme.typography.labelSmall)
                                index.directorySummaries.take(64).forEach { directory ->
                                    Text("Directory #${directory.directoryRecordNumber} · ${directory.directoryName ?: "بدون اسم"} · root ${directory.rootIndexEntries} · INDX ${directory.allocationBuffersVisited} · ${directory.indexBufferSizeBytes ?: "?"} B", style = MaterialTheme.typography.labelSmall)
                                    directory.warnings.forEach { Text("تحذير الفهرس: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                                }
                                Text("شجرة المسارات التي اجتازت التحقق (${index.tree.size})", style = MaterialTheme.typography.labelSmall)
                                index.tree.take(200).forEach { item ->
                                    Text("${if (item.directory) "مجلد" else "ملف"} · ${item.path} · MFT ${item.recordNumber}/${item.sequenceNumber} · ${item.sizeBytes?.let { formatBytes(it) } ?: "الحجم غير متاح"}", style = MaterialTheme.typography.labelSmall)
                                }
                                if (index.tree.size > 200) Text("عُرض أول 200 عنصر من شجرة المسارات.", style = MaterialTheme.typography.labelSmall)
                                Text("روابط الفهرس غير المحسومة (${index.entries.count { it.status != "VERIFIED" }})", style = MaterialTheme.typography.labelSmall)
                                index.entries.filter { it.status != "VERIFIED" }.take(64).forEach { entry ->
                                    Text("${entry.status} · ${entry.name} · Parent ${entry.directoryRecordNumber} · MFT ${entry.fileRecordNumber}/${entry.fileSequenceNumber} · ${entry.detail}", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall)
                                }
                                index.warnings.take(64).forEach { Text("تحذير شجرة NTFS: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                            },
                            onFailure = { error -> Text("القسم #$partitionIndex · تعذر تحليل فهارس NTFS: ${error.message}", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                    Text("الخط الزمني لبيانات NTFS (${result.ntfsTimelineResults.size})", style = MaterialTheme.typography.titleSmall)
                    result.ntfsTimelineResults.forEach { (partitionIndex, timelineResult) ->
                        timelineResult.fold(
                            onSuccess = { timeline ->
                                Text("القسم #$partitionIndex · سجلات ${timeline.recordsExamined} · STANDARD_INFORMATION ${timeline.recordsWithStandardInformation} · FILE_NAME ${timeline.recordsWithFileNameTimestamps}", style = MaterialTheme.typography.bodySmall)
                                Text("الأحداث ${timeline.events.size} · اختلافات المصادر ${timeline.sourceDisagreements} · MFT ${if (timeline.mftStreamComplete) "مكتمل" else "جزئي"}", style = MaterialTheme.typography.labelSmall)
                                timeline.events.take(250).forEach { event ->
                                    Text("${event.timestamp} · ${event.eventType} · ${event.fileName ?: "بدون اسم"} · MFT ${event.recordNumber}/${event.sequenceNumber} · ${event.sourceAttribute} · ${event.confidence} · ${if (event.inUse) "نشط" else "غير نشط"}", style = MaterialTheme.typography.labelSmall)
                                }
                                if (timeline.events.size > 250) Text("عُرض أول 250 حدثًا فقط.", style = MaterialTheme.typography.labelSmall)
                                timeline.warnings.forEach { Text("تحذير الخط الزمني: $it", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                            },
                            onFailure = { error -> Text("القسم #$partitionIndex · تعذر بناء الخط الزمني: ${error.message}", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall) }
                        )
                    }
                    Text("تواقيع الملفات المرشحة (${result.analysis.signatureHits.size})", style = MaterialTheme.typography.titleSmall)
                    if (result.analysis.signatureHits.isEmpty()) Text("لم تُرصد توقيعات معروفة ضمن نطاق المسح المحدد.", style = MaterialTheme.typography.bodySmall)
                    result.analysis.signatureHits.take(16).forEach { hit ->
                        Text("${hit.format} · Offset ${hit.offsetBytes} B · ${hit.description}", style = MaterialTheme.typography.bodySmall)
                    }
                    result.analysis.warnings.forEach { warning ->
                        Text("تحذير التحليل: $warning", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.labelSmall)
                    }
                    Text("Hex Preview · أول 512 بايت", style = MaterialTheme.typography.titleSmall)
                    Text(
                        result.hexLines.joinToString("\n") { line -> "%08X  %-47s  |%s|".format(line.offset, line.hex, line.ascii) },
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall
                    )
                    Text("التواقيع المكتشفة مؤشرات أولية وليست إثباتًا لصحة الملفات أو استعادتها. لم تُنفّذ عملية استخراج أو تعديل.", style = MaterialTheme.typography.labelSmall)
                }
            }
        }
        HorizontalDivider()
        Text("ملاحظة جنائية: SHA-256 يثبت تطابق المحتوى مع لحظة التسجيل، لكنه لا يثبت وحده مصدر الملف أو صحة سلسلة الحيازة. سجّل مصدر الدليل وتفويض جمعه خارج التطبيق ضمن محضر القضية.", style = MaterialTheme.typography.bodySmall)
    }
}

private fun formatBytes(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024L * 1024 -> "%.2f KiB".format(bytes / 1024.0)
    bytes < 1024L * 1024 * 1024 -> "%.2f MiB".format(bytes / (1024.0 * 1024.0))
    else -> "%.2f GiB".format(bytes / (1024.0 * 1024.0 * 1024.0))
}
