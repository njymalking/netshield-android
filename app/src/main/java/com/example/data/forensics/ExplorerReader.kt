package com.example.data.forensics

import android.content.Context
import android.net.Uri
import java.security.MessageDigest
import java.util.concurrent.CancellationException

internal class ExplorerReader(private val context: Context, private val cancelled: () -> Boolean) {
    private val files = mutableListOf<ImageItem>()
    private val traces = mutableListOf<Trace>()
    private val notes = linkedSetOf<String>()
    private var remaining = 64L * 1024 * 1024
    private var skipped = 0
    private var unreadable = 0

    private fun checkActive() { if (cancelled()) throw CancellationException() }

    private fun artifact(path: String, bytes: ByteArray?) {
        checkActive()
        if (bytes == null || traces.size >= 2000) { unreadable++; return }
        try {
            val rows = ExplorerArtifacts.parse(context,path,bytes)
            if (rows.size>=100 || rows.size + traces.size > 2000) notes.add("قد تكون بعض قوائم الآثار مقتطعة عند حد العرض.")
            traces.addAll(rows.take(2000-traces.size))
        } catch (e: CancellationException) { throw e }
        catch (_: Exception) { unreadable++ }
        catch (_: StackOverflowError) { unreadable++ } // Deeply nested JSON.
    }

    private fun diskItem(item: ImageItem, load: () -> ExtractedBytesResult) {
        checkActive()
        if (item.folder || item.deleted) { files.add(item); return }
        val size = item.size
        if (size == null || size !in 0..minOf(remaining,4194304L)) {
            skipped++; files.add(item); return
        }
        remaining -= size
        val result = try { load() } catch (_: Exception) { null }
        if (result == null || result.truncated || result.bytes.size.toLong()!=size) {
            skipped++; files.add(item); return
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(result.bytes).joinToString("") { "%02x".format(it) }
        files.add(item.copy(hash=digest))
        if (ExplorerArtifacts.accepts(item.path)) artifact(item.path,result.bytes)
    }

    fun read(uri: Uri, report: DiskImageAnalysisReport, archive: ZipContainerReport?): ImageIndex {
        if (archive != null) {
            val verified = requireNotNull(context.contentResolver.openInputStream(uri)).use { input ->
                ZipEvidenceInspector.inspectSelected(input,{ checkActive(); ExplorerArtifacts.accepts(it) }) { path,data ->
                    artifact("ZIP/$path",data)
                }
            }
            require(verified.entries == archive.entries && verified.scanComplete == archive.scanComplete)
            if (!verified.scanComplete) notes.add("الأرشيف غير مكتمل. تُعرض المدخلات المقروءة فقط.")
            for (e in verified.entries) files.add(ImageItem("ZIP/"+e.displayPath,e.sizeBytes,false,
                e.integrity.labelAr,modified=e.lastModifiedUtc,hash=e.computedSha256))
            notes.addAll(verified.warnings.take(3))
        } else DiskImageAnalyzer.openSeekableReader(context,uri).getOrThrow().use { reader ->
            require(!ZipEvidenceInspector.looksLikeZip(reader))
            val fresh = DiskImageAnalyzer.analyze(reader,report.sectorSize,0)
            require(fresh.totalSizeBytes==report.totalSizeBytes && fresh.partitions==report.partitions &&
                fresh.sha256PrefixNote==report.sha256PrefixNote && fresh.filesystems==report.filesystems)
            readDisk(reader,fresh)
        }
        if (skipped>0) notes.add("تعذر فحص محتوى $skipped ملف بسبب حدود القراءة أو نقص البيانات.")
        if (unreadable>0) notes.add("تعذرت قراءة $unreadable من مصادر الآثار المرشحة أو تجاوزت الحدود.")
        return scopedIndex(files,traces,notes.toList())
    }

    private fun readDisk(reader: EvidenceReader, report: DiskImageAnalysisReport) {
        var recordBudget = 16384
        for (fs in report.filesystems.filter { it.fsType == "NTFS" }) {
            checkActive()
            if (recordBudget<=0) { notes.add("تجاوز تعداد NTFS حد السجلات."); break }
            val length = report.partitions.find { it.index==fs.partitionIndex }?.byteLength ?: reader.totalSize
            val limit = minOf(recordBudget,8192)
            recordBudget -= limit
            val v = try {
                NtfsForensicExtractor.scanVolume(reader,fs.volumeOffset,length,limit)
            } catch (_:Exception) { notes.add("تعذرت قراءة MFT عند ${fs.volumeOffset}"); continue }
            val records = v.entries.associateBy { it.mftRecordNumber }
            notes.addAll(v.warnings.take(2))
            for (e in v.entries) {
                val path = ntfsPath(e,records)
                if (path.isEmpty()) continue
                diskItem(ImageItem("NTFS @${v.volumeOffset}/$path",e.sizeBytes,e.isDirectory,
                    "MFT #${e.mftRecordNumber} • @${e.mftRecordOffset}\nFN ${e.fnCreatedUtc ?: "—"} / ${e.fnModifiedUtc ?: "—"}",
                    e.siCreatedUtc,e.siModifiedUtc,e.accessedUtc,deleted=e.isDeleted,changed=e.changedUtc)) { NtfsForensicExtractor.extractEntryBytes(reader,e) }
            }
        }
        for (v in Fat32ForensicExtractor.scanAllFat32(reader,report).volumes) {
            notes.addAll(v.warnings.take(2))
            for (e in v.entries) diskItem(ImageItem("FAT32 @${v.volumeOffset}/${e.displayName}",e.sizeBytes,e.isDirectory,
                "${e.attributes} • cluster ${e.firstCluster} • @${e.entryByteOffset}",e.createdUtc,e.modifiedUtc,
                e.accessedDateUtc,deleted=e.isDeleted)) { Fat32ForensicExtractor.extractEntryBytes(reader,e) }
        }
        for (v in ExFatForensicExtractor.scanAllExFat(reader,report).volumes) {
            notes.addAll(v.warnings.take(2))
            for (e in v.entries) diskItem(ImageItem("exFAT @${v.volumeOffset}/${e.displayName}",e.sizeBytes,e.isDirectory,
                "${e.attributes} • cluster ${e.firstCluster} • @${e.entryByteOffset}",e.createdUtc,e.modifiedUtc,
                e.accessedUtc,deleted=e.isDeleted)) { ExFatForensicExtractor.extractEntryBytes(reader,e) }
        }
        val source = object: ImageReadSource {
            var pos = 0L
            override fun length() = reader.totalSize
            override fun seek(offset:Long) { pos=offset }
            override fun readFully(bytes:ByteArray) {
                checkActive()
                val block=reader.readAt(pos,bytes.size)
                require(block.size==bytes.size)
                block.copyInto(bytes)
                pos+=bytes.size
            }
        }
        val ranges = report.partitions.map { it.byteOffset to it.byteLength }.ifEmpty { listOf(0L to reader.totalSize) }
        var inspected=0
        for ((off,len) in ranges) {
            checkActive()
            if (off<0 || len<2048 || off>reader.totalSize-2048) continue
            if (!reader.readAt(off+1080,2).contentEquals(byteArrayOf(0x53,-17))) continue
            if (++inspected>4) { notes.add("اقتصر فحص ext على أربعة أقسام."); break }
            val prefix="ext @$off/"
            try {
                val root = ExtRootDirectoryInspector.inspect(source,off,len,true,cancelled,
                    captureFilter={ ExplorerArtifacts.accepts(it.path) }) { e,data ->
                    if (e.inodeAllocation=="ALLOCATED" && e.dataAllocation=="ALLOCATED")
                        artifact(prefix+e.path.trimStart('/'),data)
                }
                notes.add(root.limitation)
                for (e in root.entries) files.add(ImageItem(prefix+e.path.trimStart('/'),e.size,e.type==2,
                    "inode ${e.inode} • ${e.inodeAllocation} • ${e.dataAllocation} ${e.warning.orEmpty()}",
                    modified=e.modifiedEpoch?.let { utcText(it*1000L) },
                    hash=e.sha256?.takeIf { e.warning==null && e.inodeAllocation=="ALLOCATED" &&
                        (e.size==0L || e.dataAllocation in setOf("ALLOCATED","NO_PHYSICAL_BLOCKS")) }))
            } catch (e:CancellationException) { throw e }
            catch (_:Exception) { notes.add("تعذر التحقق من دليل ext عند $off.") }
        }
    }
}
