package com.example.data.forensics

import java.io.InputStream
import java.text.SimpleDateFormat
import java.util.*

internal data class ImageItem(
    val path: String, val size: Long?, val folder: Boolean, val metadata: String,
    val created: String? = null, val modified: String? = null, val accessed: String? = null,
    val hash: String? = null, val deleted: Boolean = false, val changed: String? = null
) {
    val name get() = path.substringAfterLast('/')
    val kind get() = if (folder) "مجلد" else when (name.substringAfterLast('.', "").lowercase()) {
        "jpg","jpeg","png","webp","gif","heic","bmp","tiff" -> "صور"
        "mp4","avi","mkv","mov","webm","3gp" -> "فيديو"
        "mp3","wav","ogg","aac","flac","m4a" -> "صوت"
        "doc","docx","pdf","xls","xlsx","ppt","pptx","txt","csv","odt","rtf" -> "مستندات"
        "zip","tar","rar","7z","gz" -> "أرشيف"
        "eml","mbox","pst","ost","msg" -> "بريد"
        "sqlite","db","sqlite3" -> "قواعد بيانات"
        else -> "أخرى"
    }
}

internal data class Trace(val group: String, val source: String, val detail: String, val utc: String? = null)
internal data class ImageIndex(val files: List<ImageItem>, val traces: List<Trace>, val notes: List<String>) {
    fun timeline(): List<Trace> = buildList {
        addAll(traces.filter { it.utc != null })
        for (f in files) {
            f.created?.let { add(Trace("إنشاء",f.path,"",it)) }
            f.modified?.let { add(Trace("تعديل",f.path,"",it)) }
            f.changed?.let { add(Trace("تغيير بيانات وصفية",f.path,"",it)) }
            f.accessed?.let { add(Trace("وصول",f.path,"",it)) }
        }
    }.sortedByDescending { it.utc }

    fun recent() = files.filter { !it.folder && it.modified != null }.sortedByDescending { it.modified }
    fun children(parent: String): List<ImageItem> {
        val prefix = if (parent.isEmpty()) "" else "$parent/"
        val direct = mutableListOf<ImageItem>()
        val inferred = linkedSetOf<String>()
        for (f in files) {
            if (!f.path.startsWith(prefix)) continue
            val rest = f.path.removePrefix(prefix)
            if ('/' in rest) inferred.add(prefix + rest.substringBefore('/')) else direct.add(f)
        }
        inferred.removeAll(direct.filter { it.folder }.map { it.path }.toSet())
        direct.addAll(inferred.map { ImageItem(it,null,true,"مسار مستنتج من أسماء العناصر") })
        return direct.sortedWith(compareBy({ !it.folder }, { it.name.lowercase() }))
    }
}

internal fun utcText(ms: Long): String? {
    if (ms !in 1L..253402300799999L) return null
    return SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'",Locale.US).apply {
        timeZone = TimeZone.getTimeZone("UTC")
    }.format(Date(ms))
}

// Half-open intervals in sectors. Never infer filesystem free clusters from partition gaps.
internal fun partitionGaps(report: DiskImageAnalysisReport): List<LongRange> {
    val g = report.gptHeader
    val sectors = report.totalSizeBytes / report.sectorSize
    if (report.partitions.isEmpty() || report.warnings.isNotEmpty() ||
        report.totalSizeBytes % report.sectorSize != 0L) return emptyList()
    if (report.detectedScheme == "GPT") {
        if (g == null || !g.headerCrcValid || !g.partitionArrayCrcValid || g.currentLba != 1L ||
            g.backupLba != sectors - 1 || g.firstUsableLba < 2 ||
            g.lastUsableLba !in g.firstUsableLba until g.backupLba) return emptyList()
    } else if (report.detectedScheme != "MBR" || g != null || !report.hasMbrSignature ||
        report.partitions.any { it.typeCode.equals("0xEE",true) }) return emptyList()
    var cursor = g?.firstUsableLba ?: 1L
    val end = g?.lastUsableLba?.plus(1) ?: sectors
    val gaps = mutableListOf<LongRange>()
    for (p in report.partitions.sortedBy { it.startLba }) {
        if (p.warning != null || p.startLba !in cursor until end ||
            p.sectorCount !in 1..(end - p.startLba)) return emptyList()
        if (cursor < p.startLba) gaps.add(cursor until p.startLba)
        cursor = p.startLba + p.sectorCount
    }
    if (cursor < end) gaps.add(cursor until end)
    return gaps
}

internal fun referenceHashes(input: InputStream): Set<String> {
    val format = Regex("^[a-fA-F0-9]{64}(?=$|[\\s,;])")
    val result = hashSetOf<String>()
    val line = StringBuilder()
    fun accept() {
        val s = line.toString().trim().removePrefix("\uFEFF")
        if (s.isNotBlank() && !s.startsWith("#")) {
            result.add(requireNotNull(format.find(s)).value.lowercase())
        }
        line.clear()
    }
    val reader = input.bufferedReader()
    for (n in 0..8_388_608) {
        val c = reader.read()
        if (c < 0) { accept(); require(result.isNotEmpty()); return result }
        if (c == 10) accept() else { require(line.length < 2048); line.append(c.toChar()) }
    }
    error("Reference list too large")
}

internal fun ntfsPath(entry: NtfsRecoverableEntry, records: Map<Long,NtfsRecoverableEntry>): String {
    if (entry.mftRecordNumber == 5L) return ""
    val parts = mutableListOf(entry.fileName)
    var node = entry
    val seen = mutableSetOf<Long>()
    while (true) {
        val ref = node.parentReference
        val id = ref?.and(0xffffffffffffL)
        val parent = records[id]
        if (ref == null || parent == null || parent.isDeleted || !parent.isDirectory ||
            parent.sequence != (ref ushr 48).toInt() || !seen.add(parent.mftRecordNumber) || seen.size > 64) {
            parts.add("[مسار غير محسوم]")
            break
        }
        if (id == 5L) break
        parts.add(parent.fileName)
        node = parent
    }
    return parts.asReversed().joinToString("/")
}

// A filesystem type never establishes the operating system. Scope hints to one
// volume, and require a corroborating path for platform-specific records.
internal fun scopedIndex(files: List<ImageItem>, traces: List<Trace>, notes: List<String>): ImageIndex {
    val hints = linkedMapOf<String,MutableSet<String>>()
    for (f in files) {
        if (f.deleted) continue
        val p = "/"+f.path.substringAfter('/').lowercase().trim('/')+"/"
        val volume = f.path.substringBefore('/')
        val os = when {
            "/windows/system32/" in p || "/windows/inf/" in p ||
                "/microsoft/windows/recent/" in p || "/documents and settings/" in p -> "Windows"
            "/android/data/" in p || "/android/media/" in p || "/data/data/" in p ||
                "/system/build.prop/" in p || "/data/user/0/" in p -> "Android"
            "/library/safari/" in p || "/system/library/" in p -> "macOS / iOS"
            "/etc/os-release/" in p -> "Linux"
            else -> continue
        }
        hints.getOrPut(volume) { linkedSetOf() }.add(os)
    }
    val windows = setOf("سجل USB","أحداث Windows","Jump Lists","المستندات الأخيرة")
    val visible = traces.filter { row ->
        if (row.group !in windows) true else {
            val systems = hints[row.source.substringBefore('/')].orEmpty()
            val path = row.source.lowercase()
            systems==setOf("Windows") || ("Windows" in systems &&
                ("/windows/" in path || "/documents and settings/" in path))
        }
    }
    val scope = hints.map { (volume,systems) -> "$volume • مؤشرات المسارات: ${systems.joinToString()}" }
    val notice = if (scope.isEmpty()) listOf("النظام غير محسوم. تُعرض آثار الصيغ المشتركة فقط.") else scope
    return ImageIndex(files,visible,notice+notes)
}
