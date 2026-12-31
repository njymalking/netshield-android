package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.text.SimpleDateFormat
import java.util.Locale

internal fun parseMail(path: String, bytes: ByteArray): List<Trace> {
    val text = bytes.toString(Charsets.UTF_8)
    val messages = if (path.endsWith(".mbox",true))
        text.split(Regex("(?m)^From [^\r\n]*\r?\n"),limit=102).drop(1) else listOf(text)
    return messages.take(100).mapNotNull { msg ->
        val header = msg.take(32768).replace("\r\n","\n").substringBefore("\n\n")
            .replace(Regex("\n[ \t]+")," ")
        val fields = header.lines().filter { ':' in it }.associate {
            it.substringBefore(':').lowercase() to it.substringAfter(':').trim().take(256)
        }
        if (fields["from"].isNullOrBlank() || listOf("to","date","subject","message-id").none { it in fields }) return@mapNotNull null
        val date = fields["date"]?.let { raw ->
            listOf("EEE, d MMM yyyy HH:mm:ss Z","d MMM yyyy HH:mm:ss Z").firstNotNullOfOrNull { fmt ->
                runCatching { SimpleDateFormat(fmt,Locale.US).apply { isLenient=false }.parse(raw)?.time?.let(::utcText) }.getOrNull()
            }
        }
        Trace("البريد",path,listOf("from","to","subject","date","message-id").mapNotNull { k ->
            fields[k]?.let { "$k: $it" }
        }.joinToString("\n"),date)
    }
}

private val linkMagic = byteArrayOf(76,0,0,0,1,20,2,0,0,0,0,0,-64,0,0,0,0,0,0,70)
private fun ByteArray.at(off: Int, magic: ByteArray) =
    off >= 0 && off <= size - magic.size && magic.indices.all { this[off+it] == magic[it] }

internal fun windowsTraces(path: String, data: ByteArray): List<Trace> = buildList {
    val lower = path.lowercase()
    val b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
    when {
        lower.endsWith("/setupapi.dev.log") -> {
            val cs = if (data.at(0,byteArrayOf(-1,-2))) Charsets.UTF_16LE else Charsets.UTF_8
            val device = Regex("""(?i)USB(?:STOR)?\\[^\]\r\n]{1,220}""")
            var pending: String? = null
            for (line in data.toString(cs).lineSequence()) {
                if (line.startsWith(">>>  [") || line.startsWith(">>> [")) {
                    pending = if (line.contains("Device Install",true)) device.find(line)?.value else null
                } else if (pending != null && line.contains("Section start")) {
                    add(Trace("سجل USB",path,"تثبيت جهاز • $pending\nوقت المصدر المحلي " + line.substringAfter("Section start").trim().take(40)))
                    pending = null
                }
                if (size >= 100) break
            }
        }
        lower.endsWith(".evtx") && data.at(0,"ElfFile\u0000".toByteArray()) -> {
            for (chunk in 4096 until data.size step 65536) {
                if (chunk+512 > data.size || !data.at(chunk,"ElfChnk\u0000".toByteArray())) continue
                val used = b.getInt(chunk+48)
                if (used !in 512..65536 || used > data.size-chunk) continue
                var p = chunk+512
                while (p+28 <= chunk+used && size < 100) {
                    val len = b.getInt(p+4)
                    if (b.getInt(p)!=0x2a2a || len !in 28..(chunk+used-p) || b.getInt(p+len-4)!=len) break
                    val time = utcText(b.getLong(p+16)/10000L - 11644473600000L)
                    add(Trace("أحداث Windows",path,"EVTX • رقم السجل ${b.getLong(p+8)} • إزاحة $p • ترويسة فقط",time))
                    p += len
                }
            }
        }
        else -> {
            val automatic = lower.endsWith(".automaticdestinations-ms")
            val jump = automatic || lower.endsWith(".customdestinations-ms")
            if (automatic && !data.at(0,byteArrayOf(-48,-49,17,-32,-95,-79,26,-31))) return@buildList
            val recent = lower.endsWith(".lnk") && "/recent/" in lower
            if (!jump && !recent) return@buildList
            val last = if (jump) data.size-76 else minOf(0,data.size-76)
            for (p in 0..last) {
                if (data[p]!=76.toByte() || !data.at(p,linkMagic)) continue
                val targetSize = b.getInt(p+52).toLong() and 0xffffffffL
                val targetMod = utcText(b.getLong(p+44)/10000L - 11644473600000L)
                add(Trace(if (jump) "Jump Lists" else "المستندات الأخيرة",path,
                    "LNK • إزاحة $p • حجم الهدف المسجل $targetSize B" +
                        (targetMod?.let { "\nتعديل الهدف $it" } ?: "")))
                if (size>=100) break
            }
        }
    }
}
