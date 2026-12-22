package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.Locale
import kotlin.math.ln

data class ExtractedFileAnalysis(
    val fileName: String,
    val sourceLabel: String,
    val isDeletedOrCarved: Boolean,
    val sizeBytes: Long,
    val bytes: ByteArray,
    val sha256: String,
    val md5: String,
    val detectedMagic: String,
    val extensionMismatch: Boolean,
    val mismatchNote: String?,
    val entropy: Double,
    val entropyAssessment: String,
    val createdUtc: String?,
    val modifiedUtc: String?,
    val accessedDateUtc: String?,
    val exifMetadata: Map<String, String>,
    val stringsPreview: List<String>,
    val textPreview: String?,
    val recoveryNote: String
)

/**
 * Pure-Kotlin forensic artifact inspector for extracted or carved files:
 * - SHA-256 & MD5 hashing
 * - Magic-bytes detection & extension masquerading check
 * - Shannon entropy analysis (compression / encryption indicator)
 * - Basic JPEG APP1 EXIF metadata parser (Make, Model, Software, DateTime)
 * - Bounded printable strings extraction & safe UTF-8 text preview
 * - Bounded footer-aware carving for PNG / JPEG / PDF signature hits
 */
object ExtractedFileAnalyzer {
    const val DEFAULT_CARVE_LIMIT = 2 * 1024 * 1024 // 2 MiB

    private val MAGIC_MAP: List<Triple<String, ByteArray, Set<String>>> = listOf(
        Triple("PNG", byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A), setOf("png")),
        Triple("JPEG", byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte()), setOf("jpg", "jpeg")),
        Triple("PDF", "%PDF-".toByteArray(Charsets.US_ASCII), setOf("pdf")),
        Triple("ZIP/DOCX/APK", byteArrayOf(0x50, 0x4B, 0x03, 0x04), setOf("zip", "docx", "xlsx", "pptx", "apk", "jar")),
        Triple("SQLite 3", "SQLite format 3\u0000".toByteArray(Charsets.US_ASCII), setOf("db", "sqlite", "sqlite3")),
        Triple("ELF", byteArrayOf(0x7F, 0x45, 0x4C, 0x46), setOf("elf", "so", "bin", "")),
        Triple("PE/MZ", byteArrayOf(0x4D, 0x5A), setOf("exe", "dll", "sys")),
        Triple("GZIP", byteArrayOf(0x1F, 0x8B.toByte(), 0x08), setOf("gz", "tgz")),
        Triple("PCAP (LE)", byteArrayOf(0xD4.toByte(), 0xC3.toByte(), 0xB2.toByte(), 0xA1.toByte()), setOf("pcap")),
        Triple("PCAP (BE)", byteArrayOf(0xA1.toByte(), 0xB2.toByte(), 0xC3.toByte(), 0xD4.toByte()), setOf("pcap")),
        Triple("PCAPNG", byteArrayOf(0x0A, 0x0D, 0x0D, 0x0A), setOf("pcapng"))
    )

    fun analyze(
        fileName: String,
        sourceLabel: String,
        bytes: ByteArray,
        isDeletedOrCarved: Boolean,
        recoveryNote: String,
        createdUtc: String? = null,
        modifiedUtc: String? = null,
        accessedDateUtc: String? = null
    ): ExtractedFileAnalysis {
        val sha256 = hashHex(bytes, "SHA-256")
        val md5 = hashHex(bytes, "MD5")
        val detectedMagic = detectMagic(bytes)
        val ext = fileName.substringAfterLast('.', "").lowercase(Locale.US)
        val matchedSpec = MAGIC_MAP.firstOrNull { it.first == detectedMagic }
        val mismatch = matchedSpec != null && ext.isNotEmpty() && ext !in matchedSpec.third
        val mismatchNote = if (mismatch) {
            "تباين نوع الملف: الامتداد (.$ext) لا يطابق الترويسة الفعلية ($detectedMagic) — قد يدل على تغيير امتداد لإخفاء النوع."
        } else null

        val entropy = calculateEntropy(bytes)
        val entropyAssessment = when {
            bytes.isEmpty() -> "فارغ (0.00)"
            entropy >= 7.5 -> "عالية جداً (محتمل أنه مشفّر أو مضغوط)"
            entropy >= 6.2 -> "متوسطة-عالية (ثنائي/مضغوط جزئياً)"
            entropy >= 4.0 -> "متوسطة (بيانات مهيكلة أو نصوص مختلطة)"
            else -> "منخفضة (نص واضح أو بيانات متكررة)"
        }

        val exif = if (detectedMagic == "JPEG") parseJpegExifBasic(bytes) else emptyMap()
        val strings = extractPrintableStrings(bytes, minLen = 5, maxCount = 40)
        val textPreview = buildSafeTextPreview(bytes)

        return ExtractedFileAnalysis(
            fileName = fileName,
            sourceLabel = sourceLabel,
            isDeletedOrCarved = isDeletedOrCarved,
            sizeBytes = bytes.size.toLong(),
            bytes = bytes,
            sha256 = sha256,
            md5 = md5,
            detectedMagic = detectedMagic,
            extensionMismatch = mismatch,
            mismatchNote = mismatchNote,
            entropy = entropy,
            entropyAssessment = entropyAssessment,
            createdUtc = createdUtc,
            modifiedUtc = modifiedUtc,
            accessedDateUtc = accessedDateUtc,
            exifMetadata = exif,
            stringsPreview = strings,
            textPreview = textPreview,
            recoveryNote = recoveryNote
        )
    }

    fun carveSignatureHit(
        reader: EvidenceReader,
        hit: SignatureHit,
        maxBytes: Int = DEFAULT_CARVE_LIMIT
    ): ExtractedFileAnalysis {
        val avail = (reader.totalSize - hit.offset).coerceAtLeast(0L).coerceAtMost(maxBytes.toLong()).toInt()
        val window = reader.readAt(hit.offset, avail)
        val (carvedLen, footerNote) = when (hit.signatureName) {
            "PNG" -> {
                val idx = indexOfPattern(window, byteArrayOf(0x49, 0x45, 0x4E, 0x44, 0xAE.toByte(), 0x42, 0x60, 0x82.toByte()))
                if (idx >= 0) (idx + 8) to "تم تحديد نهاية PNG (IEND) بدقة." else window.size to "لم يُرصد وسم النهاية IEND ضمن نطاق النحت."
            }
            "JPEG" -> {
                val idx = indexOfPattern(window, byteArrayOf(0xFF.toByte(), 0xD9.toByte()), start = 2)
                if (idx >= 0) (idx + 2) to "تم تحديد نهاية JPEG (FF D9) بدقة." else window.size to "لم يُرصد وسم النهاية FF D9 ضمن نطاق النحت."
            }
            "PDF" -> {
                val idx = indexOfPattern(window, "%%EOF".toByteArray(Charsets.US_ASCII))
                if (idx >= 0) minOf(window.size, idx + 7) to "تم تحديد نهاية PDF (%%EOF) بدقة." else window.size to "لم يُرصد وسم النهاية %%EOF ضمن نطاق النحت."
            }
            "ZIP/DOCX/APK" -> {
                val eocd = indexOfPattern(window, byteArrayOf(0x50, 0x4B, 0x05, 0x06), start = 4)
                if (eocd >= 0 && eocd + 22 <= window.size) {
                    val commentLen = ((window[eocd + 21].toInt() and 0xFF) shl 8) or (window[eocd + 20].toInt() and 0xFF)
                    val end = minOf(window.size, eocd + 22 + commentLen)
                    end to "تم تحديد نهاية ZIP/DOCX/APK (EOCD) بدقة."
                } else {
                    window.size to "لم يُرصد سجل النهاية EOCD ضمن نطاق النحت."
                }
            }
            "SQLite 3" -> {
                if (window.size >= 32) {
                    val pageSizeRaw = ((window[16].toInt() and 0xFF) shl 8) or (window[17].toInt() and 0xFF)
                    val pageSize = if (pageSizeRaw == 1) 65536L else pageSizeRaw.toLong()
                    val pages = ByteBuffer.wrap(window, 28, 4).slice().order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xFFFFFFFFL
                    val dbLen = pageSize * pages
                    if (pageSize in setOf(512L, 1024L, 2048L, 4096L, 8192L, 16384L, 32768L, 65536L) && pages > 0L) {
                        minOf(window.size, dbLen.coerceAtMost(window.size.toLong()).toInt()) to "تم تقدير طول SQLite 3 من الترويسة ($pageSize B × $pages صفحة)."
                    } else {
                        window.size to "نحت محدود لقاعدة SQLite 3 (${window.size} بايت)."
                    }
                } else {
                    window.size to "ترويسة SQLite 3 مقطوعة."
                }
            }
            else -> window.size to "نحت محدود بدءاً من التوقيع (${window.size} بايت) — تحقق من البنية الكاملة قبل الاعتماد."
        }
        val bytes = window.copyOf(carvedLen)
        val ext = when (hit.signatureName) {
            "PNG" -> "png"
            "JPEG" -> "jpg"
            "PDF" -> "pdf"
            "ZIP/DOCX/APK" -> "zip"
            "SQLite 3" -> "db"
            "ELF" -> "elf"
            "PE/MZ" -> "exe"
            "GZIP" -> "gz"
            "PCAP (LE)", "PCAP (BE)" -> "pcap"
            "PCAPNG" -> "pcapng"
            else -> "bin"
        }
        val name = "carved_0x${hit.offset.toString(16).uppercase(Locale.US)}.$ext"
        return analyze(
            fileName = name,
            sourceLabel = "Signature Carving @ 0x${hit.offset.toString(16).uppercase(Locale.US)}",
            bytes = bytes,
            isDeletedOrCarved = true,
            recoveryNote = footerNote
        )
    }

    fun calculateEntropy(bytes: ByteArray): Double {
        if (bytes.isEmpty()) return 0.0
        val counts = IntArray(256)
        for (b in bytes) counts[b.toInt() and 0xFF]++
        val total = bytes.size.toDouble()
        var entropy = 0.0
        for (c in counts) {
            if (c == 0) continue
            val p = c / total
            entropy -= p * (ln(p) / ln(2.0))
        }
        return entropy
    }

    fun extractPrintableStrings(bytes: ByteArray, minLen: Int = 5, maxCount: Int = 40): List<String> {
        val result = mutableListOf<String>()
        val cur = StringBuilder()
        for (b in bytes) {
            val ch = b.toInt() and 0xFF
            if (ch in 32..126) {
                cur.append(ch.toChar())
            } else {
                if (cur.length >= minLen) {
                    result.add(cur.toString().take(96))
                    if (result.size >= maxCount) return result
                }
                cur.setLength(0)
            }
        }
        if (cur.length >= minLen && result.size < maxCount) {
            result.add(cur.toString().take(96))
        }
        return result
    }

    fun parseJpegExifBasic(bytes: ByteArray): Map<String, String> {
        val out = linkedMapOf<String, String>()
        var p = 2
        while (p + 4 <= bytes.size && (bytes[p].toInt() and 0xFF) == 0xFF) {
            val marker = bytes[p + 1].toInt() and 0xFF
            if (marker == 0xDA || marker == 0xD9) break
            val segLen = ((bytes[p + 2].toInt() and 0xFF) shl 8) or (bytes[p + 3].toInt() and 0xFF)
            if (segLen < 2 || p + 2 + segLen > bytes.size) break
            if (marker == 0xE1 && segLen >= 16) {
                val hdrOff = p + 4
                val isExif = hdrOff + 6 <= bytes.size && String(bytes, hdrOff, 6, Charsets.US_ASCII) == "Exif\u0000\u0000"
                if (isExif) {
                    val tiffOff = hdrOff + 6
                    if (tiffOff + 8 <= bytes.size) {
                        val order = when (String(bytes, tiffOff, 2, Charsets.US_ASCII)) {
                            "II" -> ByteOrder.LITTLE_ENDIAN
                            "MM" -> ByteOrder.BIG_ENDIAN
                            else -> null
                        }
                        if (order != null) {
                            parseTiffIfd(bytes, tiffOff, p + 2 + segLen, order, out)
                        }
                    }
                    break
                }
            }
            p += 2 + segLen
        }
        return out
    }

    private fun parseTiffIfd(
        bytes: ByteArray,
        tiffOff: Int,
        limit: Int,
        order: ByteOrder,
        out: MutableMap<String, String>
    ) {
        val bb = ByteBuffer.wrap(bytes, tiffOff, (limit - tiffOff).coerceAtLeast(0)).slice().order(order)
        if (bb.capacity() < 8) return
        val firstIfd = bb.getInt(4)
        if (firstIfd < 0 || firstIfd + 2 > bb.capacity()) return
        val count = bb.getShort(firstIfd).toInt() and 0xFFFF
        val wantedTags = mapOf(
            0x010F to "Make",
            0x0110 to "Model",
            0x0131 to "Software",
            0x0132 to "DateTime"
        )
        for (i in 0 until count.coerceAtMost(64)) {
            val eOff = firstIfd + 2 + i * 12
            if (eOff + 12 > bb.capacity()) break
            val tag = bb.getShort(eOff).toInt() and 0xFFFF
            val type = bb.getShort(eOff + 2).toInt() and 0xFFFF
            val valCount = bb.getInt(eOff + 4)
            val label = wantedTags[tag] ?: continue
            if (type == 2 && valCount in 1..128) {
                val strOff = if (valCount <= 4) eOff + 8 else bb.getInt(eOff + 8)
                if (strOff >= 0 && strOff + valCount <= bb.capacity()) {
                    val value = String(bytes, tiffOff + strOff, valCount, Charsets.US_ASCII)
                        .trimEnd('\u0000', ' ')
                    if (value.isNotEmpty()) out[label] = value
                }
            }
        }
    }

    private fun detectMagic(bytes: ByteArray): String {
        if (bytes.isEmpty()) return "Empty"
        for ((name, sig, _) in MAGIC_MAP) {
            if (bytes.size >= sig.size && sig.indices.all { bytes[it] == sig[it] }) {
                return name
            }
        }
        val isText = bytes.take(minOf(bytes.size, 512)).all {
            val v = it.toInt() and 0xFF
            v in 9..13 || v in 32..126 || v >= 0xC0
        }
        return if (isText) "Plain Text" else "Binary / Unknown"
    }

    private fun buildSafeTextPreview(bytes: ByteArray): String? {
        if (bytes.isEmpty()) return null
        val sample = bytes.copyOf(minOf(bytes.size, 1200))
        val printableRatio = sample.count {
            val v = it.toInt() and 0xFF
            v in 9..13 || v in 32..126
        }.toDouble() / sample.size.toDouble()
        if (printableRatio < 0.85) return null
        return String(sample, Charsets.UTF_8).replace("\u0000", "")
    }

    private fun hashHex(bytes: ByteArray, algorithm: String): String =
        MessageDigest.getInstance(algorithm)
            .digest(bytes)
            .joinToString("") { "%02x".format(it) }

    private fun indexOfPattern(haystack: ByteArray, needle: ByteArray, start: Int = 0): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        for (i in start..(haystack.size - needle.size)) {
            var match = true
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) {
                    match = false
                    break
                }
            }
            if (match) return i
        }
        return -1
    }
}
