package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale

/** Bounded read-only superblock inspection, not fsck, mounting or file extraction. */
internal object LinuxSuperblockInspector {
    private const val F2FS_MAGIC = 0xF2F52010L
    private fun ByteBuffer.u32(offset: Int) = getInt(offset).toLong() and 0xffffffffL
    private fun ByteBuffer.u16(offset: Int) = getShort(offset).toInt() and 0xffff
    private fun hex(n: Long) = String.format(Locale.US, "0x%08X", n)
    private fun label(bytes: ByteArray, offset: Int, size: Int, utf16: Boolean = false): String =
        String(bytes, offset, size, if (utf16) Charsets.UTF_16LE else Charsets.UTF_8)
            .substringBefore('\u0000').filterNot { it.isISOControl() }.trim().take(128)

    fun inspect(reader: EvidenceReader, index: Int, offset: Long, length: Long): FilesystemBootReport? {
        if (offset < 0 || length <= 0 || offset >= reader.totalSize) return null
        val available = minOf(length, reader.totalSize - offset)
        fun read(relative: Long, count: Int): ByteArray {
            if (relative < 0 || relative >= available) return ByteArray(0)
            val limit = minOf(count.toLong(), available - relative).toInt()
            return reader.readAt(offset + relative, limit).take(limit).toByteArray()
        }
        val primary = read(1024, 1148)
        val p = ByteBuffer.wrap(primary).order(ByteOrder.LITTLE_ENDIAN)
        if (primary.size >= 4 && p.u32(0) == F2FS_MAGIC) {
            return f2fs(index, offset, available, primary, read(5120, 1148))
        }
        if (primary.size >= 58 && p.u16(56) == 0xef53) {
            return ext(index, offset, available, primary)
        }
        // Traditional 4 KiB F2FS layout only: inspect the second superblock
        // if primary magic is absent; do not assume arbitrary block sizes.
        val backup = read(5120, 1148)
        if (backup.size >= 4 && ByteBuffer.wrap(backup).order(ByteOrder.LITTLE_ENDIAN).u32(0) == F2FS_MAGIC) {
            return f2fs(index, offset, available, backup, primary, true)
        }
        return null
    }

    private fun ext(index: Int, offset: Long, available: Long, raw: ByteArray): FilesystemBootReport {
        if (raw.size < 1024) return report(index, offset, "EXT family", "", 0,
            "EXT magic detected; truncated superblock", listOf("Superblock مقطوع"))
        val b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val issues = mutableListOf<String>()
        val compat = b.u32(92)
        val incompat = b.u32(96)
        val ro = b.u32(100)
        val ext4Features = incompat and (0x40L or 0x80L or 0x200L or 0x10000L) != 0L ||
            ro and (0x200L or 0x400L) != 0L
        val type = if (ext4Features) "EXT4" else "EXT2/3/4"
        val log = b.u32(24)
        val block = if (log in 0..6) 1024 shl log.toInt() else 0
        val high = if (incompat and 0x80L != 0L) b.u32(0x150) else 0L
        val blocks = if (high <= 0x7fffffffL) (high shl 32) or b.u32(4) else -1L
        val freeHigh = if (incompat and 0x80L != 0L) b.u32(0x158) else 0L
        val free = if (freeHigh <= 0x7fffffffL) (freeHigh shl 32) or b.u32(12) else -1L
        val inodes = b.u32(0)
        val freeInodes = b.u32(16)
        val groupBlocks = b.u32(32)
        val groupInodes = b.u32(40)
        val revision = b.u32(76)
        val inodeSize = if (revision == 0L) 128 else b.u16(88)
        val first = b.u32(20)
        if (block == 0 || blocks <= 0 || first >= blocks || groupBlocks == 0L || groupInodes == 0L || inodes == 0L)
            issues.add("هندسة EXT غير صالحة أو غير مدعومة")
        if (block > 0 && blocks > available / block) issues.add("الحجم المعلن يتجاوز القسم أو الصورة")
        if (free < 0 || free > blocks || freeInodes > inodes) issues.add("عدادات المساحة أو inode غير متسقة")
        if (block > 0 && (inodeSize < 128 || inodeSize > block || inodeSize and (inodeSize - 1) != 0))
            issues.add("حجم inode غير صالح")
        if (revision > 1) issues.add("مراجعة EXT غير مدعومة")
        if (b.u16(58) and 1 == 0 || b.u16(58) and 2 != 0) issues.add("حالة النظام لا تشير إلى إغلاق سليم")
        if (incompat and 4L != 0L) issues.add("Journal recovery مطلوب حسب علم الميزات؛ لم يُنفذ")
        if (incompat and 0x10000L != 0L) issues.add("ميزة التشفير موجودة؛ لا يوجد فك تشفير")
        if (ro and 0x400L != 0L) issues.add("Metadata checksum موجود؛ لم يُتحقق منه")
        val detail = "Superblock +1024 • Block=$block B • Blocks=$blocks • Free=$free • Inodes=$inodes • FreeInodes=$freeInodes • InodeSize=$inodeSize • Blocks/Group=$groupBlocks • Inodes/Group=$groupInodes • Compat=${hex(compat)} • Incompat=${hex(incompat)} • RO=${hex(ro)} • فحص وصفي فقط؛ لا fsck"
        return report(index, offset, type, label(raw, 120, 16), block, detail, issues)
    }

    private fun f2fs(index: Int, offset: Long, available: Long, raw: ByteArray, other: ByteArray,
                     backupOnly: Boolean = false): FilesystemBootReport {
        val issues = mutableListOf<String>()
        if (backupOnly) issues.add("التوقيع موجود في النسخة الثانية فقط")
        if (raw.size < 124) return report(index, offset, "F2FS", "", 0,
            "F2FS magic detected; truncated header", issues + "رأس Superblock مقطوع")
        val b = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val sectorLog = b.u32(8)
        val sectorsLog = b.u32(12)
        val blockLog = b.u32(16)
        val segmentLog = b.u32(20)
        val block = if (blockLog in 12..16) 1 shl blockLog.toInt() else 0
        val sector = if (sectorLog in 9..16) 1 shl sectorLog.toInt() else 0
        val blocks = b.getLong(36)
        val sections = b.u32(44)
        val segments = b.u32(48)
        val regionCounts = (52..68 step 4).map { b.u32(it) }
        val addresses = (72..92 step 4).map { b.u32(it) }
        val rootInode = b.u32(96)
        if (block == 0 || sector == 0 || sectorLog + sectorsLog != blockLog ||
            segmentLog !in 1..16 || blocks <= 0 || sections == 0L || segments == 0L || rootInode < 3)
            issues.add("هندسة F2FS غير صالحة أو غير مدعومة")
        if (block > 0 && blocks > available / block) issues.add("الحجم المعلن يتجاوز القسم أو الصورة")
        if (regionCounts.any { it == 0L } || regionCounts.sum() > segments ||
            addresses[0] != addresses[1] || addresses.drop(1).zipWithNext().any { it.first >= it.second } ||
            addresses.any { it >= blocks }) issues.add("عناوين مناطق F2FS أو عداداتها غير متسقة")
        if (segmentLog in 1..16 && blocks > 0) {
            val perSegment = 1L shl segmentLog.toInt()
            if (segments > blocks / perSegment || regionCounts[4] > (blocks - addresses.last()).coerceAtLeast(0) / perSegment)
                issues.add("المناطق المعلنة تتجاوز عدد الكتل")
            for (i in 0..3) {
                if (addresses[i+2] - addresses[i+1] != regionCounts[i] * perSegment) {
                    issues.add("حدود مناطق F2FS غير متطابقة")
                    break
                }
            }
        }
        if (block != 4096) issues.add("مقارنة النسختين مدعومة فقط لتخطيط 4 KiB")
        else if (other.size < 124 || ByteBuffer.wrap(other).order(ByteOrder.LITTLE_ENDIAN).u32(0) != F2FS_MAGIC)
            issues.add("نسخة Superblock الأخرى غير متاحة أو توقيعها غير مطابق")
        else if (!raw.copyOfRange(0, 124).contentEquals(other.copyOfRange(0, 124)))
            issues.add("اختلاف بين حقول رأسي Superblock")
        if (raw.size < 1148) issues.add("جزء اسم الوحدة مقطوع")
        issues.add("فحص الرأس فقط؛ لم يُتحقق من CRC أو checkpoint أو NAT/SIT")
        val detail = "Superblock +${if (backupOnly) 5120 else 1024} • Version=${b.u16(4)}.${b.u16(6)} • Sector=$sector B • Block=$block B • Blocks=$blocks • Sections=$sections • Segments=$segments • CP=${addresses[1]} • SIT=${addresses[2]} • NAT=${addresses[3]} • SSA=${addresses[4]} • Main=${addresses[5]} • RootInode=$rootInode"
        return report(index, offset, "F2FS", if (raw.size >= 1148) label(raw, 124, 1024, true) else "", block, detail, issues)
    }

    // EXT has no BPB sector size; expose a 512-byte reporting unit only when
    // block geometry is known. F2FS actual sector geometry is in the detail.
    private fun report(index: Int, offset: Long, type: String, label: String, block: Int,
                       detail: String, issues: List<String>) = FilesystemBootReport(
        index, type, offset, label, if (block > 0) 512 else 0,
        if (block > 0) block / 512 else 0, detail,
        (issues + "لا يمثل هذا الفحص اعتماد سلامة نظام الملفات").joinToString(" • ")
    )
}
