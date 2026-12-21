package com.example.forensics.core.image

import java.nio.charset.Charset

/** A directory-entry observation. Offsets always refer to the original image. */
data class Fat32DirectoryEntry(
    val name: String,
    val attributes: Int,
    val firstCluster: Long,
    val sizeBytes: Long,
    val entryOffsetBytes: Long,
    val isDirectory: Boolean
)

data class Fat32DirectoryReport(
    val volumeOffsetBytes: Long,
    val rootCluster: Long,
    val clustersVisited: Int,
    val entries: List<Fat32DirectoryEntry>,
    val warnings: List<String>,
    val truncatedByLimit: Boolean
)

/** Bounded, read-only FAT32 root-directory listing. It does not recurse or extract files. */
object Fat32DirectoryAnalyzer {
    const val DEFAULT_MAX_CLUSTERS = 256
    const val DEFAULT_MAX_ENTRIES = 4096
    private const val EOC_MIN = 0x0ffffff8L
    private const val BAD_CLUSTER = 0x0ffffff7L
    private const val RESERVED_MIN = 0x0ffffff0L
    private val dosCharset: Charset = Charset.forName("IBM437")

    fun analyze(
        source: RandomAccessEvidence,
        volumeOffsetBytes: Long,
        partitionLengthBytes: Long,
        maxClusters: Int = DEFAULT_MAX_CLUSTERS,
        maxEntries: Int = DEFAULT_MAX_ENTRIES
    ): Fat32DirectoryReport {
        require(maxClusters in 1..4096) { "Cluster limit must be between 1 and 4096" }
        require(maxEntries in 1..65536) { "Entry limit must be between 1 and 65536" }
        val boot = FileSystemBootSectorAnalyzer.analyze(source, volumeOffsetBytes, partitionLengthBytes)
        require(boot.filesystem == "FAT32") { "Only FAT32 root-directory analysis is supported" }
        val meta = boot.fat32 ?: error("FAT32 metadata is unavailable")
        val bps = boot.bytesPerSector.toLong()
        val spc = boot.sectorsPerCluster.toLong()
        val clusterBytes = Math.multiplyExact(bps, spc)
        require(clusterBytes <= 1024L * 1024L) { "Cluster size exceeds the safe analysis limit" }
        val fatStart = Math.addExact(volumeOffsetBytes, Math.multiplyExact(meta.reservedSectors.toLong(), bps))
        val fatBytes = Math.multiplyExact(meta.sectorsPerFat, bps)
        val dataStartSector = Math.addExact(meta.reservedSectors.toLong(), Math.multiplyExact(meta.fatCount.toLong(), meta.sectorsPerFat))
        val dataClusters = (boot.totalSectors - dataStartSector) / spc
        require(dataClusters > 0 && meta.rootDirectoryCluster >= 2 && meta.rootDirectoryCluster - 2 < dataClusters) {
            "FAT32 root cluster is outside the data region"
        }
        val maxCluster = dataClusters + 1
        val visited = HashSet<Long>()
        val entries = mutableListOf<Fat32DirectoryEntry>()
        val warnings = mutableListOf<String>()
        var cluster = meta.rootDirectoryCluster
        var truncated = false

        while (true) {
            if (cluster in visited) {
                warnings += "Cluster-chain cycle detected at cluster $cluster."
                break
            }
            if (visited.size >= maxClusters) {
                truncated = true
                warnings += "Cluster traversal stopped at the configured limit ($maxClusters)."
                break
            }
            visited.add(cluster)
            if (cluster < 2 || cluster > maxCluster) {
                warnings += "Cluster-chain reference $cluster is outside the valid data-cluster range."
                break
            }
            val relativeSector = Math.addExact(dataStartSector, Math.multiplyExact(cluster - 2, spc))
            val relativeOffset = Math.multiplyExact(relativeSector, bps)
            require(relativeOffset <= boot.volumeSizeBytes && clusterBytes <= boot.volumeSizeBytes - relativeOffset) {
                "Directory cluster extends beyond the declared volume"
            }
            val absoluteOffset = Math.addExact(volumeOffsetBytes, relativeOffset)
            val data = source.readAt(absoluteOffset, clusterBytes.toInt())
            var end = false
            var pos = 0
            while (pos + 32 <= data.size) {
                val first = u8(data, pos)
                if (first == 0x00) { end = true; break }
                val attr = u8(data, pos + 11)
                if (first != 0xe5 && attr != 0x0f && (attr and 0x08) == 0) {
                    val base = decodeName(data, pos, 8).trimEnd()
                    val ext = decodeName(data, pos + 8, 3).trimEnd()
                    val name = if (ext.isEmpty()) base else "$base.$ext"
                    if (name.isNotBlank() && name != "." && name != "..") {
                        val high = u16(data, pos + 20).toLong()
                        val low = u16(data, pos + 26).toLong()
                        val firstCluster = ((high shl 16) or low) and 0x0fffffffL
                        val size = u32(data, pos + 28)
                        entries += Fat32DirectoryEntry(name, attr, firstCluster, size,
                            Math.addExact(absoluteOffset, pos.toLong()), (attr and 0x10) != 0)
                        if (entries.size >= maxEntries) {
                            truncated = true
                            warnings += "Directory listing stopped at the configured entry limit ($maxEntries)."
                            end = true
                            break
                        }
                    }
                }
                pos += 32
            }
            if (end) break
            val fatEntryOffset = Math.multiplyExact(cluster, 4L)
            require(fatEntryOffset <= fatBytes - 4) { "FAT entry lies outside the first FAT table" }
            val nextBytes = source.readAt(Math.addExact(fatStart, fatEntryOffset), 4)
            val next = u32(nextBytes, 0) and 0x0fffffffL
            when {
                next >= EOC_MIN -> break
                next == 0L -> { warnings += "Cluster chain terminates at a free FAT entry."; break }
                next == BAD_CLUSTER -> { warnings += "Cluster chain references a bad cluster."; break }
                next >= RESERVED_MIN -> { warnings += "Cluster chain references a reserved FAT value."; break }
                next < 2 || next > maxCluster -> { warnings += "Next cluster $next is outside the valid data range."; break }
                else -> cluster = next
            }
        }
        return Fat32DirectoryReport(volumeOffsetBytes, meta.rootDirectoryCluster, visited.size, entries, warnings, truncated)
    }

    private fun decodeName(b: ByteArray, offset: Int, length: Int): String = String(b, offset, length, dosCharset)
    private fun u8(b: ByteArray, o: Int) = b[o].toInt() and 0xff
    private fun u16(b: ByteArray, o: Int) = u8(b, o) or (u8(b, o + 1) shl 8)
    private fun u32(b: ByteArray, o: Int): Long = u16(b, o).toLong() or (u16(b, o + 2).toLong() shl 16)
}
