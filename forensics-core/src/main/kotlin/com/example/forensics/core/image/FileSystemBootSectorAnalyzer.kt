package com.example.forensics.core.image

import java.nio.charset.StandardCharsets

/** Read-only metadata extracted from a filesystem boot sector. No filesystem is mounted. */
data class FileSystemBootSectorReport(
    val filesystem: String,
    val volumeOffsetBytes: Long,
    val bytesPerSector: Int,
    val sectorsPerCluster: Int,
    val totalSectors: Long,
    val volumeSizeBytes: Long,
    val warnings: List<String>,
    val fat32: Fat32BootMetadata? = null,
    val ntfs: NtfsBootMetadata? = null
)

data class Fat32BootMetadata(
    val reservedSectors: Int,
    val fatCount: Int,
    val sectorsPerFat: Long,
    val rootDirectoryCluster: Long,
    val volumeLabel: String,
    val filesystemLabel: String
)

data class NtfsBootMetadata(
    val volumeSerialNumber: String,
    val mftCluster: Long,
    val mftMirrorCluster: Long,
    val fileRecordSizeBytes: Int,
    val indexBufferSizeBytes: Int,
    val mftRecordOffsetBytes: Long?
)

object FileSystemBootSectorAnalyzer {
    private const val BOOT_SECTOR_SIZE = 512

    /** offsetBytes must point to the start of a filesystem volume within the image. */
    fun analyze(source: RandomAccessEvidence, offsetBytes: Long, partitionLengthBytes: Long): FileSystemBootSectorReport {
        require(offsetBytes >= 0) { "Volume offset cannot be negative" }
        require(partitionLengthBytes >= BOOT_SECTOR_SIZE) { "Volume is too small for a boot sector" }
        require(offsetBytes <= source.sizeBytes && partitionLengthBytes <= source.sizeBytes - offsetBytes) {
            "Volume range is outside the evidence image"
        }
        val b = source.readAt(offsetBytes, BOOT_SECTOR_SIZE)
        require(b.size == BOOT_SECTOR_SIZE) { "Boot sector is truncated" }
        require(u8(b, 510) == 0x55 && u8(b, 511) == 0xaa) { "Filesystem boot-sector signature 0x55AA is missing" }

        val bytesPerSector = u16(b, 11).toInt()
        val sectorsPerCluster = u8(b, 13)
        require(bytesPerSector in setOf(512, 1024, 2048, 4096)) { "Unsupported bytes-per-sector value" }
        require(sectorsPerCluster > 0 && sectorsPerCluster and (sectorsPerCluster - 1) == 0) {
            "Sectors-per-cluster must be a positive power of two"
        }
        val oem = String(b, 3, 8, StandardCharsets.US_ASCII)
        val clusterBytes = Math.multiplyExact(bytesPerSector.toLong(), sectorsPerCluster.toLong())
        val warnings = mutableListOf<String>()

        if (oem == "NTFS    ") {
            val totalSectors = u64(b, 40)
            val mftLcn = u64(b, 48)
            val mirrorLcn = u64(b, 56)
            val fileRecordCode = b[64].toInt()
            val indexBufferCode = b[68].toInt()
            require(totalSectors > 0 && totalSectors <= Long.MAX_VALUE / bytesPerSector) { "Invalid NTFS volume size" }
            val volumeBytes = totalSectors * bytesPerSector
            require(volumeBytes <= partitionLengthBytes) { "NTFS volume geometry exceeds the supplied partition range" }
            val fileRecordSize = decodeNtfsRecordSize(fileRecordCode, clusterBytes)
            val indexBufferSize = decodeNtfsRecordSize(indexBufferCode, clusterBytes)
            val mftOffset = if (mftLcn <= Long.MAX_VALUE / clusterBytes) {
                Math.multiplyExact(mftLcn, clusterBytes).let { relative ->
                    if (relative <= volumeBytes && fileRecordSize.toLong() <= volumeBytes - relative) offsetBytes + relative else null
                }
            } else null
            if (mftOffset == null) warnings += "MFT first-record location is outside the declared NTFS volume."
            else {
                val marker = source.readAt(mftOffset, 4)
                if (String(marker, StandardCharsets.US_ASCII) != "FILE") warnings += "Expected FILE signature was not found at the calculated MFT location."
            }
            return FileSystemBootSectorReport(
                "NTFS", offsetBytes, bytesPerSector, sectorsPerCluster, totalSectors, volumeBytes, warnings,
                ntfs = NtfsBootMetadata(hexU64(b, 72), mftLcn, mirrorLcn, fileRecordSize, indexBufferSize, mftOffset)
            )
        }

        val fsType = String(b, 82, 8, StandardCharsets.US_ASCII).trim()
        val fat32Marker = fsType.startsWith("FAT32")
        val rootCluster = u32(b, 44)
        val fatSize = u32(b, 36)
        val reserved = u16(b, 14).toInt()
        val fatCount = u8(b, 16)
        val totalSectors = if (u16(b, 19) != 0L) u16(b, 19).toLong() else u32(b, 32)
        require(fat32Marker && fatSize > 0 && fatCount in 1..4 && reserved > 0 && rootCluster >= 2) {
            "Boot sector is not a supported FAT32 volume"
        }
        require(totalSectors > 0 && totalSectors <= Long.MAX_VALUE / bytesPerSector) { "Invalid FAT32 volume size" }
        val volumeBytes = totalSectors * bytesPerSector
        require(volumeBytes <= partitionLengthBytes) { "FAT32 volume geometry exceeds the supplied partition range" }
        val firstDataSector = reserved.toLong() + fatCount.toLong() * fatSize
        require(firstDataSector < totalSectors) { "FAT32 data region starts beyond the volume boundary" }
        val dataClusters = (totalSectors - firstDataSector) / sectorsPerCluster
        if (rootCluster - 2 >= dataClusters) warnings += "FAT32 root-directory cluster is outside the data region."
        val label = String(b, 71, 11, StandardCharsets.US_ASCII).trim()
        return FileSystemBootSectorReport(
            "FAT32", offsetBytes, bytesPerSector, sectorsPerCluster, totalSectors, volumeBytes, warnings,
            fat32 = Fat32BootMetadata(reserved, fatCount, fatSize, rootCluster, label, fsType)
        )
    }

    private fun decodeNtfsRecordSize(code: Int, clusterBytes: Long): Int {
        val size = if (code > 0) Math.multiplyExact(code.toLong(), clusterBytes) else {
            val power = -code
            require(power in 9..20) { "Unsupported NTFS record-size encoding" }
            1L shl power
        }
        require(size in 512L..(16L * 1024 * 1024)) { "NTFS record size is outside supported bounds" }
        return size.toInt()
    }

    private fun u8(b: ByteArray, o: Int) = b[o].toInt() and 0xff
    private fun u16(b: ByteArray, o: Int) = u8(b, o).toLong() or (u8(b, o + 1).toLong() shl 8)
    private fun u32(b: ByteArray, o: Int) = (u16(b, o) or (u16(b, o + 2) shl 16))
    private fun u64(b: ByteArray, o: Int): Long {
        val low = u32(b, o); val high = u32(b, o + 4)
        require(high <= 0x7fffffffL) { "64-bit filesystem value exceeds supported signed range" }
        return (high shl 32) or low
    }
    private fun hexU64(b: ByteArray, o: Int) = "%016X".format(u64(b, o))
}
