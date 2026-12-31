package com.example.data.forensics.acquisition.usb

/** A deliberate prefix is not a complete medium image, even if every copied byte verifies. */
internal enum class UsbCaptureMode(val prefixBytes: Long?) {
    PREFIX_64_MIB(64L * 1024 * 1024),
    PREFIX_256_MIB(256L * 1024 * 1024),
    PREFIX_512_MIB(512L * 1024 * 1024),
    FULL(null),
    CUSTOM_RANGE(null)
}

internal data class UsbCapturePlan(val geometry: UsbGeometry, val blocks: Long, val startLba: Long = 0L) {
    init {
        require(geometry.sizeBytes <= MAX_MEDIA_BYTES)
        require(startLba in 0 until geometry.blockCount)
        require(blocks in 1..(geometry.blockCount-startLba))
    }
    val bytes: Long get() = blocks * geometry.blockSize
    val full: Boolean get() = startLba == 0L && blocks == geometry.blockCount
    val scope: String get() = if (full) "FULL" else if (startLba == 0L) "PREFIX" else "RANGE"
    val filename: String get() = if (full) "image.img" else "range.img"
    fun requireSpace(available: Long) {
        require(available >= bytes + RESERVE_BYTES) { "Insufficient internal storage: need ${bytes + RESERVE_BYTES} B, available $available B" }
    }
    companion object {
        const val MAX_MEDIA_BYTES = 128L * 1024 * 1024 * 1024
        const val RESERVE_BYTES = 256L * 1024 * 1024
        fun range(geometry: UsbGeometry, startLba: Long, blocks: Long): UsbCapturePlan =
            UsbCapturePlan(geometry,blocks,startLba).also {
                require(!it.full && it.bytes <= 512L*1024*1024) { "Custom range must be partial and at most 512 MiB" }
            }
        fun create(geometry: UsbGeometry, mode: UsbCaptureMode): UsbCapturePlan {
            require(mode != UsbCaptureMode.CUSTOM_RANGE) { "Specify a custom range explicitly" }
            val prefix = mode.prefixBytes
            // Refuse a prefix request that would cover the entire device.
            val blocks = if (prefix == null) geometry.blockCount else {
                require(prefix < geometry.sizeBytes) { "Selected prefix is not smaller than medium; choose full mode or a smaller prefix" }
                prefix / geometry.blockSize
            }
            return UsbCapturePlan(geometry, blocks)
        }
    }
}
