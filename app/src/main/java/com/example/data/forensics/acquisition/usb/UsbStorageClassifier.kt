package com.example.data.forensics.acquisition.usb

/** Descriptor-only classifications. Candidate does not mean the medium is readable. */
enum class UsbStorageCompatibility { BOT_CANDIDATE, UAS_ONLY, OTHER_STORAGE, NOT_STORAGE }

data class UsbInterfaceDescriptor(
    val interfaceClass: Int,
    val subclass: Int,
    val protocol: Int,
    val bulkInCount: Int,
    val bulkOutCount: Int
)

object UsbStorageClassifier {
    private const val MASS_STORAGE = 8
    private const val SCSI_TRANSPARENT = 6
    private const val BOT = 0x50
    private const val UAS = 0x62

    fun classify(interfaces: List<UsbInterfaceDescriptor>): UsbStorageCompatibility {
        val storage = interfaces.filter { it.interfaceClass == MASS_STORAGE }
        return when {
            storage.any { it.subclass == SCSI_TRANSPARENT && it.protocol == BOT &&
                it.bulkInCount == 1 && it.bulkOutCount == 1 } -> UsbStorageCompatibility.BOT_CANDIDATE
            storage.isEmpty() -> UsbStorageCompatibility.NOT_STORAGE
            storage.all { it.protocol == UAS } -> UsbStorageCompatibility.UAS_ONLY
            else -> UsbStorageCompatibility.OTHER_STORAGE
        }
    }
}

data class UsbDeviceSummary(
    val deviceName: String,
    val deviceId: Int,
    val vendorId: Int,
    val productId: Int,
    val interfaceCount: Int,
    val compatibility: UsbStorageCompatibility,
    val hasPermission: Boolean
)

data class UsbInventory(
    val hostSupported: Boolean,
    val devices: List<UsbDeviceSummary> = emptyList(),
    val error: Boolean = false
)
