package com.example.data.forensics

import android.hardware.usb.UsbManager

/** Passive enumeration only. Does not open, claim, detach or send commands to a USB device. */
object ExternalUsbInventory {
    data class InterfaceInfo(val id: Int, val type: Int, val subclass: Int, val protocol: Int)
    data class Candidate(val deviceName: String, val vendorId: Int, val productId: Int,
        val permissionGranted: Boolean, val interfaces: List<InterfaceInfo>, val deviceId: Int? = null) {
        val possibleMtp: Boolean get() = interfaces.any { it.type == 6 && it.subclass == 1 && it.protocol == 1 }
        val possibleAdb: Boolean get() = interfaces.any { it.type == 255 && it.subclass == 66 && it.protocol == 1 }
        val massStorage: Boolean get() = interfaces.any { it.type == 8 }
    }
    fun scan(manager: UsbManager): List<Candidate> = manager.deviceList.values.map { device ->
        Candidate(device.deviceName, device.vendorId, device.productId, manager.hasPermission(device),
            (0 until device.interfaceCount).map { index ->
                val intf = device.getInterface(index)
                InterfaceInfo(intf.id, intf.interfaceClass, intf.interfaceSubclass, intf.interfaceProtocol)
            }, device.deviceId)
    }.sortedBy { it.deviceName }
}
