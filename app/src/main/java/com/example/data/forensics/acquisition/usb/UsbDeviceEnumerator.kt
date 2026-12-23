package com.example.data.forensics.acquisition.usb

import android.app.PendingIntent
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager

/** Enumerates public Android USB descriptors only. Never opens or claims a device. */
class UsbDeviceEnumerator(context: Context) {
    private val appContext = context.applicationContext
    private val manager = appContext.getSystemService(Context.USB_SERVICE) as? UsbManager

    fun inventory(): UsbInventory {
        val supported = appContext.packageManager.hasSystemFeature(PackageManager.FEATURE_USB_HOST)
        val usb = manager ?: return UsbInventory(supported, error = supported)
        if (!supported) return UsbInventory(false)
        return try {
            UsbInventory(true, usb.deviceList.values.map { summarize(usb, it) }
                .sortedWith(compareBy<UsbDeviceSummary> { it.deviceId }.thenBy { it.deviceName }))
        } catch (_: RuntimeException) {
            UsbInventory(true, error = true)
        }
    }

    /** Only the user-selected, currently attached candidate may receive a permission request. */
    fun requestPermission(selected: UsbDeviceSummary, callback: PendingIntent): Boolean {
        val usb = manager ?: return false
        val device = usb.deviceList[selected.deviceName] ?: return false
        val live = summarize(usb, device)
        if (live.deviceId != selected.deviceId || live.vendorId != selected.vendorId ||
            live.productId != selected.productId ||
            live.compatibility != UsbStorageCompatibility.BOT_CANDIDATE) return false
        if (!usb.hasPermission(device)) usb.requestPermission(device, callback)
        return true
    }

    private fun summarize(usb: UsbManager, device: UsbDevice): UsbDeviceSummary {
        val descriptors = (0 until device.interfaceCount).map { i ->
            val iface = device.getInterface(i)
            val endpoints = (0 until iface.endpointCount).map { iface.getEndpoint(it) }
            UsbInterfaceDescriptor(
                iface.interfaceClass, iface.interfaceSubclass, iface.interfaceProtocol,
                endpoints.count { it.type == UsbConstants.USB_ENDPOINT_XFER_BULK && it.direction == UsbConstants.USB_DIR_IN },
                endpoints.count { it.type == UsbConstants.USB_ENDPOINT_XFER_BULK && it.direction == UsbConstants.USB_DIR_OUT }
            )
        }
        return UsbDeviceSummary(device.deviceName, device.deviceId, device.vendorId, device.productId,
            device.interfaceCount, UsbStorageClassifier.classify(descriptors), usb.hasPermission(device))
    }
}
