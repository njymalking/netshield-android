package com.example.data.forensics

import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.mtp.MtpDevice
import java.io.Closeable

/** Explicitly authorized session; never requests source-side configuration changes. */
class ExternalMtpSession private constructor(private val device: MtpDevice, private val manager: UsbManager, private val source: UsbDevice) : Closeable {
    private var closed = false
    private fun connected(): Boolean {
        val current = manager.deviceList[source.deviceName] ?: return false
        return current.deviceId == source.deviceId && current.vendorId == source.vendorId &&
            current.productId == source.productId && manager.hasPermission(current)
    }
    private fun requireConnected() { check(connected()) { "USB source disconnected or permission lost" } }
    @Synchronized fun storageIds(): List<Int> {
        check(!closed)
        requireConnected()
        return requireNotNull(device.storageIds) { "MTP storage unavailable" }.toList()
    }
    @Synchronized fun list(storageId: Int, parent: Int = -1): List<ExternalMtpReader.Entry> {
        check(!closed)
        requireConnected()
        return ExternalMtpReader.list(device, storageId, parent)
    }
    @Synchronized fun copy(entry: ExternalMtpReader.Entry, context: ExternalAcquisitionPolicy.Context,
        destination: java.io.File, cancelled: () -> Boolean = { false }, progress: (Long) -> Unit = {}): ExternalLogicalCopy.Result {
        check(!closed)
        requireConnected()
        require(context.sourceIdentifier == source.deviceName) { "Source identity mismatch" }
        return ExternalMtpReader.copy(device, entry, context, destination, { cancelled() || !connected() }, progress)
    }
    @Synchronized override fun close() {
        if (!closed) { closed = true; device.close() }
    }
    companion object {
        fun open(manager: UsbManager, source: UsbDevice, context: ExternalAcquisitionPolicy.Context): ExternalMtpSession {
            val decision = ExternalAcquisitionPolicy.evaluate(ExternalAcquisitionPolicy.Operation.INVENTORY, context)
            require(decision.allowed) { decision.reason }
            require(context.existingReadAccess) { "Existing authorized read access required" }
            require(context.sourceIdentifier == source.deviceName) { "Source identity mismatch" }
            require(manager.hasPermission(source)) { "USB permission required" }
            require((0 until source.interfaceCount).any {
                val i = source.getInterface(it)
                i.interfaceClass == 6 && i.interfaceSubclass == 1 && i.interfaceProtocol == 1
            }) { "No supported MTP/PTP interface" }
            val connection = requireNotNull(manager.openDevice(source)) { "USB open failed" }
            val mtp = MtpDevice(source)
            try {
                check(mtp.open(connection)) { "MTP session open failed" }
                return ExternalMtpSession(mtp, manager, source)
            } catch (e: Throwable) {
                try { mtp.close() } finally { connection.close() }
                throw e
            }
        }
    }
}
