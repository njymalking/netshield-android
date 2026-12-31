package com.example.data.forensics.acquisition.usb

import android.content.Context
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import com.example.data.forensics.acquisition.AcquisitionSource

/** Explicitly authorized, already-permitted external USB test medium only. */
internal class AndroidUsbReadSession private constructor(
    private val connection: UsbDeviceConnection,
    private val iface: UsbInterface,
    private val bot: ReadOnlyBot,
    val geometry: UsbGeometry,
    override val identity: String
) : Closeable, AcquisitionSource {
    override val sizeBytes: Long get() = geometry.sizeBytes
    private var used = false
    private var closed = false

    override fun openRead(): InputStream = openPrefix(geometry.blockCount)

    fun openPrefix(blocks: Long): InputStream = openRange(0,blocks)

    fun openRange(startLba: Long, blocks: Long): InputStream {
        require(startLba in 0 until geometry.blockCount && blocks in 1..(geometry.blockCount-startLba))
        check(!closed && !used)
        used = true
        return UsbReadStream(bot, geometry, startLba+blocks,startLba)
    }

    override fun close() {
        if (closed) return
        closed = true
        try { connection.releaseInterface(iface) } finally { connection.close() }
    }

    companion object {
        private const val TIMEOUT = 5000
        fun open(context: Context, selected: UsbDeviceSummary, allowLabDetach: Boolean = false): AndroidUsbReadSession {
            require(selected.compatibility == UsbStorageCompatibility.BOT_CANDIDATE && selected.hasPermission)
            val manager = context.getSystemService(Context.USB_SERVICE) as? UsbManager
                ?: throw IOException("USB Host unavailable")
            val device = manager.deviceList[selected.deviceName] ?: throw IOException("USB disconnected")
            if (device.deviceId != selected.deviceId || device.vendorId != selected.vendorId ||
                device.productId != selected.productId || !manager.hasPermission(device)) {
                throw IOException("USB identity or permission changed")
            }
            val candidates = (0 until device.interfaceCount).map { device.getInterface(it) }.filter {
                it.interfaceClass == 8 && it.interfaceSubclass == 6 && it.interfaceProtocol == 0x50 &&
                    it.alternateSetting == 0
            }
            val iface = candidates.singleOrNull() ?: throw IOException("Expected one BOT interface")
            val endpoints = (0 until iface.endpointCount).map { iface.getEndpoint(it) }
            fun endpoint(direction: Int): UsbEndpoint = endpoints.filter {
                it.type == UsbConstants.USB_ENDPOINT_XFER_BULK && it.direction == direction
            }.singleOrNull() ?: throw IOException("Ambiguous USB endpoints")
            val input = endpoint(UsbConstants.USB_DIR_IN)
            val output = endpoint(UsbConstants.USB_DIR_OUT)
            val conn = manager.openDevice(device) ?: throw IOException("Cannot open USB device")
            var claimed = false
            try {
                // Explicit laboratory opt-in only; never automatically detach a driver.
                if (!conn.claimInterface(iface, false)) {
                    if (!allowLabDetach) throw IOException("واجهة USB مشغولة؛ ألغِ تحميل الوسيط أو اختر الاتصال المختبري بعد التأكد من ذلك.")
                    if (!conn.claimInterface(iface, true)) throw IOException("تعذر حجز واجهة USB حتى في الوضع المختبري")
                }
                claimed = true
                val maxLun = ByteArray(1)
                // Conservative initial support: require positive confirmation of a single LUN.
                // Devices that stall GET_MAX_LUN are not supported in this first lab version.
                if (conn.controlTransfer(0xa1, 0xfe, 0, iface.id, maxLun, 1, TIMEOUT) != 1 ||
                    maxLun[0].toInt() != 0) throw IOException("Single LUN could not be confirmed")
                val bot = ReadOnlyBot(object : BotReadTransport {
                    override fun sendCommand(bytes: ByteArray): Int =
                        conn.bulkTransfer(output, bytes, bytes.size, TIMEOUT)
                    override fun receive(bytes: ByteArray): Int =
                        conn.bulkTransfer(input, bytes, bytes.size, TIMEOUT)
                })
                val geometry = bot.probe()
                return AndroidUsbReadSession(conn, iface, bot, geometry,
                    "usb-session:${device.deviceName}:${device.deviceId}:${device.vendorId}:${device.productId}:lun0")
            } catch (e: Exception) {
                try { if (claimed) conn.releaseInterface(iface) } finally { conn.close() }
                throw e
            }
        }
    }
}
