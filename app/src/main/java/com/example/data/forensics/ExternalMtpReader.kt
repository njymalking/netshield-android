package com.example.data.forensics

import android.mtp.MtpDevice
import android.mtp.MtpConstants
import java.io.File
import java.io.InputStream

/** Read-only MTP object adapter. Caller owns the already authorized MTP session. */
object ExternalMtpReader {
    data class Entry(val handle: Int, val storageId: Int, val name: String, val bytes: Long, val directory: Boolean)
    fun list(device: MtpDevice, storageId: Int, parent: Int): List<Entry> =
        requireNotNull(device.getObjectHandles(storageId, 0, parent)) { "MTP listing failed" }.map { handle ->
            val info = requireNotNull(device.getObjectInfo(handle)) { "MTP object metadata unavailable" }
            Entry(handle, info.storageId, info.name, info.compressedSizeLong, info.format == MtpConstants.FORMAT_ASSOCIATION)
        }

    fun copy(device: MtpDevice, entry: Entry, context: ExternalAcquisitionPolicy.Context,
             destination: File, cancelled: () -> Boolean = { false }, progress: (Long) -> Unit = {}): ExternalLogicalCopy.Result {
        require(!entry.directory && entry.bytes > 0 && context.expectedBytes == entry.bytes)
        val decision = ExternalAcquisitionPolicy.evaluate(ExternalAcquisitionPolicy.Operation.MTP_READ, context)
        require(decision.allowed) { decision.reason }
        val current = requireNotNull(device.getObjectInfo(entry.handle))
        require(current.storageId == entry.storageId && current.name == entry.name && current.compressedSizeLong == entry.bytes) {
            "MTP object metadata changed"
        }
        val stream = object : InputStream() {
            private var offset = 0L
            override fun read(): Int {
                val one = ByteArray(1)
                return if (read(one, 0, 1) < 0) -1 else one[0].toInt() and 255
            }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (len == 0) return 0
                if (offset >= entry.bytes) return -1
                val count = minOf(len.toLong(), entry.bytes - offset, 65536L).toInt()
                val buffer = ByteArray(count)
                val n = device.getPartialObject64(entry.handle, offset, count.toLong(), buffer)
                check(n in 1L..count.toLong()) { "MTP partial read failed" }
                buffer.copyInto(b, off, 0, n.toInt())
                offset += n
                return n.toInt()
            }
        }
        val result = stream.use { ExternalLogicalCopy.copy(context, it, destination, cancelled, progress) }
        try {
            check(!cancelled()) { "Acquisition cancelled or source disconnected" }
            val after = requireNotNull(device.getObjectInfo(entry.handle)) { "Source metadata unavailable after copy" }
            check(after.storageId == current.storageId && after.name == current.name &&
                after.compressedSizeLong == current.compressedSizeLong &&
                after.dateModified == current.dateModified && after.format == current.format) {
                "Source metadata changed during acquisition"
            }
            return result
        } catch (e: Throwable) {
            if (!destination.delete()) e.addSuppressed(IllegalStateException("Unverified destination cleanup failed"))
            throw e
        }
    }
}
