package com.example.data.forensics.acquisition.usb

import android.content.Context
import com.example.data.forensics.acquisition.PrivateSessionPaths
import android.os.StatFs
import com.example.data.forensics.acquisition.AcquisitionDestination
import com.example.data.forensics.acquisition.AcquisitionManager
import com.example.data.forensics.acquisition.AcquisitionProgress
import com.example.data.forensics.acquisition.AcquisitionSession
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONObject

internal data class UsbLabResult(val verified: Boolean, val message: String)

/** Experimental foreground-only imaging to a new app-private internal file.
 * No automatic export, device modification, root, or acquisition of phone storage.
 */
internal object UsbImagingLab {
    const val MAX_BYTES = 8L * 1024 * 1024 * 1024
    private const val RESERVE_BYTES = 64L * 1024 * 1024
    private val running = AtomicBoolean(false)

    fun acquire(
        context: Context,
        selected: UsbDeviceSummary,
        authorizedLabMedia: Boolean,
        checkActive: () -> Unit,
        onProgress: (AcquisitionProgress) -> Unit
    ): UsbLabResult {
        require(authorizedLabMedia)
        check(running.compareAndSet(false, true)) { "Another USB acquisition is running" }
        try {
            checkActive()
            val app = context.applicationContext
            AndroidUsbReadSession.open(app, selected).use { source ->
                checkActive()
                val capacity = source.sizeBytes
                require(capacity in 1L..MAX_BYTES) { "Lab size limit: 8 GiB" }
                val root = PrivateSessionPaths.root(app.filesDir, "usb_lab_images")
                check(root.isDirectory || root.mkdirs()) { "Cannot prepare internal storage" }
                check(StatFs(root.absolutePath).availableBytes >= capacity + RESERVE_BYTES) {
                    "Insufficient internal storage"
                }
                val id = UUID.randomUUID().toString()
                val directory = File(root, id)
                check(directory.mkdir()) { "Cannot create unique acquisition directory" }
                val partial = File(directory, "image.img.part")
                val image = File(directory, "image.img")
                val destination = object : AcquisitionDestination {
                    override val identity = "internal-file:${partial.absolutePath}"
                    override fun openNewOutput(): OutputStream {
                        if (!partial.createNewFile()) throw IOException("Output already exists")
                        return object : FileOutputStream(partial) {
                            override fun close() {
                                try { fd.sync() } finally { super.close() }
                            }
                        }
                    }
                    override fun openVerificationInput(): InputStream = partial.inputStream()
                }
                val result = AcquisitionManager().acquire(AcquisitionSession(id), source, destination,
                    authorizedLabMedia, MAX_BYTES, checkActive, onProgress)
                val manifest = JSONObject()
                    .put("schema", "netshield-usb-lab/1")
                    .put("sessionId", id)
                    .put("sourceIdentity", result.sourceIdentity)
                    .put("vendorId", selected.vendorId)
                    .put("productId", selected.productId)
                    .put("logicalUnit", 0)
                    .put("blockSize", source.geometry.blockSize)
                    .put("blockCount", source.geometry.blockCount)
                    .put("expectedBytes", capacity)
                    .put("bytesWritten", result.bytesWritten)
                    .put("bytesVerified", result.bytesVerified)
                    .put("startedAtEpochMs", result.startedAtEpochMs)
                    .put("finishedAtEpochMs", result.finishedAtEpochMs)
                    .put("state", result.state.name)
                    .put("writtenSha256", result.writtenSha256 ?: JSONObject.NULL)
                    .put("verifiedSha256", result.verifiedSha256 ?: JSONObject.NULL)
                    .put("errorStage", result.error?.stage?.name ?: JSONObject.NULL)
                    .put("confirmedErrorOffset", result.error?.confirmedBytes ?: JSONObject.NULL)
                    .put("errorKind", result.error?.kind ?: JSONObject.NULL)
                    .put("labOnly", true)
                    .put("sourceWriteProtectionVerified", false)
                    .put("imageFile", if (result.completeAndVerified) image.name else partial.name)
                val manifestFile = File(directory, "manifest.json")
                val manifestTemp = File(directory, "manifest.json.part")
                manifestTemp.outputStream().use {
                    it.write(manifest.toString(2).toByteArray(Charsets.UTF_8))
                    it.fd.sync()
                }
                if (!result.completeAndVerified) {
                    if (!manifestTemp.renameTo(manifestFile)) throw IOException("Manifest finalization failed")
                    return UsbLabResult(false, "استحواذ غير مكتمل: ${result.state.name} — ${result.bytesWritten} B. الجلسة: $id")
                }
                if (!partial.renameTo(image)) throw IOException("Image finalization failed")
                if (!manifestTemp.renameTo(manifestFile)) {
                    image.renameTo(partial) // Best effort; a lone image is not a verified session.
                    throw IOException("Manifest finalization failed")
                }
                return UsbLabResult(true, "صورة مختبرية متحققة: $id/image.img\n${result.bytesWritten} B\nSHA-256: ${result.verifiedSha256}")
            }
        } finally {
            running.set(false)
        }
    }
}
