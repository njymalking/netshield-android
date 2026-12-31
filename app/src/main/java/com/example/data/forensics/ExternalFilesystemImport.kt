package com.example.data.forensics

import java.io.File

/** Import from an already accessible investigator-side file; does not enable ADB or elevate privileges. */
object ExternalFilesystemImport {
    fun acquire(source: File, destination: File, context: ExternalAcquisitionPolicy.Context,
                cancelled: () -> Boolean = { false }, progress: (Long) -> Unit = {}): ExternalLogicalCopy.Result {
        val decision = ExternalAcquisitionPolicy.evaluate(ExternalAcquisitionPolicy.Operation.FILESYSTEM_READ, context)
        require(decision.allowed) { decision.reason }
        require(source.isFile && source.canRead()) { "Source file unavailable" }
        require(source.canonicalFile != destination.canonicalFile) { "Source and destination must differ" }
        require(source.length() == context.expectedBytes) { "Source size mismatch" }
        val size = source.length()
        val modified = source.lastModified()
        var copied = false
        try {
        val result = source.inputStream().use {
            ExternalLogicalCopy.copy(context, it, destination, cancelled, progress,
                ExternalAcquisitionPolicy.Operation.FILESYSTEM_READ).also { copied = true }
        }
        if (source.length() != size || source.lastModified() != modified || cancelled()) {
            error("Source metadata changed or acquisition cancelled")
        }
        return result
        } catch (e: Throwable) {
            if (copied && !destination.delete()) e.addSuppressed(IllegalStateException("Destination cleanup failed"))
            throw e
        }
    }
}
