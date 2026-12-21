package com.example.data.forensics

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.system.Os
import com.example.forensics.core.image.RandomAccessEvidence

/**
 * Read-only random access to a SAF document when its provider exposes a seekable file descriptor.
 * Cloud/virtual providers that return pipes are rejected explicitly instead of copying huge images
 * into app memory or silently falling back to a non-repeatable stream.
 */
class AndroidUriRandomAccessEvidence(
    resolver: ContentResolver,
    uri: Uri
) : RandomAccessEvidence {
    private val descriptor: ParcelFileDescriptor =
        resolver.openFileDescriptor(uri, "r") ?: error("The evidence provider did not return a readable file descriptor")

    override val sizeBytes: Long = try {
        Os.fstat(descriptor.fileDescriptor).st_size.also { size ->
            require(size >= 0L) { "The selected evidence source does not expose a stable file size" }
            if (size > 0L) {
                val probe = ByteArray(1)
                val count = Os.pread(descriptor.fileDescriptor, probe, 0, 1, 0L)
                require(count == 1) { "The selected evidence source is not seekable" }
            }
        }
    } catch (error: Exception) {
        descriptor.close()
        throw IllegalArgumentException(
            "This provider does not support random-access forensic reading. Choose a locally stored image file.",
            error
        )
    }

    override fun readAt(offset: Long, length: Int): ByteArray {
        require(offset >= 0L) { "Offset cannot be negative" }
        require(length >= 0) { "Length cannot be negative" }
        require(offset <= sizeBytes) { "Offset is outside the evidence image" }
        if (length == 0 || offset == sizeBytes) return ByteArray(0)

        val requested = minOf(length.toLong(), sizeBytes - offset).toInt()
        val buffer = ByteArray(requested)
        var completed = 0
        try {
            while (completed < requested) {
                val count = Os.pread(
                    descriptor.fileDescriptor,
                    buffer,
                    completed,
                    requested - completed,
                    offset + completed
                )
                if (count <= 0) break
                completed += count
            }
        } catch (error: Exception) {
            throw IllegalStateException(
                "The evidence source does not support positional reads; no bytes were modified.",
                error
            )
        }
        if (completed != requested) {
            throw IllegalStateException("Short read: expected $requested bytes but received $completed; evidence may have changed or the provider interrupted access")
        }
        return buffer
    }

    override fun close() {
        descriptor.close()
    }
}
