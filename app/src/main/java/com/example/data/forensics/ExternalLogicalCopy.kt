package com.example.data.forensics

import java.io.File
import java.io.InputStream
import java.security.MessageDigest

/** Copies an explicitly authorized logical stream to a new investigator-owned file. */
object ExternalLogicalCopy {
    data class Result(val bytes: Long, val sha256: String)
    fun copy(context: ExternalAcquisitionPolicy.Context, source: InputStream, destination: File,
             cancelled: () -> Boolean = { false }, progress: (Long) -> Unit = {},
             operation: ExternalAcquisitionPolicy.Operation = ExternalAcquisitionPolicy.Operation.MTP_READ): Result {
        require(operation in setOf(ExternalAcquisitionPolicy.Operation.MTP_READ, ExternalAcquisitionPolicy.Operation.ADB_READ, ExternalAcquisitionPolicy.Operation.FILESYSTEM_READ))
        val decision = ExternalAcquisitionPolicy.evaluate(operation, context)
        require(decision.allowed) { decision.reason }
        val expected = requireNotNull(context.expectedBytes)
        require(destination.parentFile?.isDirectory == true)
        require(destination.parentFile!!.usableSpace >= expected) { "Insufficient actual destination space" }
        require(destination.createNewFile()) { "Destination already exists" }
        try {
            val digest = MessageDigest.getInstance("SHA-256")
            var total = 0L
            destination.outputStream().use { out ->
                val buffer = ByteArray(65536)
                while (true) {
                    check(!cancelled()) { "Cancelled" }
                    val count = source.read(buffer)
                    if (count < 0) break
                    check(count > 0) { "Source returned no data" }
                    check(count.toLong() <= expected - total) { "Source exceeded declared size" }
                    out.write(buffer, 0, count)
                    digest.update(buffer, 0, count)
                    total += count
                    progress(total)
                }
                out.fd.sync()
            }
            check(!cancelled() && total == expected) { "Incomplete acquisition" }
            val verify = MessageDigest.getInstance("SHA-256")
            var verifiedBytes = 0L
            destination.inputStream().use { input ->
                val buffer = ByteArray(65536)
                while (true) {
                    check(!cancelled()) { "Cancelled" }
                    val n = input.read(buffer)
                    if (n < 0) break
                    check(n > 0) { "Destination returned no data" }
                    check(n.toLong() <= total - verifiedBytes) { "Destination exceeds acquired size" }
                    verifiedBytes += n
                    verify.update(buffer, 0, n)
                }
            }
            check(!cancelled()) { "Cancelled" }
            val hash = digest.digest()
            check(verifiedBytes == total && destination.length() == total && MessageDigest.isEqual(hash, verify.digest())) { "Readback verification failed" }
            return Result(total, hash.joinToString("") { "%02x".format(it.toInt() and 255) })
        } catch (e: Throwable) {
            if (!destination.delete()) e.addSuppressed(IllegalStateException("Incomplete destination could not be removed"))
            throw e
        }
    }
}
