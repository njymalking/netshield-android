package com.example.data.forensics

import java.io.File
import java.io.InputStream
import java.security.MessageDigest

/** Copies an explicitly authorized logical stream to a new investigator-owned file. */
object ExternalLogicalCopy {
    data class Result(val bytes: Long, val sha256: String)
    fun copy(context: ExternalAcquisitionPolicy.Context, source: InputStream, destination: File,
             cancelled: () -> Boolean = { false }, progress: (Long) -> Unit = {}): Result {
        val decision = ExternalAcquisitionPolicy.evaluate(ExternalAcquisitionPolicy.Operation.MTP_READ, context)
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
                    if (count == 0) continue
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
            destination.inputStream().use { input ->
                val buffer = ByteArray(65536)
                while (true) {
                    check(!cancelled()) { "Cancelled" }
                    val n = input.read(buffer)
                    if (n < 0) break
                    verify.update(buffer, 0, n)
                }
            }
            val hash = digest.digest()
            check(destination.length() == total && MessageDigest.isEqual(hash, verify.digest())) { "Readback verification failed" }
            return Result(total, hash.joinToString("") { "%02x".format(it.toInt() and 255) })
        } catch (e: Throwable) {
            if (!destination.delete()) e.addSuppressed(IllegalStateException("Incomplete destination could not be removed"))
            throw e
        }
    }
}
