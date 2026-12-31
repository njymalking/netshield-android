package com.example.data.forensics

import java.io.InputStream
import java.io.OutputStream

object VerifiedReportIO {
    fun write(bytes: ByteArray, openOutput: () -> OutputStream, openInput: () -> InputStream) {
        require(bytes.isNotEmpty())
        openOutput().use { it.write(bytes) }
        openInput().use { input ->
            val buffer = ByteArray(65536)
            var offset = 0
            while (offset < bytes.size) {
                val n = input.read(buffer, 0, minOf(buffer.size, bytes.size - offset))
                check(n > 0) { "Truncated report" }
                for (i in 0 until n) check(buffer[i] == bytes[offset + i]) { "Report mismatch" }
                offset += n
            }
            check(input.read() == -1) { "Unexpected trailing report bytes" }
        }
    }
}
