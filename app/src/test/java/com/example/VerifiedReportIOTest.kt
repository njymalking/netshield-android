package com.example
import com.example.data.forensics.VerifiedReportIO
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream

class VerifiedReportIOTest {
    @Test fun exactReadbackOnly() {
        val bytes = "تقرير".toByteArray()
        val out = ByteArrayOutputStream()
        VerifiedReportIO.write(bytes, { out }, { out.toByteArray().inputStream() })
        for (bad in listOf(bytes.copyOf(1), bytes + byteArrayOf(0), ByteArray(bytes.size))) {
            assertTrue(runCatching { VerifiedReportIO.write(bytes, { ByteArrayOutputStream() }, { bad.inputStream() }) }.isFailure)
        }
    }
}
