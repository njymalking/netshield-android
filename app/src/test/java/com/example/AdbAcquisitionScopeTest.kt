package com.example

import com.example.data.forensics.AdbAcquisitionScope
import org.junit.Assert.*
import org.junit.Test

class AdbAcquisitionScopeTest {
    private val request = AdbAcquisitionScope.Request("LAB-001", "test-device",
        "/storage/emulated/0/Documents", "/storage/emulated/0/Documents/sample.txt", true, true, true)
    @Test fun acceptsExplicitScope() {
        assertTrue(AdbAcquisitionScope.evaluate(request).allowed)
    }
    @Test fun rejectsUnauthorizedAndOutOfScope() {
        listOf(request.copy(existingAuthorization = false), request.copy(authorizationReference = ""),
            request.copy(initialStateRecorded = false), request.copy(sourceChangeRiskAcknowledged = false),
            request.copy(requestedPath = "/storage/emulated/0/DocumentsOther/file"),
            request.copy(requestedPath = "/storage/emulated/0/Documents/../file"),
            request.copy(approvedRoot = "/data", requestedPath = "/data/file"),
            request.copy(requestedPath = "/storage/emulated/0/Documents//file")).forEach {
            assertFalse(AdbAcquisitionScope.evaluate(it).allowed)
        }
    }
}
