package com.example

import com.example.data.forensics.ExternalAcquisitionPolicy as Policy
import org.junit.Assert.*
import org.junit.Test

class ExternalAcquisitionPolicyTest {
    private val valid = Policy.Context("LAB-001", "test-device", true, true, 1024, 512, true, true)
    @Test fun destructiveOperationsAlwaysDenied() {
        listOf(Policy.Operation.INSTALL_APP, Policy.Operation.UNLOCK_BOOTLOADER, Policy.Operation.ROOT,
            Policy.Operation.FLASH, Policy.Operation.WRITE_SOURCE, Policy.Operation.DELETE_SOURCE).forEach {
            assertFalse(Policy.evaluate(it, valid).allowed)
        }
    }
    @Test fun acquisitionRequiresPreflight() {
        val op = Policy.Operation.MTP_READ
        assertTrue(Policy.evaluate(op, valid).allowed)
        listOf(valid.copy(authorizationReference = ""), valid.copy(sourceIdentifier = ""),
            valid.copy(initialStateRecorded = false), valid.copy(destinationSeparate = false),
            valid.copy(existingReadAccess = false), valid.copy(sourceChangeRiskAcknowledged = false),
            valid.copy(expectedBytes = null), valid.copy(expectedBytes = -1),
            valid.copy(availableBytes = 511)).forEach { assertFalse(Policy.evaluate(op, it).allowed) }
    }
}
