package com.example.forensics.core.custody

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ChainOfCustodyLedgerTest {
    @Test fun appendsAndVerifiesHashChain() {
        val file = File.createTempFile("netshield-custody", ".ledger")
        try {
            file.writeText("")
            val first = ChainOfCustodyLedger.append(file, "CASE-1", "EV-1", "COLLECTED", "Examiner A", purpose = "Initial acquisition")
            val second = ChainOfCustodyLedger.append(file, "CASE-1", "EV-1", "TRANSFERRED", "Examiner A", "Examiner A", "Examiner B", "Lab transfer")
            assertEquals(1L, first.sequence)
            assertEquals(first.eventHash, second.previousHash)
            assertTrue(ChainOfCustodyLedger.verify(file).valid)
            assertEquals(2, ChainOfCustodyLedger.load(file).size)
        } finally { file.delete() }
    }

    @Test fun detectsModifiedLedgerRecord() {
        val file = File.createTempFile("netshield-custody", ".ledger")
        try {
            file.writeText("")
            ChainOfCustodyLedger.append(file, "CASE-1", "EV-1", "COLLECTED", "Examiner A", purpose = "Initial acquisition")
            val parts = file.readText().trim().split('\t').toMutableList()
            parts[11] = if (parts[11].startsWith("A")) "B" + parts[11].drop(1) else "A" + parts[11].drop(1)
            file.writeText(parts.joinToString("\t") + "\n")
            val result = ChainOfCustodyLedger.verify(file)
            assertFalse(result.valid)
        } finally { file.delete() }
    }

    @Test fun exportsJsonWithIntegrityFields() {
        val file = File.createTempFile("netshield-custody", ".ledger")
        try {
            file.writeText("")
            ChainOfCustodyLedger.append(file, "CASE-1", "EV-1", "COLLECTED", "Examiner A", purpose = "Initial acquisition")
            val json = ChainOfCustodyLedger.toJson(ChainOfCustodyLedger.load(file))
            assertTrue(json.contains("NetShield-Custody-Ledger"))
            assertTrue(json.contains("eventHash"))
        } finally { file.delete() }
    }
}
