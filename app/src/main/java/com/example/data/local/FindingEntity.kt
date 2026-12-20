package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "findings")
data class FindingEntity(
    @PrimaryKey val id: String,
    val host: String,
    val port: Int? = null,
    val source: String, // http-headers | banner | port-scan | tls | nvd-cve
    val title: String,
    val cve: String? = null,
    val description: String = "",
    val remediation: String = "",
    val cvss: Double? = null,
    val cvssVector: String? = null,
    val epss: Double? = null,
    val kev: Boolean = false,
    val kevDueDate: String? = null,
    val confidence: String = "verified", // theoretical | verified
    val severity: String = "medium", // critical | high | medium | low | info
    val status: String = "open", // open | retest_passed | remediated
    val priorityScore: Double = 5.0,
    val priorityTier: String = "P4", // P1 | P2 | P3 | P4
    val evidenceCommand: String = "",
    val evidenceSha256: String = "",
    val timestamp: Long = System.currentTimeMillis()
)
