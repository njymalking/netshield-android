package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

enum class ScanType(val labelAr: String) {
    REACHABILITY("فحص الاتصال"),
    PORT_SCAN("فحص المنافذ"),
    HTTP_HEADERS("ترويسات HTTP"),
    BANNER("بانر الخدمات"),
    SSL_TLS("شهادة SSL/TLS"),
    DNS_LOOKUP("تحليل DNS")
}

enum class RiskLevel(val labelAr: String) {
    SAFE("آمن"),
    INFO("معلوماتي"),
    WARNING("تحذير"),
    HIGH("خطر مرتفع")
}

@Entity(tableName = "scan_records")
data class ScanRecord(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val type: String,
    val target: String,
    val summary: String,
    val details: String,
    val riskLevel: String,
    val latencyMs: Long = -1L,
    val timestamp: Long = System.currentTimeMillis()
)
