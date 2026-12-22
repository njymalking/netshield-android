package com.example.data.local

import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

enum class EvidenceType(val labelAr: String) {
    DISK_IMAGE("صورة قرص"),
    MEMORY_DUMP("تفريغ ذاكرة"),
    PCAP_CAPTURE("التقاط حزم PCAP"),
    LOG_FILE("ملف سجلات"),
    MOBILE_BACKUP("نسخة جهاز"),
    DOCUMENT("مستند/تقرير"),
    OTHER("أخرى");

    companion object {
        fun fromStored(value: String): EvidenceType =
            entries.firstOrNull { it.name == value } ?: OTHER
    }
}

enum class EvidenceIntegrity(val labelAr: String) {
    VERIFIED("بصمة مطابقة"),
    UNVERIFIED("غير متحقق"),
    MISMATCH("تباين في البصمة!"),
    MISSING_SOURCE("المصدر غير متاح");

    companion object {
        fun fromStored(value: String): EvidenceIntegrity =
            entries.firstOrNull { it.name == value } ?: UNVERIFIED
    }
}

@Entity(
    tableName = "forensic_evidence",
    foreignKeys = [
        ForeignKey(
            entity = CaseEntity::class,
            parentColumns = ["id"],
            childColumns = ["caseId"],
            onDelete = ForeignKey.RESTRICT
        )
    ],
    indices = [
        Index(value = ["caseId"]),
        Index(value = ["evidenceCode"], unique = true)
    ]
)
data class EvidenceEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val caseId: Long,
    val evidenceCode: String,
    val label: String,
    val type: String = EvidenceType.DISK_IMAGE.name,
    val sourceUri: String = "",
    val fileName: String = "",
    val fileSizeBytes: Long = 0L,
    val sha256: String = "",
    val headerSignature: String = "",
    val collectedBy: String = "",
    val notes: String = "",
    val integrityStatus: String = EvidenceIntegrity.UNVERIFIED.name,
    val lastVerifiedAt: Long? = null,
    val createdAt: Long = System.currentTimeMillis(),
    val updatedAt: Long = System.currentTimeMillis()
)
