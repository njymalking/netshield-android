package com.example.data.local

import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

enum class CustodyAction(val labelAr: String) {
    COLLECTED("جمع الدليل"),
    SEALED("ختم الدليل"),
    UNSEALED("فتح الختم"),
    TRANSFERRED("نقل حيازة"),
    ANALYZED("تحليل جنائي"),
    VERIFIED("التحقق من البصمة"),
    EXPORTED("تصدير نسخة"),
    STORED("إيداع في المخزن"),
    RETURNED("إرجاع");

    companion object {
        fun fromStored(value: String): CustodyAction =
            entries.firstOrNull { it.name == value } ?: COLLECTED
    }
}

@Entity(
    tableName = "custody_events",
    foreignKeys = [
        ForeignKey(
            entity = CaseEntity::class,
            parentColumns = ["id"],
            childColumns = ["caseId"],
            onDelete = ForeignKey.RESTRICT
        ),
        ForeignKey(
            entity = EvidenceEntity::class,
            parentColumns = ["id"],
            childColumns = ["evidenceId"],
            onDelete = ForeignKey.RESTRICT
        )
    ],
    indices = [
        Index(value = ["caseId"]),
        Index(value = ["evidenceId"]),
        Index(value = ["sequence"], unique = true)
    ]
)
data class CustodyEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val sequence: Long,
    val caseId: Long,
    val evidenceId: Long? = null,
    val caseCode: String,
    val evidenceCode: String = "",
    val timestampUtc: String,
    val action: String,
    val actor: String,
    val fromHolder: String = "",
    val toHolder: String = "",
    val purpose: String = "",
    val notes: String = "",
    val previousHash: String,
    val eventHash: String
)
