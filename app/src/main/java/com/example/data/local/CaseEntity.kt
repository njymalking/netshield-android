package com.example.data.local

import androidx.room.Embedded
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

enum class CaseStatus(val labelAr: String) {
    OPEN("مفتوحة"),
    ACTIVE("قيد التحقيق"),
    ON_HOLD("معلقة"),
    CLOSED("مغلقة");

    companion object {
        fun fromStored(value: String): CaseStatus =
            entries.firstOrNull { it.name == value } ?: OPEN
    }
}

enum class CasePriority(val labelAr: String) {
    LOW("منخفضة"),
    MEDIUM("متوسطة"),
    HIGH("عالية"),
    CRITICAL("حرجة");

    companion object {
        fun fromStored(value: String): CasePriority =
            entries.firstOrNull { it.name == value } ?: MEDIUM
    }
}

@Entity(
    tableName = "forensic_cases",
    indices = [Index(value = ["caseCode"], unique = true)]
)
data class CaseEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val caseCode: String,
    val title: String,
    val description: String = "",
    val investigatorName: String,
    val authorizationRef: String = "",
    val status: String = CaseStatus.OPEN.name,
    val priority: String = CasePriority.MEDIUM.name,
    val isArchived: Boolean = false,
    val createdAt: Long = System.currentTimeMillis(),
    val updatedAt: Long = System.currentTimeMillis()
)

data class CaseWithCounts(
    @Embedded val forensicCase: CaseEntity,
    val evidenceCount: Int,
    val custodyCount: Int
)
