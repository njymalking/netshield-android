package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface EvidenceDao {
    @Query("SELECT * FROM forensic_evidence ORDER BY updatedAt DESC")
    fun observeAll(): Flow<List<EvidenceEntity>>

    @Query("SELECT * FROM forensic_evidence WHERE caseId = :caseId ORDER BY updatedAt DESC")
    fun observeByCase(caseId: Long): Flow<List<EvidenceEntity>>

    @Query(
        """
        SELECT * FROM forensic_evidence
        WHERE (:caseId IS NULL OR caseId = :caseId)
          AND (
              :query = ''
              OR evidenceCode LIKE '%' || :query || '%'
              OR label LIKE '%' || :query || '%'
              OR fileName LIKE '%' || :query || '%'
              OR sha256 LIKE '%' || :query || '%'
              OR collectedBy LIKE '%' || :query || '%'
          )
        ORDER BY updatedAt DESC
        """
    )
    fun searchEvidence(query: String, caseId: Long? = null): Flow<List<EvidenceEntity>>

    @Query("SELECT * FROM forensic_evidence WHERE id = :id LIMIT 1")
    suspend fun getById(id: Long): EvidenceEntity?

    @Query("SELECT * FROM forensic_evidence WHERE UPPER(evidenceCode) = UPPER(:code) LIMIT 1")
    suspend fun getByCode(code: String): EvidenceEntity?

    @Query("SELECT * FROM forensic_evidence WHERE sourceUri = :source LIMIT 1")
    suspend fun getBySource(source: String): EvidenceEntity?

    @Query("SELECT COUNT(*) FROM forensic_evidence WHERE caseId = :caseId")
    suspend fun countByCase(caseId: Long): Int

    @Query("SELECT COUNT(*) FROM custody_events WHERE evidenceId = :evidenceId")
    suspend fun countCustodyForEvidence(evidenceId: Long): Int

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insert(entity: EvidenceEntity): Long

    @Update
    suspend fun update(entity: EvidenceEntity): Int

    @Query(
        """
        UPDATE forensic_evidence
        SET integrityStatus = :status,
            lastVerifiedAt = :verifiedAt,
            updatedAt = :updatedAt
        WHERE id = :id
        """
    )
    suspend fun updateIntegrity(id: Long, status: String, verifiedAt: Long, updatedAt: Long): Int

    @Query("DELETE FROM forensic_evidence WHERE id = :id")
    suspend fun deleteById(id: Long): Int
}
