package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface CaseDao {
    @Query(
        """
        SELECT c.*,
               (SELECT COUNT(*) FROM forensic_evidence e WHERE e.caseId = c.id) AS evidenceCount,
               (SELECT COUNT(*) FROM custody_events k WHERE k.caseId = c.id) AS custodyCount
        FROM forensic_cases c
        ORDER BY c.isArchived ASC, c.updatedAt DESC
        """
    )
    fun observeCasesWithCounts(): Flow<List<CaseWithCounts>>

    @Query(
        """
        SELECT c.*,
               (SELECT COUNT(*) FROM forensic_evidence e WHERE e.caseId = c.id) AS evidenceCount,
               (SELECT COUNT(*) FROM custody_events k WHERE k.caseId = c.id) AS custodyCount
        FROM forensic_cases c
        WHERE (c.isArchived = :archived)
          AND (:status = '' OR c.status = :status)
          AND (
              :query = ''
              OR c.caseCode LIKE '%' || :query || '%'
              OR c.title LIKE '%' || :query || '%'
              OR c.investigatorName LIKE '%' || :query || '%'
              OR c.authorizationRef LIKE '%' || :query || '%'
          )
        ORDER BY c.updatedAt DESC
        """
    )
    fun searchCases(
        query: String,
        status: String = "",
        archived: Boolean = false
    ): Flow<List<CaseWithCounts>>

    @Query("SELECT * FROM forensic_cases ORDER BY updatedAt DESC")
    fun observeAllCases(): Flow<List<CaseEntity>>

    @Query("SELECT * FROM forensic_cases WHERE id = :id LIMIT 1")
    suspend fun getCaseById(id: Long): CaseEntity?

    @Query("SELECT * FROM forensic_cases WHERE UPPER(caseCode) = UPPER(:code) LIMIT 1")
    suspend fun getCaseByCode(code: String): CaseEntity?

    @Query("SELECT COUNT(*) FROM forensic_evidence WHERE caseId = :caseId")
    suspend fun countEvidenceForCase(caseId: Long): Int

    @Query("SELECT COUNT(*) FROM custody_events WHERE caseId = :caseId")
    suspend fun countCustodyForCase(caseId: Long): Int

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insert(entity: CaseEntity): Long

    @Update
    suspend fun update(entity: CaseEntity): Int

    @Query("UPDATE forensic_cases SET status = :status, updatedAt = :updatedAt WHERE id = :id")
    suspend fun updateStatus(id: Long, status: String, updatedAt: Long): Int

    @Query("UPDATE forensic_cases SET isArchived = :archived, updatedAt = :updatedAt WHERE id = :id")
    suspend fun setArchived(id: Long, archived: Boolean, updatedAt: Long): Int

    @Query("DELETE FROM forensic_cases WHERE id = :id")
    suspend fun deleteById(id: Long): Int
}
