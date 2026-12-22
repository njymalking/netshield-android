package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

/**
 * Append-only DAO for chain-of-custody records.
 * Update and delete operations are intentionally omitted to preserve hash-chain integrity.
 */
@Dao
interface CustodyDao {
    @Query("SELECT * FROM custody_events ORDER BY sequence DESC")
    fun observeAllDesc(): Flow<List<CustodyEventEntity>>

    @Query("SELECT * FROM custody_events WHERE caseId = :caseId ORDER BY sequence DESC")
    fun observeByCaseDesc(caseId: Long): Flow<List<CustodyEventEntity>>

    @Query("SELECT * FROM custody_events WHERE evidenceId = :evidenceId ORDER BY sequence DESC")
    fun observeByEvidenceDesc(evidenceId: Long): Flow<List<CustodyEventEntity>>

    @Query("SELECT * FROM custody_events ORDER BY sequence ASC")
    suspend fun getAllOrderedAsc(): List<CustodyEventEntity>

    @Query("SELECT * FROM custody_events WHERE caseId = :caseId ORDER BY sequence ASC")
    suspend fun getByCaseOrderedAsc(caseId: Long): List<CustodyEventEntity>

    @Query("SELECT * FROM custody_events ORDER BY sequence DESC LIMIT 1")
    suspend fun getLatestEvent(): CustodyEventEntity?

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insert(event: CustodyEventEntity): Long
}
