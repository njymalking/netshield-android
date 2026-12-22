package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface FindingDao {
    @Query("SELECT * FROM findings ORDER BY priorityScore DESC, timestamp DESC")
    fun getAllFindings(): Flow<List<FindingEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(finding: FindingEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(findings: List<FindingEntity>)

    @Query("UPDATE findings SET status = :status WHERE id = :id")
    suspend fun updateStatus(id: String, status: String)

    @Query("DELETE FROM findings WHERE id = :id")
    suspend fun deleteById(id: String)

    @Query("DELETE FROM findings")
    suspend fun clearAll()
}
