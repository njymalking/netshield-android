package com.example.data.local

import kotlinx.coroutines.flow.Flow

class FindingsRepository(private val dao: FindingDao) {
    val allFindings: Flow<List<FindingEntity>> = dao.getAllFindings()

    suspend fun upsert(finding: FindingEntity) = dao.upsert(finding)

    suspend fun upsertAll(findings: List<FindingEntity>) = dao.upsertAll(findings)

    suspend fun updateStatus(id: String, status: String) = dao.updateStatus(id, status)

    suspend fun deleteById(id: String) = dao.deleteById(id)

    suspend fun clearAll() = dao.clearAll()
}
