package com.example.data.local

import kotlinx.coroutines.flow.Flow

class ScanHistoryRepository(private val dao: ScanRecordDao) {
    val allRecords: Flow<List<ScanRecord>> = dao.getAllRecords()

    suspend fun save(record: ScanRecord): Long = dao.insertRecord(record)

    suspend fun deleteById(id: Long) = dao.deleteById(id)

    suspend fun clearAll() = dao.clearAll()
}
