package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        ScanRecord::class,
        FindingEntity::class,
        CaseEntity::class,
        EvidenceEntity::class,
        CustodyEventEntity::class
    ],
    version = 3,
    exportSchema = false
)
abstract class NetShieldDatabase : RoomDatabase() {
    abstract fun scanRecordDao(): ScanRecordDao
    abstract fun findingDao(): FindingDao
    abstract fun caseDao(): CaseDao
    abstract fun evidenceDao(): EvidenceDao
    abstract fun custodyDao(): CustodyDao

    companion object {
        @Volatile
        private var INSTANCE: NetShieldDatabase? = null

        val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `forensic_cases` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `caseCode` TEXT NOT NULL,
                        `title` TEXT NOT NULL,
                        `description` TEXT NOT NULL,
                        `investigatorName` TEXT NOT NULL,
                        `authorizationRef` TEXT NOT NULL,
                        `status` TEXT NOT NULL,
                        `priority` TEXT NOT NULL,
                        `isArchived` INTEGER NOT NULL,
                        `createdAt` INTEGER NOT NULL,
                        `updatedAt` INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS `index_forensic_cases_caseCode` ON `forensic_cases` (`caseCode`)"
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `forensic_evidence` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `caseId` INTEGER NOT NULL,
                        `evidenceCode` TEXT NOT NULL,
                        `label` TEXT NOT NULL,
                        `type` TEXT NOT NULL,
                        `sourceUri` TEXT NOT NULL,
                        `fileName` TEXT NOT NULL,
                        `fileSizeBytes` INTEGER NOT NULL,
                        `sha256` TEXT NOT NULL,
                        `headerSignature` TEXT NOT NULL,
                        `collectedBy` TEXT NOT NULL,
                        `notes` TEXT NOT NULL,
                        `integrityStatus` TEXT NOT NULL,
                        `lastVerifiedAt` INTEGER,
                        `createdAt` INTEGER NOT NULL,
                        `updatedAt` INTEGER NOT NULL,
                        FOREIGN KEY(`caseId`) REFERENCES `forensic_cases`(`id`) ON UPDATE NO ACTION ON DELETE RESTRICT
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_forensic_evidence_caseId` ON `forensic_evidence` (`caseId`)"
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS `index_forensic_evidence_evidenceCode` ON `forensic_evidence` (`evidenceCode`)"
                )
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `custody_events` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `sequence` INTEGER NOT NULL,
                        `caseId` INTEGER NOT NULL,
                        `evidenceId` INTEGER,
                        `caseCode` TEXT NOT NULL,
                        `evidenceCode` TEXT NOT NULL,
                        `timestampUtc` TEXT NOT NULL,
                        `action` TEXT NOT NULL,
                        `actor` TEXT NOT NULL,
                        `fromHolder` TEXT NOT NULL,
                        `toHolder` TEXT NOT NULL,
                        `purpose` TEXT NOT NULL,
                        `notes` TEXT NOT NULL,
                        `previousHash` TEXT NOT NULL,
                        `eventHash` TEXT NOT NULL,
                        FOREIGN KEY(`caseId`) REFERENCES `forensic_cases`(`id`) ON UPDATE NO ACTION ON DELETE RESTRICT,
                        FOREIGN KEY(`evidenceId`) REFERENCES `forensic_evidence`(`id`) ON UPDATE NO ACTION ON DELETE RESTRICT
                    )
                    """.trimIndent()
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_custody_events_caseId` ON `custody_events` (`caseId`)"
                )
                db.execSQL(
                    "CREATE INDEX IF NOT EXISTS `index_custody_events_evidenceId` ON `custody_events` (`evidenceId`)"
                )
                db.execSQL(
                    "CREATE UNIQUE INDEX IF NOT EXISTS `index_custody_events_sequence` ON `custody_events` (`sequence`)"
                )
            }
        }

        fun getInstance(context: Context): NetShieldDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    NetShieldDatabase::class.java,
                    "netshield_local.db"
                )
                    .addMigrations(MIGRATION_2_3)
                    .fallbackToDestructiveMigration(dropAllTables = true)
                    .build()
                    .also { INSTANCE = it }
            }
        }
    }
}
