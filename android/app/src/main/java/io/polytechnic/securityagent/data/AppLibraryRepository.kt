package io.polytechnic.securityagent.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import io.polytechnic.securityagent.model.AndroidCompatibilityClass
import io.polytechnic.securityagent.model.AuditLogEntry
import io.polytechnic.securityagent.model.InstalledAppRecord
import java.time.Instant

class AppLibraryRepository(context: Context) :
    SQLiteOpenHelper(context, "security_agent_android.db", null, 1) {

    override fun onCreate(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS installed_apps (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                full_name TEXT NOT NULL,
                source_url TEXT NOT NULL,
                version TEXT NOT NULL,
                install_method TEXT NOT NULL,
                isolated_path TEXT NOT NULL,
                classification TEXT NOT NULL,
                license TEXT NOT NULL,
                language TEXT NOT NULL,
                entrypoint TEXT NOT NULL,
                status TEXT NOT NULL,
                installed_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """.trimIndent()
        )
    }

    override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit

    fun upsertInstalledApp(record: InstalledAppRecord) {
        val cv = ContentValues().apply {
            put("id", record.id)
            put("name", record.name)
            put("full_name", record.fullName)
            put("source_url", record.sourceUrl)
            put("version", record.version)
            put("install_method", record.installMethod)
            put("isolated_path", record.isolatedPath)
            put("classification", record.classification.id)
            put("license", record.license)
            put("language", record.language)
            put("entrypoint", record.entrypoint)
            put("status", record.status)
            put("installed_at", record.installedAt)
            put("updated_at", record.updatedAt)
        }
        writableDatabase.insertWithOnConflict("installed_apps", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
    }

    fun listInstalledApps(): List<InstalledAppRecord> {
        val out = mutableListOf<InstalledAppRecord>()
        readableDatabase.rawQuery(
            "SELECT * FROM installed_apps ORDER BY updated_at DESC",
            emptyArray()
        ).use { cursor ->
            while (cursor.moveToNext()) {
                val classId = cursor.getString(cursor.getColumnIndexOrThrow("classification"))
                val cls = AndroidCompatibilityClass.entries.find { it.id == classId }
                    ?: AndroidCompatibilityClass.UNSUPPORTED
                out.add(
                    InstalledAppRecord(
                        id = cursor.getString(cursor.getColumnIndexOrThrow("id")),
                        name = cursor.getString(cursor.getColumnIndexOrThrow("name")),
                        fullName = cursor.getString(cursor.getColumnIndexOrThrow("full_name")),
                        sourceUrl = cursor.getString(cursor.getColumnIndexOrThrow("source_url")),
                        version = cursor.getString(cursor.getColumnIndexOrThrow("version")),
                        installMethod = cursor.getString(cursor.getColumnIndexOrThrow("install_method")),
                        isolatedPath = cursor.getString(cursor.getColumnIndexOrThrow("isolated_path")),
                        classification = cls,
                        license = cursor.getString(cursor.getColumnIndexOrThrow("license")),
                        language = cursor.getString(cursor.getColumnIndexOrThrow("language")),
                        entrypoint = cursor.getString(cursor.getColumnIndexOrThrow("entrypoint")),
                        status = cursor.getString(cursor.getColumnIndexOrThrow("status")),
                        installedAt = cursor.getString(cursor.getColumnIndexOrThrow("installed_at")),
                        updatedAt = cursor.getString(cursor.getColumnIndexOrThrow("updated_at"))
                    )
                )
            }
        }
        return out
    }

    fun removeInstalledApp(id: String) {
        writableDatabase.delete("installed_apps", "id = ?", arrayOf(id))
    }

    fun logAudit(action: String, resource: String, details: String) {
        val cv = ContentValues().apply {
            put("action", action)
            put("resource", resource)
            put("details", details)
            put("created_at", Instant.now().toString())
        }
        writableDatabase.insert("audit_logs", null, cv)
    }

    fun listAuditLogs(limit: Int = 50): List<AuditLogEntry> {
        val out = mutableListOf<AuditLogEntry>()
        readableDatabase.rawQuery(
            "SELECT id, action, resource, details, created_at FROM audit_logs ORDER BY id DESC LIMIT ?",
            arrayOf(limit.toString())
        ).use { cursor ->
            while (cursor.moveToNext()) {
                out.add(
                    AuditLogEntry(
                        id = cursor.getLong(0),
                        action = cursor.getString(1),
                        resource = cursor.getString(2),
                        details = cursor.getString(3),
                        createdAt = cursor.getString(4)
                    )
                )
            }
        }
        return out
    }
}
