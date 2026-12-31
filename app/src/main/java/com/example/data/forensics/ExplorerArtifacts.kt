package com.example.data.forensics

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.media.ExifInterface
import org.json.JSONObject
import java.io.File
import java.util.ArrayDeque

internal object ExplorerArtifacts {
    private val browserNames = setOf("history","places.sqlite","cookies","cookies.sqlite","browser.db","browser2.db")
    private val windowsSuffixes = listOf(".evtx",".automaticdestinations-ms",".customdestinations-ms","/setupapi.dev.log")
    private val imageExtensions = setOf("jpg","jpeg","tiff","webp","png","heic")
    fun accepts(path: String): Boolean {
        val p = path.lowercase()
        val n = p.substringAfterLast('/')
        return n in browserNames || n == "bookmarks" || n.endsWith(".eml") || n.endsWith(".mbox") ||
            n.substringAfterLast('.') in imageExtensions || windowsSuffixes.any { p.endsWith(it) } ||
            (n.endsWith(".lnk") && "/recent/" in p)
    }

    fun parse(context: Context, path: String, bytes: ByteArray): List<Trace> {
        val name = path.substringAfterLast('/').lowercase()
        return when {
            name in browserNames -> browser(context,path,bytes)
            name == "bookmarks" -> bookmarks(path,bytes)
            name.endsWith(".eml") || name.endsWith(".mbox") -> parseMail(path,bytes)
            name.substringAfterLast('.') in imageExtensions -> {
                val exif = ExifInterface(bytes.inputStream())
                val fields = listOf("Make","Model","DateTimeOriginal","ExposureTime","FNumber","FocalLength","Orientation","Software")
                    .mapNotNull { tag ->
                        val value = exif.getAttribute(tag)?.trim()?.take(128)
                        if (value.isNullOrEmpty() || (tag=="Orientation" && value.toIntOrNull() !in 1..8)) null
                        else "$tag: $value"
                    }.toMutableList()
                val coords = FloatArray(2)
                if (exif.getLatLong(coords)) fields.add("GPS: ${coords[0]}, ${coords[1]}")
                if (fields.isEmpty()) emptyList() else listOf(Trace("EXIF",path,fields.joinToString("\n")))
            }
            else -> windowsTraces(path,bytes)
        }
    }

    private fun bookmarks(path: String, bytes: ByteArray): List<Trace> = buildList {
        require(bytes.size <= 2*1024*1024)
        val roots = JSONObject(bytes.toString(Charsets.UTF_8)).getJSONObject("roots")
        val queue = ArrayDeque<JSONObject>()
        roots.keys().forEach { roots.optJSONObject(it)?.let(queue::add) }
        var nodes = 0
        while (queue.isNotEmpty() && size < 100 && ++nodes <= 5000) {
            val item = queue.removeFirst()
            val url = item.optString("url","")
            if (item.optString("type") == "url" && url.isNotBlank()) {
                add(Trace("الإشارات المرجعية",path,item.optString("name").take(128)+"\n"+url.take(512),
                    utcText(item.optLong("date_added")/1000-11644473600000L)))
            }
            val children = item.optJSONArray("children") ?: continue
            for (i in 0 until minOf(children.length(),5000-queue.size))
                children.optJSONObject(i)?.let(queue::add)
        }
    }

    private data class Query(val table: String, val group: String, val sql: String)
    private val queries = listOf(
        Query("visits","سجل التصفح","SELECT substr(u.url,1,512),v.visit_time/1000-11644473600000 FROM visits v JOIN urls u ON u.id=v.url ORDER BY v.id DESC"),
        Query("downloads","التنزيلات","SELECT substr(target_path,1,512),start_time/1000-11644473600000 FROM downloads ORDER BY id DESC"),
        Query("cookies","ملفات الارتباط","SELECT substr(host_key,1,200)||' • '||substr(name,1,120),creation_utc/1000-11644473600000 FROM cookies ORDER BY rowid DESC"),
        Query("moz_historyvisits","سجل التصفح","SELECT substr(p.url,1,512),v.visit_date/1000 FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id ORDER BY v.id DESC"),
        Query("moz_historyvisits","التنزيلات","SELECT substr(p.url,1,512),v.visit_date/1000 FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id WHERE v.visit_type=7 ORDER BY v.id DESC"),
        Query("moz_bookmarks","الإشارات المرجعية","SELECT substr(p.url,1,512),b.dateAdded/1000 FROM moz_bookmarks b JOIN moz_places p ON p.id=b.fk WHERE b.type=1 ORDER BY b.id DESC"),
        Query("moz_cookies","ملفات الارتباط","SELECT substr(host,1,200)||' • '||substr(name,1,120),creationTime/1000 FROM moz_cookies ORDER BY id DESC"),
        Query("bookmarks","الإشارات المرجعية","SELECT substr(url,1,512),created FROM bookmarks WHERE bookmark=1"),
        Query("history","سجل التصفح","SELECT substr(url,1,512),date FROM history")
    )

    // Query a private disposable copy. Never open the evidence itself with SQLite.
    private fun browser(context: Context, path: String, bytes: ByteArray): List<Trace> {
        require(bytes.size>=100 && String(bytes,0,16,Charsets.US_ASCII)=="SQLite format 3\u0000")
        val file = File.createTempFile("ns-reader-", ".db",context.cacheDir)
        try {
            file.writeBytes(bytes)
            return SQLiteDatabase.openDatabase(file.path,null,SQLiteDatabase.OPEN_READONLY or
                SQLiteDatabase.NO_LOCALIZED_COLLATORS).use { db ->
                db.execSQL("PRAGMA trusted_schema=OFF")
                val tables = mutableSetOf<String>()
                db.rawQuery("SELECT name FROM sqlite_master WHERE type='table' AND upper(sql) LIKE 'CREATE TABLE %' LIMIT 256",null).use {
                    while (it.moveToNext()) tables.add(it.getString(0))
                }
                buildList {
                    for (q in queries) {
                        if (q.table !in tables || (q.table=="visits" && "urls" !in tables) ||
                            (q.table in setOf("moz_historyvisits","moz_bookmarks") && "moz_places" !in tables)) continue
                        db.rawQuery(q.sql+" LIMIT 100",null).use { cursor ->
                            while (cursor.moveToNext()) {
                                val detail = cursor.getString(0) ?: continue
                                add(Trace(q.group,path,detail,utcText(cursor.getLong(1))))
                            }
                        }
                    }
                }
            }
        } finally {
            SQLiteDatabase.deleteDatabase(file)
        }
    }
}
