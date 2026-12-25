package com.example.data.forensics

import android.util.JsonReader
import android.util.JsonToken
import java.io.File
import java.io.InputStream
import java.io.StringReader
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.util.concurrent.CancellationException
import java.util.zip.CRC32
import java.util.zip.ZipFile
import org.json.JSONObject

/** Verifies a bounded acquisition ZIP without extracting any filesystem paths. */
object ExternalBundleVerifier {
    const val MAX_BYTES=1024L*1024*1024
    data class Result(val bytes: Long,val sha256: String,val metadataSha256: String,val method: String)
    private val hashPattern=Regex("[0-9a-f]{64}")
    private fun hash(raw: ByteArray)=MessageDigest.getInstance("SHA-256").digest(raw).hex()
    private fun ByteArray.hex()=joinToString("") { "%02x".format(it.toInt() and 255) }
    private fun decode(raw: ByteArray)=Charsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(raw)).toString()
    private fun strictJson(text: String): JSONObject {
        JsonReader(StringReader(text)).use { reader ->
            reader.isLenient=false
            fun value(depth: Int) {
                require(depth<=32) { "Metadata nesting exceeds limit" }
                when(reader.peek()) {
                    JsonToken.BEGIN_OBJECT -> {
                        reader.beginObject()
                        val names=mutableSetOf<String>()
                        while(reader.hasNext()) {
                            require(names.add(reader.nextName())) { "Duplicate metadata key" }
                            value(depth+1)
                        }
                        reader.endObject()
                    }
                    JsonToken.BEGIN_ARRAY -> {
                        reader.beginArray()
                        while(reader.hasNext()) value(depth+1)
                        reader.endArray()
                    }
                    JsonToken.STRING,JsonToken.NUMBER -> reader.nextString()
                    JsonToken.BOOLEAN -> reader.nextBoolean()
                    JsonToken.NULL -> reader.nextNull()
                    else -> error("Invalid metadata token")
                }
            }
            require(reader.peek()==JsonToken.BEGIN_OBJECT)
            value(0)
            require(reader.peek()==JsonToken.END_DOCUMENT)
        }
        return JSONObject(text)
    }
    fun verify(file: File,trustedSha256: String?=null,cancelled: ()->Boolean={false}): Result {
        require(file.isFile && file.length() in 1L..MAX_BYTES)
        require(trustedSha256==null || trustedSha256.matches(hashPattern))
        fun active() { if(cancelled()) throw CancellationException("Bundle verification cancelled") }
        active()
        return ZipFile(file).use { zip ->
            val names=setOf("evidence.bin","acquisition.json","SHA256SUMS.txt")
            val entries=zip.entries()
            val seen=mutableSetOf<String>()
            while(entries.hasMoreElements()) {
                active()
                val e=entries.nextElement()
                require(!e.isDirectory && e.name in names && seen.add(e.name)) { "Unexpected or duplicate ZIP member" }
            }
            require(seen==names) { "Missing acquisition ZIP member" }
            fun consume(name: String,limit: Long,accept: (ByteArray,Int)->Unit): Long {
                val entry=requireNotNull(zip.getEntry(name))
                require(entry.size in 1L..limit && entry.crc>=0)
                val crc=CRC32()
                var count=0L
                zip.getInputStream(entry).use { input ->
                    val buffer=ByteArray(65536)
                    while(true) {
                        active()
                        val n=input.read(buffer)
                        if(n<0) break
                        require(n>0 && n.toLong()<=entry.size-count) { "ZIP member length mismatch" }
                        crc.update(buffer,0,n); accept(buffer,n); count+=n
                    }
                }
                require(count==entry.size && crc.value==entry.crc) { "ZIP member CRC or size mismatch" }
                return count
            }
            fun small(name: String,limit: Long): ByteArray {
                val out=java.io.ByteArrayOutputStream()
                consume(name,limit) { raw,n -> out.write(raw,0,n) }
                return out.toByteArray()
            }
            val metadata=small("acquisition.json",1024L*1024)
            val manifest=decode(small("SHA256SUMS.txt",1024))
            val expected=mutableMapOf<String,String>()
            val linePattern=Regex("([0-9a-f]{64})  (evidence\\.bin|acquisition\\.json)")
            manifest.trimEnd('\n','\r').split('\n').forEach { line ->
                val match=requireNotNull(linePattern.matchEntire(line.removeSuffix("\r"))) { "Invalid manifest line" }
                require(expected.put(match.groupValues[2],match.groupValues[1])==null) { "Duplicate manifest digest" }
            }
            require(expected.keys==names-"SHA256SUMS.txt")
            val metaHash=hash(metadata)
            require(metaHash==expected["acquisition.json"]) { "Metadata digest mismatch" }
            val obj=strictJson(decode(metadata))
            val sizeValue=obj.get("bytes")
            require(sizeValue is Int || sizeValue is Long) { "Expected integer payload size" }
            val size=(sizeValue as Number).toLong()
            require(size in 1L..MAX_BYTES && zip.getEntry("evidence.bin").size==size)
            val declared=obj.get("sha256")
            require(declared is String && declared.matches(hashPattern) && declared==expected["evidence.bin"])
            val method=obj.optString("method","UNKNOWN")
            require(method.length in 1..128)
            if(method=="ADB_USB_LOGICAL") {
                require(obj.optString("sourceSha256Before")==declared && obj.optString("sourceSha256After")==declared) {
                    "ADB source digest mismatch"
                }
            }
            if(method=="ADB_USB_RAW_CONDITIONAL") {
                val sector=obj.getInt("sectorBytes")
                val capacity=obj.getLong("sourceCapacityBytes")
                require(sector in setOf(512,4096) && capacity>=size && capacity%sector==0L && size%sector==0L)
                require(obj.getLong("startLba")==0L && obj.getLong("capturedBlocks")==size/sector &&
                    obj.get("sourceReportedReadOnly")==true && obj.getString("partitionAlias")==AdbReadScope.RAW_ALIAS)
                require(obj.getString("captureScope")==if(size==capacity) "FULL_PARTITION" else "PREFIX")
                require(size<=AdbReadScope.MAX_RAW && obj.optString("sourceSha256First")==declared &&
                    obj.optString("sourceSha256Second")==declared) { "Raw acquisition scope or digest mismatch" }
            }
            val digest=MessageDigest.getInstance("SHA-256")
            require(consume("evidence.bin",size) { raw,n -> digest.update(raw,0,n) }==size)
            val actual=digest.digest().hex()
            require(actual==declared && (trustedSha256==null || actual==trustedSha256)) { "Evidence digest mismatch" }
            active()
            Result(size,actual,metaHash,method)
        }
    }
}
