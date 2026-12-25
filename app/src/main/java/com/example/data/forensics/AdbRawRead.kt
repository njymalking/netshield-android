package com.example.data.forensics

import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CancellationException
import org.json.JSONObject

/** Reads the exact approved range twice, without changing source block-device state. */
internal object AdbRawRead {
    fun acquire(root:File,serial:String,authorization:String,state:String,
                geometry:AdbReadScope.RawGeometry,requested:Long,
                recheck:()->AdbReadScope.RawGeometry,
                read:(Long,(ByteArray,Int)->Unit)->Long,
                cancelled:()->Boolean,progress:(Long,Long)->Unit):ExternalAcquisitionArchive.Record {
        val plan=AdbReadScope.plan(geometry,requested)
        require(state.isNotBlank() && state.length<=4096 && authorization.length in 1..512)
        require(root.isDirectory || root.mkdirs())
        val policy=ExternalAcquisitionPolicy.Context(authorization,serial,true,true,root.usableSpace,plan.bytes,true,true)
        require(ExternalAcquisitionPolicy.evaluate(ExternalAcquisitionPolicy.Operation.RAW_READ,policy).allowed)
        require(root.usableSpace>=plan.bytes+65536)
        fun active() { if(cancelled()) throw CancellationException("Raw acquisition cancelled") }
        active(); require(recheck()==geometry)
        val started=Instant.now().toString()
        val id=UUID.randomUUID().toString(); val dir=File(root,id); check(dir.mkdir())
        try {
            val target=File(dir,"evidence.bin")
            check(target.createNewFile())
            fun pass(out:FileOutputStream?,base:Long):String {
                val md=MessageDigest.getInstance("SHA-256")
                var count=0L
                val returned=read(plan.bytes) { raw,n ->
                    active()
                    require(n in 1..raw.size && n.toLong()<=plan.bytes-count) { "Raw read length mismatch" }
                    md.update(raw,0,n); out?.write(raw,0,n); count+=n
                    progress(base+count,plan.bytes*2)
                }
                require(returned==plan.bytes && count==plan.bytes) { "Incomplete raw read" }
                return md.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
            }
            val first=FileOutputStream(target).use { out -> pass(out,0).also { out.fd.sync() } }
            active(); require(recheck()==geometry)
            val second=pass(null,plan.bytes)
            require(first==second && recheck()==geometry) { "Raw source changed between reads" }
            active()
            File(dir,"acquisition.json").writeText(JSONObject()
                .put("schema","netshield-adb-raw/v1").put("method","ADB_USB_RAW_CONDITIONAL")
                .put("source",serial).put("originalName",if(plan.full) "userdata.img" else "userdata-prefix.img")
                .put("authorizationReference",authorization).put("initialState",state)
                .put("partitionAlias",AdbReadScope.RAW_ALIAS).put("canonicalPath",geometry.canonicalPath)
                .put("captureScope",if(plan.full) "FULL_PARTITION" else "PREFIX")
                .put("sourceCapacityBytes",geometry.bytes).put("startLba",0)
                .put("sectorBytes",geometry.sectorBytes).put("capturedBlocks",plan.bytes/geometry.sectorBytes)
                .put("sourceReportedReadOnly",true).put("sourceSha256First",first).put("sourceSha256Second",second)
                .put("bytes",plan.bytes).put("sha256",first).put("startedAtUtc",started).put("endedAtUtc",Instant.now().toString())
                .put("limitation","Already authorized lab partition only; reported read-only is not hardware write protection; two matching reads are not an atomic snapshot; data may remain encrypted; not a whole-phone image").toString(2))
            return ExternalAcquisitionArchive.verify(root,id,cancelled)
        } catch(e:Throwable) {
            if(!dir.deleteRecursively()) e.addSuppressed(IllegalStateException("Raw acquisition cleanup failed"))
            throw e
        }
    }
}
