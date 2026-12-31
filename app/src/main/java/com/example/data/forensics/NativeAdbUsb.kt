package com.example.data.forensics

import android.hardware.usb.UsbManager
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbEndpoint
import java.io.File
import java.io.FileOutputStream
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CancellationException
import org.json.JSONObject

/** USB-only lab adapter. No root, push, installation, forwarding or source writes. */
object NativeAdbUsb {
    private const val MAX=512L*1024*1024
    private fun <T> session(manager:UsbManager,c:ExternalUsbInventory.Candidate,prepare:Boolean,
                            cancelled:()->Boolean,block:(AdbUsbProtocol,String)->T):T {
        require(c.possibleAdb)
        val device=requireNotNull(manager.deviceList[c.deviceName]) { "USB disconnected" }
        require(c.deviceId!=null && device.deviceId==c.deviceId && device.vendorId==c.vendorId && device.productId==c.productId && manager.hasPermission(device)) { "USB identity or permission changed; refresh inventory" }
        val serial=requireNotNull(device.serialNumber?.takeIf { it.isNotBlank() }) { "USB serial unavailable" }
        val iface=(0 until device.interfaceCount).map { device.getInterface(it) }.single {
            it.interfaceClass==255 && it.interfaceSubclass==66 && it.interfaceProtocol==1 && it.alternateSetting==0
        }
        fun endpoint(direction:Int):UsbEndpoint=(0 until iface.endpointCount).map { iface.getEndpoint(it) }.single {
            it.direction==direction && it.type==UsbConstants.USB_ENDPOINT_XFER_BULK
        }
        val input=endpoint(UsbConstants.USB_DIR_IN); val output=endpoint(UsbConstants.USB_DIR_OUT)
        val connection=requireNotNull(manager.openDevice(device))
        var claimed=false
        try {
            check(connection.claimInterface(iface,false)) { "ADB interface busy; no driver detach attempted" }
            claimed=true
            fun active() {
                if(cancelled()) throw CancellationException("ADB cancelled")
                val current=manager.deviceList[c.deviceName]
                require(current!=null && current.deviceId==device.deviceId && current.vendorId==device.vendorId &&
                    current.productId==device.productId && manager.hasPermission(current) && current.serialNumber==serial) { "USB identity changed" }
            }
            val wire=object:AdbUsbProtocol.Wire {
                override fun send(raw:ByteArray) {
                    active()
                    require(connection.bulkTransfer(output,raw,raw.size,5000)==raw.size) { "ADB USB write failed" }
                    if(raw.size%output.maxPacketSize==0)
                        require(connection.bulkTransfer(output,ByteArray(0),0,5000)==0) { "ADB USB packet termination failed" }
                }
                override fun read(size:Int):ByteArray {
                    val raw=ByteArray(size); var at=0; var empty=0
                    while(at<size) {
                        active()
                        val n=connection.bulkTransfer(input,raw,at,size-at,if(prepare) 15000 else 5000)
                        require(n>=0 && n<=size-at) { "ADB USB read timed out or failed" }
                        if(n==0) { require(++empty<=1) { "Empty USB transfer" }; continue }
                        at+=n
                    }
                    return raw
                }
            }
            val adb=AdbUsbProtocol(wire,cancelled)
            if(prepare) AdbLabKey.createIfMissing()
            adb.connect(AdbLabKey::sign,if(prepare) AdbLabKey.publicPacket() else null)
            active()
            return block(adb,serial)
        } finally {
            try { if(claimed) connection.releaseInterface(iface) } finally { connection.close() }
        }
    }
    fun prepareLab(manager:UsbManager,c:ExternalUsbInventory.Candidate,confirmed:Boolean,cancelled:()->Boolean) {
        require(confirmed)
        session(manager,c,true,cancelled) { _,_ -> Unit }
    }
    private fun quote(s:String)="'"+s.replace("'","'\"'\"'")+"'"
    internal fun listDirectory(manager:UsbManager,c:ExternalUsbInventory.Candidate,approvedRoot:String,path:String,
                      authorization:String,state:String,acknowledged:Boolean,existingAccess:Boolean,
                      cancelled:()->Boolean={false}):List<AdbReadScope.Entry> {
        require(authorization.isNotBlank() && state.isNotBlank() && acknowledged && existingAccess)
        require(AdbReadScope.directoryAllowed(approvedRoot,path))
        require(path.toByteArray().size+approvedRoot.toByteArray().size<=2000)
        return session(manager,c,false,cancelled) { adb,_ ->
            val prefix="set -eu; r="+quote(approvedRoot)+"; p="+quote(path)+
                "; [ \"\$(realpath \"\$r\")\" = \"\$r\" ]; [ \"\$(realpath \"\$p\")\" = \"\$p\" ]; [ -d \"\$r\" ] && [ -d \"\$p\" ]; "
            fun list(directory:Boolean):List<AdbReadScope.Entry> {
                val out=java.io.ByteArrayOutputStream()
                adb.readCommand(prefix+"find \"\$p\" -mindepth 1 -maxdepth 1 -type "+(if(directory) "d" else "f")+" -print0",256L*1024) { raw,n -> out.write(raw,0,n) }
                return AdbReadScope.parseListing(out.toByteArray(),approvedRoot,path,directory)
            }
            val entries=list(true)+list(false)
            require(entries.size<=512 && entries.map { it.path }.distinct().size==entries.size)
            entries.sortedWith(compareBy<AdbReadScope.Entry> { !it.directory }.thenBy { it.path })
        }
    }
    private fun rawGeometry(adb:AdbUsbProtocol):AdbReadScope.RawGeometry {
        val command="set -eu; p="+quote(AdbReadScope.RAW_ALIAS)+
            "; q=\$(realpath \"\$p\"); [ -b \"\$q\" ] && [ -r \"\$q\" ]; printf '%s\\n' \"\$q\"; blockdev --getsize64 \"\$q\"; blockdev --getss \"\$q\"; blockdev --getro \"\$q\""
        return AdbReadScope.geometry(adb.small(command))
    }
    internal fun probeRaw(manager:UsbManager,c:ExternalUsbInventory.Candidate,authorized:Boolean,
                          cancelled:()->Boolean={false}):AdbReadScope.RawGeometry {
        require(authorized)
        return session(manager,c,false,cancelled) { adb,_ -> rawGeometry(adb) }
    }
    internal fun captureRaw(manager:UsbManager,c:ExternalUsbInventory.Candidate,root:File,requested:Long,expectedGeometry:AdbReadScope.RawGeometry,
                   authorization:String,state:String,confirmedLab:Boolean,existingAccess:Boolean,acknowledged:Boolean,
                   cancelled:()->Boolean={false},progress:(Long,Long)->Unit={_,_->}):ExternalAcquisitionArchive.Record {
        require(confirmedLab && existingAccess && acknowledged && authorization.isNotBlank() && state.isNotBlank())
        return session(manager,c,false,cancelled) { adb,serial ->
            val geometry=rawGeometry(adb)
            require(geometry==expectedGeometry) { "Raw source geometry changed; probe and approve again" }
            AdbRawRead.acquire(root,serial,authorization,state,geometry,requested,{rawGeometry(adb)},{ size,accept ->
                val prefix="set -eu; p="+quote(AdbReadScope.RAW_ALIAS)+"; q="+quote(geometry.canonicalPath)+
                    "; [ \"\$(realpath \"\$p\")\" = \"\$q\" ]; [ -b \"\$q\" ] && [ -r \"\$q\" ]; [ \"\$(blockdev --getro \"\$q\")\" = 1 ]; head -c "
                adb.readCommand(prefix+size+" \"\$q\"",size,accept)
            },cancelled,progress)
        }
    }
    fun acquire(manager:UsbManager,c:ExternalUsbInventory.Candidate,root:File,approvedRoot:String,path:String,
                authorization:String,state:String,acknowledged:Boolean,existingAccess:Boolean,
                cancelled:()->Boolean={false},progress:(Long,Long)->Unit={_,_->}):ExternalAcquisitionArchive.Record {
        require(authorization.length in 1..512 && state.isNotBlank() && state.length<=4096)
        val request=AdbAcquisitionScope.Request(authorization,c.deviceName,approvedRoot,path,existingAccess,state.isNotBlank(),acknowledged)
        require(AdbAcquisitionScope.evaluate(request).allowed)
        require(path.toByteArray().size+approvedRoot.toByteArray().size<=2000) { "ADB path too long" }
        return session(manager,c,false,cancelled) { adb,serial ->
            val prefix="set -eu; r="+quote(approvedRoot)+"; p="+quote(path)+
                "; [ \"\$(realpath \"\$r\")\" = \"\$r\" ]; [ \"\$(realpath \"\$p\")\" = \"\$p\" ]; [ -d \"\$r\" ] && [ -f \"\$p\" ]; "
            fun stat():List<Long> {
                val fields=adb.small(prefix+"stat -c '%s %Y %i' \"\$p\"").split(Regex("\\s+"))
                require(fields.size==3 && fields.all { it.matches(Regex("[0-9]+")) })
                return fields.map { it.toLong() }
            }
            fun digest():String {
                val fields=adb.small(prefix+"sha256sum < \"\$p\"").split(Regex("\\s+"))
                require(fields.size==2 && fields[0].matches(Regex("[a-f0-9]{64}")) && fields[1]=="-")
                return fields[0]
            }
            val started=Instant.now().toString()
            val before=stat(); val size=before[0]
            require(size in 1L..MAX)
            require(root.isDirectory || root.mkdirs())
            val policy=ExternalAcquisitionPolicy.Context(authorization,serial,true,true,root.usableSpace,size,true,true)
            require(ExternalAcquisitionPolicy.evaluate(ExternalAcquisitionPolicy.Operation.ADB_READ,policy).allowed)
            require(root.usableSpace>=size+65536)
            val prehash=digest()
            val id=UUID.randomUUID().toString(); val dir=File(root,id); check(dir.mkdir())
            try {
                val target=File(dir,"evidence.bin"); check(target.createNewFile())
                val md=MessageDigest.getInstance("SHA-256")
                var written=0L
                FileOutputStream(target).use { out ->
                    adb.readCommand(prefix+"head -c "+(size+1)+" \"\$p\"",size+1) { raw,n ->
                        require(n.toLong()<=size-written) { "Source grew during read" }
                        out.write(raw,0,n); md.update(raw,0,n); written+=n; progress(written,size)
                    }
                    require(written==size); out.fd.sync()
                }
                val actual=md.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
                require(actual==prehash && stat()==before && digest()==prehash && stat()==before) { "Source changed or digest mismatch" }
                if(cancelled()) throw CancellationException()
                File(dir,"acquisition.json").writeText(JSONObject()
                    .put("schema","netshield-adb-acquisition/v1").put("method","ADB_USB_LOGICAL")
                    .put("source",serial).put("vendorId",c.vendorId).put("productId",c.productId)
                    .put("originalName",path.substringAfterLast('/')).put("canonicalPath",path).put("approvedRoot",approvedRoot)
                    .put("authorizationReference",authorization).put("initialState",state)
                    .put("remoteInode",before[2]).put("modifiedEpoch",before[1]).put("bytes",size).put("sha256",actual)
                    .put("sourceSha256Before",prehash).put("sourceSha256After",prehash)
                    .put("startedAtUtc",started).put("endedAtUtc",Instant.now().toString())
                    .put("limitation","Native USB ADB live shared-storage read; no atomic snapshot or hardware write blocker; no private or raw storage access").toString(2))
                ExternalAcquisitionArchive.verify(root,id,cancelled)
            } catch(e:Throwable) {
                if(!dir.deleteRecursively()) e.addSuppressed(IllegalStateException("ADB cleanup failed"))
                throw e
            }
        }
    }
}
