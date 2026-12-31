package com.example.data.forensics

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CancellationException

/** Single-channel, bounded USB ADB. No network transport or general public shell API. */
internal class AdbUsbProtocol(private val wire: Wire, private val cancelled: ()->Boolean) {
    interface Wire {
        fun send(raw: ByteArray)
        fun read(size: Int): ByteArray
    }
    data class Packet(val command: Int,val a: Int,val b: Int,val data: ByteArray)
    companion object {
        const val CNXN=0x4e584e43
        const val AUTH=0x48545541
        const val OPEN=0x4e45504f
        const val OKAY=0x59414b4f
        const val WRTE=0x45545257
        const val CLSE=0x45534c43
        private const val VERSION=0x01000000
        private const val MAX=4096
        private fun checksum(data: ByteArray)=data.sumOf { it.toInt() and 255 }
        fun header(p: Packet): ByteArray=ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(p.command).putInt(p.a).putInt(p.b).putInt(p.data.size)
            .putInt(checksum(p.data)).putInt(p.command.inv()).array()
    }
    private var connected=false
    private var nextId=0
    private fun active() { if(cancelled()) throw CancellationException("ADB cancelled") }
    private fun send(c:Int,a:Int,b:Int,data:ByteArray=byteArrayOf()) {
        active(); require(data.size<=MAX)
        wire.send(header(Packet(c,a,b,data)))
        if(data.isNotEmpty()) wire.send(data)
    }
    private fun receive(): Packet {
        active()
        val h=ByteBuffer.wrap(wire.read(24)).order(ByteOrder.LITTLE_ENDIAN)
        val c=h.int; val a=h.int; val b=h.int; val n=h.int; val sum=h.int
        require(h.int==c.inv() && n in 0..MAX) { "Invalid ADB header" }
        val data=if(n==0) byteArrayOf() else wire.read(n)
        require(data.size==n && checksum(data)==sum) { "ADB payload checksum mismatch" }
        return Packet(c,a,b,data)
    }
    // ADB protocol.txt: never echo a peer close. A late empty control
    // frame cannot authenticate a session or acknowledge a new channel.
    private var lateControls=0
    private fun receiveFor(local:Int=0):Packet {
        while(true) {
            val p=receive()
            val control=p.command==CLSE || (p.command==OKAY && p.a!=0)
            val obsolete=p.b>0 && (local==0 || p.b<local)
            if(!control || !obsolete || p.data.isNotEmpty()) return p
            require(++lateControls<=4) { "ADB: تكررت ردود قنوات مغلقة. أعد توصيل جهاز الاختبار" }
        }
    }

    private fun Packet.summary():String {
        val type=when(command) {
            AUTH -> "AUTH"
            CNXN -> "CNXN"
            OKAY -> "OKAY"
            CLSE -> "CLSE"
            WRTE -> "WRTE"
            else -> "UNKNOWN"
        }
        return "[$type a=$a b=$b bytes=${data.size}]"
    }

    fun connect(sign:(ByteArray)->ByteArray, enrollmentPublicKey: ByteArray?=null) {
        check(!connected)
        send(CNXN,VERSION,MAX,"host::features=shell_v2;\u0000".toByteArray())
        val first=receiveFor()
        require(first.command==AUTH && first.a==1 && first.b==0 && first.data.size==20) {
            "ADB: لم يصل تحدي مصادقة صالح. أوقف الاتصال ${first.summary()}"
        }
        val signature=sign(first.data)
        require(signature.size==256)
        send(AUTH,2,0,signature)
        var reply=receiveFor()
        if(reply.command==AUTH) {
            require(reply.a==1 && reply.b==0 && reply.data.size==20 && enrollmentPublicKey!=null) {
                "ADB key is not preauthorized; prepare the lab device separately"
            }
            send(AUTH,3,0,enrollmentPublicKey)
            reply=receiveFor()
        }
        require(reply.command==CNXN && reply.a>=VERSION && reply.b>=MAX) { "ADB: فشل تأكيد المصادقة ${reply.summary()}" }
        val banner=reply.data.toString(Charsets.UTF_8).trimEnd('\u0000')
        require(banner.startsWith("device::") && banner.substringAfter("features=","").split(',', ';').contains("shell_v2")) {
            "Only Android device with shell_v2 is supported"
        }
        connected=true
    }
    /** Internal only. Caller supplies one fixed, scope-checked command. */
    fun readCommand(command:String,limit:Long,accept:(ByteArray,Int)->Unit): Long {
        check(connected)
        require(limit in 1L..512L*1024*1024+1)
        val service=("shell,v2,raw:"+command+"\u0000").toByteArray()
        require(service.size<=MAX)
        val local=++nextId
        send(OPEN,local,0,service)
        val ready=receiveFor(local)
        require(ready.command!=CLSE || ready.b!=local) {
            "ADB: أغلق الجهاز القناة عند فتح الخدمة ${ready.summary()}"
        }
        require(ready.command==OKAY && ready.a!=0 && ready.b==local && ready.data.isEmpty()) {
            "ADB: رد فتح الخدمة غير متوقع [local=$local] ${ready.summary()}"
        }
        val remote=ready.a
        var buffer=byteArrayOf(); var pos=0; var ended=false
        val stream=object: InputStream() {
            override fun read():Int {
                val one=ByteArray(1)
                return if(read(one,0,1)<0) -1 else one[0].toInt() and 255
            }
            override fun read(out:ByteArray,off:Int,len:Int):Int {
                if(len==0) return 0
                if(ended) return -1
                if(pos==buffer.size) {
                    val p=receiveFor(local)
                    require(p.a==remote && p.b==local) { "ADB channel identity mismatch" }
                    if(p.command==CLSE) {
                        require(p.data.isEmpty())
                        ended=true; return -1
                    }
                    require(p.command==WRTE && p.data.isNotEmpty()) { "Unexpected ADB stream packet" }
                    buffer=p.data; pos=0
                    send(OKAY,local,remote)
                }
                val n=minOf(len,buffer.size-pos)
                buffer.copyInto(out,off,pos,pos+n); pos+=n
                return n
            }
        }
        fun exact(n:Int):ByteArray {
            val raw=ByteArray(n); var at=0
            while(at<n) {
                val got=stream.read(raw,at,n-at)
                require(got>0) { "Truncated shell frame" }; at+=got
            }
            return raw
        }
        var count=0L; var exit=false
        while(!exit) {
            val id=stream.read()
            require(id>=0) { "Missing shell exit status" }
            val n=ByteBuffer.wrap(exact(4)).order(ByteOrder.LITTLE_ENDIAN).int
            require(n in 0..256*1024)
            when(id) {
                1 -> {
                    require(n.toLong()<=limit-count) { "Remote output exceeds bound" }
                    val raw=exact(n); accept(raw,n); count+=n
                }
                2 -> { require(n==0) { "Remote command reported stderr" } }
                3 -> { require(n==1 && exact(1)[0]==0.toByte()) { "Remote command failed" }; exit=true }
                else -> error("Unsupported shell frame")
            }
        }
        require(stream.read()==-1) { "Unexpected output after exit" }
        return count
    }
    fun small(command:String,limit:Long=4096):String {
        val out=ByteArrayOutputStream()
        readCommand(command,limit) { raw,n -> out.write(raw,0,n) }
        return out.toString("UTF-8").trim()
    }
}
