package com.example
import com.example.data.forensics.AdbUsbProtocol
import java.nio.ByteBuffer
import java.nio.ByteOrder
import org.junit.Assert.*
import org.junit.Test

class AdbUsbProtocolTest {
    private class Fake:AdbUsbProtocol.Wire {
        val reads=java.util.ArrayDeque<ByteArray>()
        val writes=mutableListOf<ByteArray>()
        fun packet(c:Int,a:Int,b:Int,data:ByteArray=byteArrayOf()) {
            reads.add(AdbUsbProtocol.header(AdbUsbProtocol.Packet(c,a,b,data)))
            if(data.isNotEmpty()) reads.add(data)
        }
        override fun send(raw:ByteArray) { writes.add(raw.copyOf()) }
        override fun read(size:Int):ByteArray=reads.removeFirst().also { require(it.size==size) }
        fun auth() {
            packet(AdbUsbProtocol.AUTH,1,0,ByteArray(20))
            packet(AdbUsbProtocol.CNXN,0x01000000,4096,"device::features=shell_v2;\u0000".toByteArray())
        }
    }
    private fun frame(id:Int,data:ByteArray)=ByteBuffer.allocate(5+data.size).order(ByteOrder.LITTLE_ENDIAN)
        .put(id.toByte()).putInt(data.size).put(data).array()
    @Test fun readsFragmentedShellOutputAndChecksExit() {
        val w=Fake(); w.auth()
        val adb=AdbUsbProtocol(w){false}
        adb.connect({ByteArray(256)})
        w.packet(AdbUsbProtocol.OKAY,42,1)
        val data=frame(1,"abc".toByteArray())+frame(3,byteArrayOf(0))
        w.packet(AdbUsbProtocol.WRTE,42,1,data.copyOfRange(0,2))
        w.packet(AdbUsbProtocol.WRTE,42,1,data.copyOfRange(2,data.size))
        w.packet(AdbUsbProtocol.CLSE,42,1)
        assertEquals("abc",adb.small("test",3))
        assertTrue(w.reads.isEmpty())
    }
    @Test fun refusesNewAuthorizationAndFailedExit() {
        val w=Fake()
        w.packet(AdbUsbProtocol.AUTH,1,0,ByteArray(20))
        w.packet(AdbUsbProtocol.AUTH,1,0,ByteArray(20))
        assertTrue(runCatching { AdbUsbProtocol(w){false}.connect({ByteArray(256)}) }.isFailure)
        assertEquals(4,w.writes.size)
        val x=Fake(); x.auth()
        val adb=AdbUsbProtocol(x){false}; adb.connect({ByteArray(256)})
        x.packet(AdbUsbProtocol.OKAY,42,1)
        x.packet(AdbUsbProtocol.WRTE,42,1,frame(3,byteArrayOf(1)))
        assertTrue(runCatching { adb.small("test") }.isFailure)
    }
}
