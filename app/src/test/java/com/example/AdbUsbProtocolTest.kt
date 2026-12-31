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

    private fun Fake.success(local:Int, value:String) {
        packet(AdbUsbProtocol.OKAY,42,local)
        packet(AdbUsbProtocol.WRTE,42,local,frame(1,value.toByteArray())+frame(3,byteArrayOf(0)))
        packet(AdbUsbProtocol.CLSE,42,local)
    }

    @Test fun preparationListingAndReadEachAuthenticate() {
        val w=Fake()
        fun session():AdbUsbProtocol {
            w.auth()
            return AdbUsbProtocol(w){false}.also { it.connect({ByteArray(256)}) }
        }
        session()
        w.packet(AdbUsbProtocol.CLSE,40,9)
        val listing=session()
        w.success(1,"dirs")
        assertEquals("dirs",listing.small("test"))
        w.packet(AdbUsbProtocol.OKAY,42,1)
        w.packet(AdbUsbProtocol.CLSE,42,1)
        w.success(2,"files")
        assertEquals("files",listing.small("test"))
        val read=session()
        w.success(1,"content")
        assertEquals("content",read.small("test"))
        assertTrue(w.reads.isEmpty())
    }

    @Test fun peerCloseDoesNotGenerateAnotherClose() {
        val w=Fake(); w.auth()
        val adb=AdbUsbProtocol(w){false}
        adb.connect({ByteArray(256)})
        w.success(1,"ok")
        assertEquals("ok",adb.small("test"))
        assertFalse(w.writes.any { it.size==24 &&
            ByteBuffer.wrap(it).order(ByteOrder.LITTLE_ENDIAN).int==AdbUsbProtocol.CLSE })
    }

    @Test fun directConnectAndMalformedChallengeNeverSign() {
        for (cmd in listOf(AdbUsbProtocol.CNXN,AdbUsbProtocol.AUTH)) {
            val w=Fake()
            w.packet(cmd,1,0,ByteArray(19))
            var signed=false
            val failure=runCatching { AdbUsbProtocol(w){false}.connect({signed=true; ByteArray(256)}) }.exceptionOrNull()
            assertTrue(failure is IllegalArgumentException)
            assertFalse(signed)
            assertEquals(2,w.writes.size)
        }
    }

    @Test fun currentChannelRejectionStopsWithoutRetry() {
        val w=Fake(); w.auth()
        val adb=AdbUsbProtocol(w){false}
        adb.connect({ByteArray(256)})
        w.packet(AdbUsbProtocol.CLSE,0,1)
        w.success(1,"not consumed")
        val failure=runCatching { adb.small("private-command") }.exceptionOrNull()
        assertTrue(failure?.message.orEmpty().contains("CLSE"))
        assertFalse(failure?.message.orEmpty().contains("private-command"))
        assertEquals(6,w.writes.size)
    }

    @Test fun lateControlBudgetIsFinite() {
        val w=Fake()
        repeat(6) { w.packet(AdbUsbProtocol.CLSE,42,1) }
        w.auth()
        val error=runCatching { AdbUsbProtocol(w){false}.connect({ByteArray(256)}) }.exceptionOrNull()
        assertTrue(error is IllegalArgumentException)
        assertEquals(2,w.writes.size)
    }

    @Test fun invalidOpenRepliesCannotAuthorizeAStream() {
        for (pair in listOf(0 to 1,42 to 2,42 to 1)) {
            val w=Fake(); w.auth()
            val adb=AdbUsbProtocol(w){false}
            adb.connect({ByteArray(256)})
            w.packet(AdbUsbProtocol.OKAY,pair.first,pair.second,
                if(pair==(42 to 1)) byteArrayOf(1) else byteArrayOf())
            w.success(1,"unreachable")
            assertTrue(runCatching { adb.small("test") }.exceptionOrNull() is IllegalArgumentException)
        }
    }
}
