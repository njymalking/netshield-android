package com.example

import com.example.data.forensics.*
import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.*
import java.io.ByteArrayOutputStream

class ExplorerTest {
    private fun file(path:String, date:String?=null)=ImageItem(path,4,false,"",modified=date)
    @Test fun hierarchyAndDatesStaySeparate() {
        val old=file("ZIP/A/f.pdf","2024-02-01")
        val new=file("ZIP/B/f.pdf","2025-01-01")
        val idx=ImageIndex(listOf(old,new,file("ZIP/A/p.jpeg")),emptyList(),emptyList())
        assertEquals(listOf("A","B"),idx.children("ZIP").map { it.name })
        assertEquals(listOf("مستندات","صور"),idx.children("ZIP/A").map { it.kind })
        assertEquals(listOf(new,old),idx.recent())
        assertEquals(listOf("تعديل","تعديل"),idx.timeline().map { it.group })
    }
    @Test fun differentVolumesCannotLeakWindowsResults() {
        val win=file("NTFS @1/Windows/System32/winevt/Logs/System.evtx")
        val android=file("ext @2/Android/data/sample/System.evtx")
        val unknown=file("NTFS @3/System.evtx")
        val files=listOf(win,android,unknown)
        val traces=files.map { Trace("أحداث Windows",it.path,"") }
        assertEquals(listOf(traces.first()),scopedIndex(files,traces,emptyList()).traces)
        assertTrue(scopedIndex(emptyList(),traces,emptyList()).traces.isEmpty())
    }
    @Test fun gapsExcludeReservedAndUnknownSectors() {
        val p=PartitionEntry("MBR",1,"0x07","NTFS","",10,20,5120,10240)
        val r=DiskImageAnalysisReport(51200,512,"MBR",true,null,listOf(p),emptyList(),emptyList(),0,emptyList())
        assertEquals(listOf(1L..9L,30L..99L),partitionGaps(r))
        assertTrue(partitionGaps(r.copy(totalSizeBytes=8192)).isEmpty())
        assertTrue(partitionGaps(r.copy(partitions=listOf(p,p))).isEmpty())
        assertTrue(partitionGaps(r.copy(partitions=emptyList())).isEmpty())
        val g=GptHeaderReport(92,1,99,5,94,"",true,true)
        val gpt=r.copy(detectedScheme="GPT",gptHeader=g)
        assertEquals(listOf(5L..9L,30L..94L),partitionGaps(gpt))
        assertTrue(partitionGaps(gpt.copy(gptHeader=g.copy(headerCrcValid=false))).isEmpty())
    }
    @Test fun fullReferencesOnly() {
        val h="A1".repeat(32)
        assertEquals(setOf(h.lowercase()),referenceHashes("$h  entry\n$h".byteInputStream()))
        assertTrue(runCatching { referenceHashes(h.drop(1).byteInputStream()) }.isFailure)
    }
    @Test fun emailIsHeaderOnly() {
        val msg="From: demo@example.invalid\nDate: Tue, 2 Jan 2024 00:00:00 +0300\nSubject: A\n B\n\nprivate body"
        val row=parseMail("ZIP/a.eml",msg.toByteArray()).single()
        assertEquals("2024-01-01T21:00:00Z",row.utc)
        assertTrue("A B" in row.detail && "private" !in row.detail)
        assertTrue(parseMail("mail.eml","random".toByteArray()).isEmpty())
    }
    @Test fun installLogAndShortcutsRequireContent() {
        val log=">>>  [Device Install - USBSTOR\\DISK\\XYZ]\r\n>>>  Section start 2025/01/01 12:00"
        assertEquals("سجل USB",windowsTraces("Windows/inf/setupapi.dev.log",log.toByteArray()).single().group)
        val lnk=byteArrayOf(76,0,0,0,1,20,2,0,0,0,0,0,-64,0,0,0,0,0,0,70).copyOf(76)
        assertTrue(windowsTraces("x/Recent/a.lnk",ByteArray(76)).isEmpty())
        assertEquals("المستندات الأخيرة",windowsTraces("x/Recent/a.lnk",lnk).single().group)
        assertEquals("Jump Lists",windowsTraces("x.customDestinations-ms",lnk).single().group)
    }
    @Test fun evtxRejectsTruncatedAndInconsistentLengths() {
        val buf=ByteBuffer.allocate(8192).order(ByteOrder.LITTLE_ENDIAN)
        buf.put("ElfFile\u0000".toByteArray())
        buf.position(4096)
        buf.put("ElfChnk\u0000".toByteArray())
        buf.putInt(4096+48,544)
        buf.position(4608)
        buf.putInt(0x2a2a).putInt(32).putLong(11).putLong(133485408000000000L).putInt(0).putInt(32)
        assertEquals("2024-01-01T00:00:00Z",windowsTraces("a.evtx",buf.array()).single().utc)
        buf.putInt(4636,28)
        assertTrue(windowsTraces("a.evtx",buf.array()).isEmpty())
        assertTrue(windowsTraces("a.evtx",buf.array().copyOf(4200)).isEmpty())
    }
    @Test fun zipInspectionPreservesOriginalReportAndLimits() {
        val out=ByteArrayOutputStream()
        ZipOutputStream(out).use { z ->
            for (name in listOf("one.eml","two.bin")) {
                z.putNextEntry(ZipEntry(name)); z.write("demo".toByteArray()); z.closeEntry()
            }
        }
        val bytes=out.toByteArray()
        val callbacks=mutableListOf<String>()
        val report=ZipEvidenceInspector.inspectSelected(bytes.inputStream(),{it.endsWith(".eml")}) { p,b ->
            callbacks.add(p); assertEquals("demo",String(requireNotNull(b)))
        }
        assertEquals(ZipEvidenceInspector.inspectStream(bytes.inputStream()),report)
        assertEquals(listOf("one.eml"),callbacks)
        val partial=ZipEvidenceInspector.inspectBounded(bytes.inputStream(),2,3,9,{true}) { _,_->fail() }
        assertFalse(partial.scanComplete)
        assertTrue(partial.entries.isEmpty())
    }
}
