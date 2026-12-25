package com.example

import com.example.data.forensics.*
import org.junit.Test
import org.junit.Assert.*
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.io.RandomAccessFile

class F2fsCheckpointInspectorTest {
    @get:Rule val folder=TemporaryFolder()
    private fun fixture(): java.io.File {
        val file=folder.newFile()
        RandomAccessFile(file,"rw").use { f ->
            f.setLength(8192L*4096)
            val raw=ByteArray(3072)
            val b=ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
            b.putInt(0,0xf2f52010.toInt()); b.putInt(8,9); b.putInt(12,3); b.putInt(16,12); b.putInt(20,9)
            b.putLong(36,8192); b.putInt(48,15)
            listOf(2,2,2,1,8).forEachIndexed { i,v -> b.putInt(52+i*4,v) }
            b.putInt(72,512); listOf(512,1536,2560,3584,4096).forEachIndexed { i,v -> b.putInt(76+i*4,v) }
            b.putInt(96,3); b.putInt(100,1); b.putInt(104,2)
            f.seek(1024); f.write(raw); f.seek(5120); f.write(raw)
            for(index in 1..2) {
                val cp=ByteArray(4096); val h=ByteBuffer.wrap(cp).order(ByteOrder.LITTLE_ENDIAN)
                h.putLong(0,index.toLong()); h.putLong(8,3000); h.putLong(16,10)
                h.putInt(32,4); h.putInt(132,1); h.putInt(136,4); h.putInt(140,1)
                h.putInt(144,3); h.putInt(148,1); h.putInt(152,4)
                h.putInt(156,64); h.putInt(160,64); h.putInt(164,4092)
                cp[192]=0x80.toByte(); cp[256]=0x80.toByte()
                h.putInt(4092,F2fsCheckpointInspector.checkpointCrc(cp,4092).toInt())
                val start=512L+(index-1)*512
                f.seek(start*4096); f.write(cp); f.seek((start+3)*4096); f.write(cp)
            }
            val nat=ByteArray(4096); val n=ByteBuffer.wrap(nat).order(ByteOrder.LITTLE_ENDIAN)
            n.putInt(28,3); n.putInt(32,4096)
            n.putInt(37,4); n.putInt(41,3000) // invalid main area address
            f.seek(3072L*4096); f.write(nat)
            val sit=ByteArray(4096); val bSit=ByteBuffer.wrap(sit).order(ByteOrder.LITTLE_ENDIAN)
            bSit.putShort(0,1); sit[2]=0x80.toByte()
            bSit.putShort(74,2) // mismatched count
            f.seek(2048L*4096); f.write(sit)
            val node=ByteArray(4096); val nd=ByteBuffer.wrap(node).order(ByteOrder.LITTLE_ENDIAN)
            nd.putShort(0,0x4000); nd.putInt(12,2); nd.putLong(16,4096)
            nd.putInt(4072,3); nd.putInt(4076,3)
            f.seek(4096L*4096); f.write(node)
        }
        return file
    }
    @Test fun selectsNewestValidEndpointPairAndFallsBack() {
        val file=fixture()
        withImageFile(file) { source ->
            val before=ImageFingerprint.sha256(source)
            val result=F2fsCheckpointInspector.inspect(source)
            assertEquals(true,result.copiesAgree); assertEquals(2,result.selectedPack)
            assertEquals("2",result.packs.last().version)
            assertEquals(4096L,result.primary!!.main)
            val tables=requireNotNull(result.tables)
            assertEquals("BASE_TABLE_SAMPLE",tables.status)
            assertEquals(3640,tables.natEntriesScanned)
            assertEquals(2,tables.nonzeroNatEntries)
            assertEquals(1,tables.invalidNatEntries)
            assertEquals(1,tables.sitCountMismatches)
            val node=tables.nodes.single()
            assertEquals(3L,node.nid); assertTrue(node.footerMatches)
            assertEquals(true,node.sitBit); assertEquals(0x4000,node.mode)
            assertEquals(4096L,node.size)
            assertEquals(before,ImageFingerprint.sha256(source))
        }
        RandomAccessFile(file,"rw").use { f -> f.seek(1027L*4096+200); f.write(1) }
        withImageFile(file) { source ->
            val result=F2fsCheckpointInspector.inspect(source)
            assertEquals(1,result.selectedPack)
            assertEquals("UNAVAILABLE_OR_INVALID",result.packs.last().status)
        }
    }
    @Test fun compactJournalOverridesBaseAndRejectsCorruptJournal() {
        val file=fixture()
        RandomAccessFile(file,"rw").use { f ->
            val cp=ByteArray(4096)
            f.seek(1024L*4096); f.readFully(cp)
            val h=ByteBuffer.wrap(cp).order(ByteOrder.LITTLE_ENDIAN)
            h.putInt(132,4)
            h.putInt(4092,F2fsCheckpointInspector.checkpointCrc(cp,4092).toInt())
            f.seek(1024L*4096); f.write(cp); f.seek(1027L*4096); f.write(cp)
            val journal=ByteArray(4096); val j=ByteBuffer.wrap(journal).order(ByteOrder.LITTLE_ENDIAN)
            j.putShort(0,2)
            j.putInt(2,3); journal[6]=7; j.putInt(7,3); j.putInt(11,4097)
            j.putInt(15,4) // journal invalidates stale base NAT entry
            j.putShort(507,1); j.putInt(509,0); j.putShort(513,1); journal[515]=0x40
            f.seek(1025L*4096); f.write(journal)
            val node=ByteArray(4096); val n=ByteBuffer.wrap(node).order(ByteOrder.LITTLE_ENDIAN)
            n.putShort(0,0x4000); n.putInt(12,2); n.putLong(16,4096)
            n.putInt(4072,3); n.putInt(4076,3)
            f.seek(4097L*4096); f.write(node)
        }
        withImageFile(file) {
            val before=ImageFingerprint.sha256(it)
            val table=requireNotNull(F2fsCheckpointInspector.inspect(it).tables)
            assertEquals("CHECKPOINT_JOURNAL_SAMPLE",table.status)
            assertEquals("COMPACT",table.journalFormat)
            assertEquals(2,table.natJournalEntries); assertEquals(1,table.sitJournalEntries)
            assertEquals(0,table.invalidNatEntries)
            val node=table.nodes.single()
            assertEquals(4097L,node.block); assertEquals(7,node.version)
            assertEquals("JOURNAL",node.natSource); assertEquals("JOURNAL",node.sitSource)
            assertEquals(true,node.sitBit); assertTrue(node.footerMatches)
            assertEquals(before,ImageFingerprint.sha256(it))
        }
        RandomAccessFile(file,"rw").use { f -> f.seek(1025L*4096); f.write(39) }
        withImageFile(file) {
            val table=requireNotNull(F2fsCheckpointInspector.inspect(it).tables)
            assertEquals("BASE_TABLE_SAMPLE",table.status)
            assertEquals("UNAVAILABLE",table.journalFormat)
            assertEquals(4096L,table.nodes.single().block)
        }
    }
    @Test fun normalSummaryAndDuplicateJournalRejection() {
        val cp=ByteArray(4096); val h=ByteBuffer.wrap(cp).order(ByteOrder.LITTLE_ENDIAN)
        h.putInt(132,1); h.putInt(136,8); h.putInt(140,1)
        val hot=ByteArray(4096); val cold=ByteArray(4096)
        val n=ByteBuffer.wrap(hot).order(ByteOrder.LITTLE_ENDIAN)
        n.putShort(3584,1); n.putInt(3586,3); n.putInt(3591,3); n.putInt(3595,4096)
        val result=F2fsSummaryJournal.read(cp,100,8) { if(it==1L) hot else cold }
        assertEquals("NORMAL",result.format); assertEquals(4096L,result.nat.getValue(3).block)
        n.putShort(3584,2); n.putInt(3599,3)
        assertTrue(runCatching { F2fsSummaryJournal.read(cp,100,8) { if(it==1L) hot else cold } }.isFailure)
    }
    @Test fun rejectsDisagreementAndHonorsCaptureBounds() {
        val file=fixture()
        RandomAccessFile(file,"rw").use { f -> f.seek(5120+108L); f.write(1) }
        withImageFile(file) {
            val r=F2fsCheckpointInspector.inspect(it)
            assertEquals(false,r.copiesAgree); assertNull(r.selectedPack)
            assertTrue(r.packs.isEmpty())
            val short=F2fsCheckpointInspector.inspect(it,0,8192)
            assertNull(short.selectedPack)
            assertTrue(runCatching { F2fsCheckpointInspector.inspect(it,cancelled={true}) }.exceptionOrNull() is java.util.concurrent.CancellationException)
        }
    }
    @Test fun realF2fsImageWhenFormatterAvailable() {
        val tool=listOf("/usr/sbin/mkfs.f2fs","/sbin/mkfs.f2fs","/usr/bin/mkfs.f2fs").map { java.io.File(it) }.firstOrNull { it.canExecute() }
        if(System.getenv("CI")=="true") assertNotNull("CI must install f2fs-tools",tool)
        org.junit.Assume.assumeTrue("Local f2fs-tools formatter is not installed",tool!=null)
        val image=folder.newFile()
        RandomAccessFile(image,"rw").use { it.setLength(128L*1024*1024) }
        val process=ProcessBuilder(requireNotNull(tool).absolutePath,"-f",image.absolutePath).redirectErrorStream(true).start()
        val log=process.inputStream.bufferedReader().readText()
        assertEquals(log,0,process.waitFor())
        withImageFile(image) { source ->
            val before=ImageFingerprint.sha256(source)
            val result=F2fsCheckpointInspector.inspect(source)
            assertNotNull(result.warnings.joinToString(),result.primary)
            assertEquals(true,result.copiesAgree)
            assertNotNull("No usable checkpoint: "+result.packs,result.selectedPack)
            val tables=requireNotNull(result.tables)
            assertEquals(tables.warning,"CHECKPOINT_JOURNAL_SAMPLE",tables.status)
            val root=tables.nodes.single { it.nid==result.primary!!.rootInode }
            assertTrue(root.footerMatches)
            assertEquals(true,root.sitBit)
            assertEquals(0x4000,requireNotNull(root.mode) and 0xf000)
            assertEquals(before,ImageFingerprint.sha256(source))
        }
    }
    @Test fun crcMatchesIndependentStandardVector() {
        // IEEE CRC32 with initial all-ones and no final XOR.
        assertEquals(0x340bc6d9L,F2fsCheckpointInspector.crc("123456789".toByteArray(),seed=0xffffffffL))
    }
}
