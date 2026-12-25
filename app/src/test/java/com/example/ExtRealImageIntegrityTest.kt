package com.example

import com.example.data.forensics.*
import org.junit.Test
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder

class ExtRealImageIntegrityTest {
    @get:Rule val folder=TemporaryFolder()
    @Test fun realExt4ChecksumsAndCorruption() {
        val tool=listOf("/usr/sbin/mke2fs","/sbin/mke2fs","/usr/bin/mke2fs").map(::File).firstOrNull { it.canExecute() }
        if (System.getenv("CI")=="true") assertNotNull("CI requires e2fsprogs",tool)
        assumeTrue(tool!=null)
        val tree=folder.newFolder()
        File(tree,"sample.txt").writeText("abc")
        val image=folder.newFile()
        RandomAccessFile(image,"rw").use { it.setLength(16L*1024*1024) }
        val process=ProcessBuilder(requireNotNull(tool).absolutePath,"-q","-t","ext4","-F","-b","1024","-I","256",
            "-O","metadata_csum,64bit,^metadata_csum_seed,^orphan_file","-d",tree.absolutePath,image.absolutePath)
            .redirectErrorStream(true).start()
        val log=process.inputStream.bufferedReader().readText()
        assertEquals(log,0,process.waitFor())
        assertEquals("VALID",ExtSuperblockInspector.inspect(image).checksum)
        withImageFile(image) {
            val hash=ImageFingerprint.sha256(it).second
            val entry=ExtRootDirectoryInspector.inspect(it,0,image.length(),true).entries.single { e -> e.path=="/sample.txt" }
            assertEquals("ALLOCATED",entry.inodeAllocation)
            assertEquals("ALLOCATED",entry.dataAllocation)
            assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",entry.sha256)
            val out=File(folder.root,"out.bin")
            ExtVerifiedExtraction.extract(it,0,image.length(),hash,entry,out)
            assertEquals("abc",out.readText())
            assertEquals(hash,ImageFingerprint.sha256(it).second)
        }
        RandomAccessFile(image,"rw").use { f ->
            f.seek(2048+12); val value=f.readUnsignedByte(); f.seek(2048+12); f.write(value xor 1)
        }
        withImageFile(image) {
            assertTrue(runCatching { ExtRootDirectoryInspector.inspect(it,0,image.length(),true) }.isFailure)
            val scan=ExtDeletedInodeInspector.inspect(it,0,image.length(),maxScan=16)
            assertEquals(16,scan.unavailable)
            assertTrue(scan.candidates.isEmpty())
        }
    }
}
