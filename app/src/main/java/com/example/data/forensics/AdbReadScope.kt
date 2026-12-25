package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction

internal object AdbReadScope {
    const val MAX_RAW=512L*1024*1024
    const val RAW_ALIAS="/dev/block/by-name/userdata"
    data class Entry(val path:String,val directory:Boolean)
    data class RawGeometry(val canonicalPath:String,val bytes:Long,val sectorBytes:Int,val readOnly:Boolean)
    data class RawPlan(val bytes:Long,val full:Boolean)
    fun directoryAllowed(root:String,path:String):Boolean =
        AdbAcquisitionScope.evaluate(AdbAcquisitionScope.Request("scope","scope",root,
            if(path==root) "$root/__scope_check__" else path,true,true,true)).allowed
    fun parseListing(raw:ByteArray,root:String,parent:String,directory:Boolean):List<Entry> {
        require(directoryAllowed(root,parent))
        if(raw.isEmpty()) return emptyList()
        require(raw.size<=256*1024 && raw.last()==0.toByte())
        val text=Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(raw)).toString()
        val paths=text.dropLast(1).split('\u0000')
        require(paths.size<=512 && paths.distinct().size==paths.size)
        return paths.map { path ->
            require(path.substringBeforeLast('/')==parent && directoryAllowed(root,path)) { "Invalid directory entry" }
            Entry(path,directory)
        }
    }
    fun geometry(raw:String):RawGeometry {
        val lines=raw.trim().lines()
        require(lines.size==4)
        val path=lines[0]
        require(path.startsWith("/dev/block/") && path.drop(11).split('/').all {
            it.matches(Regex("[A-Za-z0-9._-]{1,128}")) && it!="." && it!=".."
        }) { "Unsupported canonical block path" }
        val bytes=lines[1].toLong()
        val sector=lines[2].toInt()
        require(bytes>0 && sector in setOf(512,4096) && bytes%sector==0L)
        require(lines[3] in setOf("0","1"))
        return RawGeometry(path,bytes,sector,lines[3]=="1")
    }
    fun plan(g:RawGeometry,requested:Long):RawPlan {
        require(g.readOnly) { "Source block device is not reported read-only" }
        require(requested in 0L..MAX_RAW)
        val bytes=if(requested==0L) g.bytes else requested
        require(bytes in 1L..MAX_RAW && bytes<=g.bytes && bytes%g.sectorBytes==0L)
        return RawPlan(bytes,bytes==g.bytes)
    }
}
