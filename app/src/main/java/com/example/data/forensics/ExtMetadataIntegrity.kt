package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** CRC32C verification of supported ext4 metadata structures; not authentication. */
internal class ExtMetadataIntegrity(superblock: ByteArray) {
    private fun view(raw: ByteArray) = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
    private fun ByteBuffer.u16(at: Int) = getShort(at).toInt() and 65535
    private fun ByteBuffer.u32(at: Int) = getInt(at).toLong() and 0xffffffffL
    private val sb = view(superblock)
    val enabled = sb.u32(100) and 0x400L != 0L
    private val seed = if (sb.u32(96) and 0x2000L != 0L) sb.u32(624)
        else ExtMetadataChecksum.crc32c(superblock.copyOfRange(104,120))
    private fun le32(value: Long) = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value.toInt()).array()
    private fun crc(raw: ByteArray, initial: Long = seed, length: Int = raw.size) =
        ExtMetadataChecksum.crc32c(raw,length,initial)
    private fun inodeSeed(number: Long, generation: Long) = crc(le32(generation),crc(le32(number)))

    fun group(number: Long, raw: ByteArray): Boolean {
        if (!enabled) return true
        require(raw.size == 32 || raw.size == 64)
        val expected = view(raw).u16(30)
        val copy = raw.copyOf().apply { fill(0,30,32) }
        return (crc(copy,crc(le32(number))) and 65535L) == expected.toLong()
    }
    fun bitmap(descriptor: ByteArray, raw: ByteArray, inode: Boolean, bits: Long): Boolean {
        if (!enabled) return true
        require(bits>0 && bits%8==0L && bits/8<=raw.size)
        val d=view(descriptor)
        val low=if(inode) 26 else 24
        var expected=d.u16(low).toLong()
        var actual=crc(raw,length=(bits/8).toInt())
        if(descriptor.size==64) expected=expected or (d.u16(low+32).toLong() shl 16)
        else actual=actual and 65535L
        return actual==expected
    }
    fun inode(number: Long, raw: ByteArray): Boolean {
        if(!enabled) return true
        require(raw.size>=128)
        val i=view(raw)
        val high=raw.size>=132 && i.u16(128)>=4
        var expected=i.u16(124).toLong()
        val copy=raw.copyOf().apply { fill(0,124,126) }
        if(high) { expected=expected or (i.u16(130).toLong() shl 16); copy.fill(0,130,132) }
        val actual=crc(copy,inodeSeed(number,i.u32(100)))
        return expected == if(high) actual else actual and 65535L
    }
    fun directory(number: Long, generation: Long, raw: ByteArray): Boolean {
        if(!enabled) return true
        val d=view(raw)
        val tail=raw.size-12
        return tail>=8 && d.u32(tail)==0L && d.u16(tail+4)==12 &&
            d.u16(tail+6)==0xde00 && d.u32(tail+8)==crc(raw,inodeSeed(number,generation),tail)
    }
    fun extent(number: Long, generation: Long, raw: ByteArray): Boolean {
        if(!enabled) return true
        val d=view(raw)
        val tail=12+d.u16(4)*12
        return tail>=12 && tail<=raw.size-4 &&
            d.u32(tail)==crc(raw,inodeSeed(number,generation),tail)
    }
}
