package com.example.data.forensics
import java.nio.ByteBuffer
import java.nio.ByteOrder

internal object ExtDirectoryRecords {
    fun parse(raw: ByteArray, maxInode: Long): List<ExtRootDirectoryInspector.Entry> {
        val data = ByteBuffer.wrap(raw).order(ByteOrder.LITTLE_ENDIAN)
        val entries = mutableListOf<ExtRootDirectoryInspector.Entry>()
        var pos = 0
        while (pos < raw.size) {
            require(raw.size - pos >= 8)
            val number = data.getInt(pos).toLong() and 0xffffffffL
            val length = data.getShort(pos+4).toInt() and 65535
            val n = raw[pos+6].toInt() and 255
            val type = raw[pos+7].toInt() and 255
            require(length >= 8 && length % 4 == 0 && length <= raw.size-pos && n <= length-8)
            if (number != 0L) {
                require(number <= maxInode && n > 0 && type <= 7)
                val name = raw.copyOfRange(pos+8,pos+8+n).joinToString("") {
                    val v = it.toInt() and 255
                    require(v != 0 && v != 47)
                    if (v in 32..126 && v != 92 && v != 37) v.toChar().toString() else "%%%02X".format(v)
                }
                entries.add(ExtRootDirectoryInspector.Entry(number,name,type))
            }
            pos += length
        }
        return entries
    }
}
