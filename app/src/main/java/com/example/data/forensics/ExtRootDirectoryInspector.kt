package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Bounded inspection of a bounded ext root directory. No mounting or recovery. */
object ExtRootDirectoryInspector {
    data class Entry(val inode: Long, val name: String, val type: Int, val path: String = name, val size: Long? = null, val sha256: String? = null, val warning: String? = null)
    data class Result(val entries: List<Entry>, val limitation: String)
    fun inspect(source: ImageReadSource, offset: Long, bytes: Long, recursive: Boolean = false): Result {
        val geometry = ExtSuperblockInspector.inspect(source, offset, bytes)
        val limit = minOf(bytes, source.length() - offset)
        fun read(at: Long, size: Int): ByteBuffer {
            require(at >= 0 && at <= limit && size.toLong() <= limit - at) { "Directory metadata outside capture" }
            source.seek(offset + at)
            return ByteBuffer.wrap(ByteArray(size).also { source.readFully(it) }).order(ByteOrder.LITTLE_ENDIAN)
        }
        fun ByteBuffer.u32(at: Int) = getInt(at).toLong() and 0xffffffffL
        fun ByteBuffer.u16(at: Int) = getShort(at).toInt() and 65535
        val sb = read(1024, 1024)
        val incompat = sb.u32(96)
        // Only filetype, extents, 64-bit, flex_bg and journal recovery flags.
        require(incompat and 0x2c6L.inv() == 0L) { "Unsupported ext incompatible features" }
        require(incompat and 2L != 0L) { "Legacy directory format unsupported" }
        require(geometry.blockSize <= 4096 && sb.u32(40) >= 2)
        val block = geometry.blockSize
        fun blockOffset(n: Long): Long {
            require(n > 0 && n < geometry.blocks && n <= Long.MAX_VALUE / block)
            return n * block
        }
        val descriptorSize = if (geometry.has64Bit) 64 else 32
        require(!geometry.has64Bit || sb.u16(254) == 64)
        val descriptorStart = if (block == 1024L) 2048L else block
        val perGroup = sb.u32(40)
        val maxInode = sb.u32(0)
        fun inode(number: Long): ByteBuffer {
            require(number in 1..maxInode)
            val group = (number-1)/perGroup
            val index = (number-1)%perGroup
            val descriptor = read(descriptorStart + group*descriptorSize, descriptorSize)
            val high = if (geometry.has64Bit) descriptor.u32(40) else 0L
            val table = blockOffset((high shl 32) or descriptor.u32(8))
            val relative = index*geometry.inodeSize
            require(table <= Long.MAX_VALUE-relative)
            return read(table+relative, geometry.inodeSize)
        }
        fun mapped(i: ByteBuffer, size: Long): List<Long> {
            require(i.u32(32) and 0x80000L != 0L)
            require(size > 0 && size <= block*128)
            return ExtExtentMap.directoryBlocks(i, ((size+block-1)/block).toInt(), geometry.blocks) { n ->
                read(blockOffset(n),block.toInt()).array()
            }
        }
        fun directory(i: ByteBuffer): List<Entry> {
            require(i.u16(0) and 0xf000 == 0x4000)
            require(i.u32(32) and 0x1000L == 0L) { "Indexed directory unsupported" }
            val size = i.u32(4)
            require(i.u32(108) == 0L && size % block == 0L)
            return mapped(i,size).flatMap { n -> ExtDirectoryRecords.parse(read(blockOffset(n),block.toInt()).array(),maxInode) }
        }
        val root = directory(inode(2))
        if (!recursive) return Result(root, "Unverified non-indexed root directory records")
        val result = mutableListOf<Entry>()
        val visited = mutableSetOf(2L)
        var budget = 16L*1024*1024
        var truncated = false
        fun visit(entries: List<Entry>, parent: String, depth: Int) {
            for (entry in entries) {
                if (entry.name == "." || entry.name == "..") continue
                if (result.size >= 512) { truncated = true; return }
                val path = parent + "/" + entry.name
                val slot = result.size
                result.add(entry.copy(path=path))
                try {
                    val i = inode(entry.inode)
                    val mode = i.u16(0) and 0xf000
                    val size = i.u32(4)
                    require(i.u32(108) == 0L)
                    result[slot] = result[slot].copy(size=size)
                    if (mode == 0x4000 && entry.type == 2) {
                        require(depth < 4 && visited.add(entry.inode)) { "Directory depth or repeated inode limit" }
                        visit(directory(i),path,depth+1)
                    } else if (mode == 0x8000 && entry.type == 1) {
                        require(size <= budget) { "Fingerprint budget exceeded" }
                        budget -= size
                        val digest = java.security.MessageDigest.getInstance("SHA-256")
                        var remaining = size
                        if (size > 0) for (n in mapped(i,size)) {
                            val raw = read(blockOffset(n),block.toInt()).array()
                            val count = minOf(remaining,block).toInt()
                            digest.update(raw,0,count)
                            remaining -= count
                        }
                        check(remaining == 0L)
                        result[slot] = result[slot].copy(sha256=digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) })
                    } else result[slot] = result[slot].copy(warning="Unsupported or inconsistent inode type")
                } catch (e: Exception) {
                    result[slot] = result[slot].copy(warning=e.message ?: "Unsupported inode")
                }
            }
        }
        visit(root,"",0)
        return Result(result,"Preliminary records; no allocation bitmap or metadata checksum validation, no extraction or deleted recovery; limits: 512 entries, depth 4, 128 blocks per file, 16 MiB hash budget; truncated=$truncated")
    }
}
