package com.example.data.forensics

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Bounded inspection of a bounded ext root directory. No mounting or recovery. */
object ExtRootDirectoryInspector {
    data class Entry(val inode: Long, val name: String, val type: Int, val path: String = name, val size: Long? = null, val sha256: String? = null, val warning: String? = null, val inodeAllocation: String = "UNKNOWN", val dataAllocation: String = "UNKNOWN", val mode: Int? = null, val links: Int? = null, val modifiedEpoch: Long? = null, val deletionEpoch: Long? = null, val holeBlocks: Int = 0, val unwrittenBlocks: Int = 0)
    data class Result(val entries: List<Entry>, val limitation: String)
    fun inspect(source: ImageReadSource, offset: Long, bytes: Long, recursive: Boolean = false, cancelled: () -> Boolean = { false }, captureFilter: (Entry) -> Boolean = { true }, capture: ((Entry, ByteArray) -> Unit)? = null): Result {
        val geometry = ExtSuperblockInspector.inspect(source, offset, bytes)
        require(geometry.checksum in setOf("VALID","NOT_PRESENT")) { "Superblock checksum invalid or unsupported" }
        val limit = minOf(bytes, source.length() - offset, if (geometry.blocks <= Long.MAX_VALUE / geometry.blockSize) geometry.blocks * geometry.blockSize else Long.MAX_VALUE)
        fun read(at: Long, size: Int): ByteBuffer {
            if (cancelled()) throw java.util.concurrent.CancellationException()
            require(at >= 0 && at <= limit && size.toLong() <= limit - at) { "Directory metadata outside capture" }
            source.seek(offset + at)
            return ByteBuffer.wrap(ByteArray(size).also { source.readFully(it) }).order(ByteOrder.LITTLE_ENDIAN)
        }
        fun ByteBuffer.u32(at: Int) = getInt(at).toLong() and 0xffffffffL
        fun ByteBuffer.u16(at: Int) = getShort(at).toInt() and 65535
        val sb = read(1024, 1024)
        val integrity = ExtMetadataIntegrity(sb.array())
        val incompat = sb.u32(96)
        // Only filetype, extents, 64-bit, flex_bg and journal recovery flags.
        require(incompat and 0x22c6L.inv() == 0L) { "Unsupported ext incompatible features" }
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
        val firstData = sb.u32(20)
        val perBlockGroup = sb.u32(32)
        require(perGroup <= block*8 && perBlockGroup <= block*8)
        val bigalloc = sb.u32(100) and 0x200L != 0L
        val dirty = incompat and 4L != 0L
        fun descriptor(group: Long): ByteBuffer {
            require(group >= 0 && firstData < geometry.blocks && group <= (geometry.blocks-1-firstData)/perBlockGroup)
            val d = read(descriptorStart + group*descriptorSize, descriptorSize)
            require(integrity.group(group,d.array())) { "Group descriptor checksum mismatch" }
            return d
        }
        val bitmapCache = object : LinkedHashMap<Pair<Long,Boolean>,ByteArray>(32,0.75f,true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Pair<Long,Boolean>,ByteArray>?): Boolean = size > 32
        }
        fun allocation(group: Long, index: Long, inodeBit: Boolean): ExtAllocationBitmap.State {
            if (dirty || (!inodeBit && bigalloc)) return ExtAllocationBitmap.State.UNKNOWN
            return try {
                val key = group to inodeBit
                bitmapCache[key]?.let { return ExtAllocationBitmap.bit(it,index) }
                val d = descriptor(group)
                val flag = if (inodeBit) 1 else 2
                if (d.u16(18) and flag != 0) return ExtAllocationBitmap.State.UNKNOWN
                val field = if (inodeBit) 4 else 0
                val high = if (geometry.has64Bit) d.u32(field+32) else 0L
                val bitmap = (high shl 32) or d.u32(field)
                val raw = read(blockOffset(bitmap),block.toInt()).array()
                require(integrity.bitmap(d.array(),raw,inodeBit,if(inodeBit) perGroup else perBlockGroup)) { "Bitmap checksum mismatch" }
                bitmapCache[key] = raw
                ExtAllocationBitmap.bit(raw,index)
            } catch (e: java.util.concurrent.CancellationException) { throw e } catch (e: Exception) { ExtAllocationBitmap.State.UNKNOWN }
        }
        fun inodeAllocation(n: Long) = allocation((n-1)/perGroup,(n-1)%perGroup,true)
        fun dataAllocation(n: Long) = if (n < firstData) ExtAllocationBitmap.State.UNKNOWN else allocation((n-firstData)/perBlockGroup,(n-firstData)%perBlockGroup,false)
        fun inode(number: Long): ByteBuffer {
            require(number in 1..maxInode)
            val group = (number-1)/perGroup
            val index = (number-1)%perGroup
            val descriptor = descriptor(group)
            val high = if (geometry.has64Bit) descriptor.u32(40) else 0L
            val table = blockOffset((high shl 32) or descriptor.u32(8))
            val relative = index*geometry.inodeSize
            require(table <= Long.MAX_VALUE-relative)
            val raw = read(table+relative, geometry.inodeSize)
            require(integrity.inode(number,raw.array())) { "Inode checksum mismatch" }
            return raw
        }
        fun mapped(i: ByteBuffer, size: Long, number: Long): List<Long> {
            require(i.u32(32) and 0x80000L != 0L)
            require(size > 0 && size <= block*128)
            return ExtExtentMap.directoryBlocks(i, ((size+block-1)/block).toInt(), geometry.blocks) { n ->
                val raw=read(blockOffset(n),block.toInt()).array()
                require(integrity.extent(number,i.u32(100),raw)) { "Extent checksum mismatch" }
                raw
            }
        }
        fun directory(i: ByteBuffer, number: Long): List<Entry> {
            require(i.u16(0) and 0xf000 == 0x4000)
            require(i.u32(32) and 0x10000804L == 0L) { "Unsupported directory flags" }
            require(i.u32(32) and 0x1000L == 0L) { "Indexed directory unsupported" }
            val size = i.u32(4)
            require(i.u32(108) == 0L && size % block == 0L)
            val blocks = mapped(i,size,number)
            if (capture != null) require(blocks.all { dataAllocation(it) == ExtAllocationBitmap.State.ALLOCATED }) { "Directory allocation unavailable or free" }
            return blocks.flatMap { n ->
                val raw=read(blockOffset(n),block.toInt()).array()
                require(integrity.directory(number,i.u32(100),raw)) { "Directory checksum mismatch" }
                ExtDirectoryRecords.parse(raw,maxInode)
            }
        }
        if (capture != null) require(inodeAllocation(2) == ExtAllocationBitmap.State.ALLOCATED) { "Root allocation unavailable or free" }
        val root = directory(inode(2),2)
        if (!recursive) return Result(root, "Unverified non-indexed root directory records")
        val result = mutableListOf<Entry>()
        val visited = mutableSetOf(2L)
        var budget = 64L*1024*1024
        var truncated = false
        fun visit(entries: List<Entry>, parent: String, depth: Int) {
            for (entry in entries) {
                if (entry.name == "." || entry.name == "..") continue
                if (result.size >= 512) { truncated = true; return }
                val path = parent + "/" + entry.name
                val slot = result.size
                result.add(entry.copy(path=path))
                try {
                    val allocation = inodeAllocation(entry.inode)
                    result[slot] = result[slot].copy(inodeAllocation=allocation.name)
                    val i = inode(entry.inode)
                    val mode = i.u16(0) and 0xf000
                    val size = i.u32(4)
                    require(i.u32(108) == 0L)
                    result[slot] = result[slot].copy(size=size, mode=i.u16(0), links=i.u16(26), modifiedEpoch=i.u32(16), deletionEpoch=i.u32(20))
                    require(allocation != ExtAllocationBitmap.State.FREE) { "Unallocated inode reference; possible stale record, not confirmed deletion" }
                    require(i.u32(32) and 0x10000804L == 0L) { "Unsupported encrypted, compressed or inline inode" }
                    if (mode == 0x4000 && entry.type == 2) {
                        if (capture != null) require(allocation == ExtAllocationBitmap.State.ALLOCATED)
                        require(depth < 4 && visited.add(entry.inode)) { "Directory depth or repeated inode limit" }
                        visit(directory(i,entry.inode),path,depth+1)
                    } else if (mode == 0x8000 && entry.type == 1) {
                        require(size <= ExtRegularFileMap.MAX_BYTES && size <= budget) { "File size or fingerprint budget exceeded" }
                        budget -= size
                        val digest = java.security.MessageDigest.getInstance("SHA-256")
                        val content = if (capture != null && captureFilter(result[slot])) java.io.ByteArrayOutputStream(size.toInt()) else null
                        var remaining = size
                        val blocks = if (size > 0) {
                            require(i.u32(32) and 0x80000L != 0L) { "Non-extent file unsupported" }
                            ExtRegularFileMap.map(i,((size+block-1)/block).toInt(),geometry.blocks) { n ->
                                if (capture != null) require(dataAllocation(n) == ExtAllocationBitmap.State.ALLOCATED) { "Extent node allocation unavailable" }
                                val raw=read(blockOffset(n),block.toInt()).array()
                                require(integrity.extent(entry.inode,i.u32(100),raw)) { "Extent checksum mismatch" }
                                raw
                            }
                        } else emptyList()
                        val physical = blocks.mapNotNull { it.physical }
                        val state = ExtAllocationBitmap.summarize(physical.map { dataAllocation(it) })
                        result[slot] = result[slot].copy(
                            dataAllocation=if (size>0 && physical.isEmpty()) "NO_PHYSICAL_BLOCKS" else state.name,
                            holeBlocks=blocks.count { it.physical==null },
                            unwrittenBlocks=blocks.count { it.physical!=null && it.zero })
                        require(state != ExtAllocationBitmap.State.FREE) { "Mapped data includes free blocks; fingerprint withheld" }
                        val zeros = ByteArray(block.toInt())
                        for (n in blocks) {
                            if (cancelled()) throw java.util.concurrent.CancellationException()
                            n.physical?.let { physicalBlock ->
                                val at = blockOffset(physicalBlock)
                                require(at <= limit && block <= limit-at) { "File block outside capture" }
                            }
                            val raw = if (n.zero) zeros else read(blockOffset(requireNotNull(n.physical)),block.toInt()).array()
                            val count = minOf(remaining,block).toInt()
                            digest.update(raw,0,count)
                            content?.write(raw,0,count)
                            remaining -= count
                        }
                        check(remaining == 0L)
                        result[slot] = result[slot].copy(sha256=digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) })
                        if (content != null) capture?.invoke(result[slot],content.toByteArray())
                    } else result[slot] = result[slot].copy(warning="Unsupported or inconsistent inode type")
                } catch (e: java.util.concurrent.CancellationException) { throw e } catch (e: Exception) {
                    result[slot] = result[slot].copy(warning=e.message ?: "Unsupported inode")
                }
            }
        }
        visit(root,"",0)
        return Result(result,"Preliminary records; allocation hints; metadata CRC32C ${integrity.enabled}; absent checksums not verified, no extraction or deleted recovery; limits: 512 entries, depth 4, 128 blocks per directory, 8 MiB per regular file, 64 MiB hash budget; journalRecoveryRequired=$dirty; truncated=$truncated")
    }
}
