package com.example
import com.example.data.forensics.ExtAllocationBitmap
import org.junit.Test
import org.junit.Assert.*
class ExtAllocationBitmapTest {
    @Test fun littleEndianBitsAndBounds() {
        val b=byteArrayOf(0x81.toByte(),2)
        assertEquals(ExtAllocationBitmap.State.ALLOCATED,ExtAllocationBitmap.bit(b,0))
        assertEquals(ExtAllocationBitmap.State.FREE,ExtAllocationBitmap.bit(b,1))
        assertEquals(ExtAllocationBitmap.State.ALLOCATED,ExtAllocationBitmap.bit(b,7))
        assertEquals(ExtAllocationBitmap.State.ALLOCATED,ExtAllocationBitmap.bit(b,9))
        assertTrue(runCatching { ExtAllocationBitmap.bit(b,16) }.isFailure)
    }
    @Test fun conservativeAggregation() {
        val a=ExtAllocationBitmap.State.ALLOCATED
        val f=ExtAllocationBitmap.State.FREE
        val u=ExtAllocationBitmap.State.UNKNOWN
        assertEquals(f,ExtAllocationBitmap.summarize(listOf(a,u,f)))
        assertEquals(u,ExtAllocationBitmap.summarize(listOf(a,u)))
        assertEquals(a,ExtAllocationBitmap.summarize(listOf(a,a)))
        assertEquals(u,ExtAllocationBitmap.summarize(emptyList()))
    }
}
