package com.example.data.forensics.acquisition.usb

import org.junit.Assert.*
import org.junit.Test

class UsbCapturePlanTest {
    private val medium64 = UsbGeometry(64_000_000_000L / 512, 512)

    @Test fun prefixFitsSmallPhoneWithoutFullMediumAllocation() {
        val plan = UsbCapturePlan.create(medium64, UsbCaptureMode.PREFIX_64_MIB)
        assertEquals(64L * 1024 * 1024, plan.bytes)
        assertEquals(131072L, plan.blocks)
        assertFalse(plan.full)
        assertEquals("range.img", plan.filename)
        plan.requireSpace(3_000_000_000L)
        assertThrows(IllegalArgumentException::class.java) {
            plan.requireSpace(plan.bytes + UsbCapturePlan.RESERVE_BYTES - 1)
        }
    }

    @Test fun full128GiBUsesLongArithmeticAndChecksCapacity() {
        val geometry = UsbGeometry(128L * 1024 * 1024 * 1024 / 512, 512)
        val plan = UsbCapturePlan.create(geometry, UsbCaptureMode.FULL)
        assertEquals(137438953472L, plan.bytes)
        assertTrue(plan.full)
        assertEquals("image.img", plan.filename)
        assertThrows(IllegalArgumentException::class.java) { plan.requireSpace(3_000_000_000L) }
        plan.requireSpace(plan.bytes + UsbCapturePlan.RESERVE_BYTES)
        assertThrows(IllegalArgumentException::class.java) {
            UsbCapturePlan.create(UsbGeometry(geometry.blockCount + 1, 512), UsbCaptureMode.FULL)
        }
    }

    @Test fun prefixAlignsTo4096ByteSectors() {
        val geometry = UsbGeometry(64_000_000_000L / 4096, 4096)
        val plan = UsbCapturePlan.create(geometry, UsbCaptureMode.PREFIX_512_MIB)
        assertEquals(131072L, plan.blocks)
        assertEquals(512L * 1024 * 1024, plan.bytes)
        assertFalse(plan.full)
    }

    @Test fun customRangeChecksBoundsAndSize() {
        val plan=UsbCapturePlan.range(medium64,2048,4096)
        assertEquals(2048L,plan.startLba)
        assertEquals("RANGE",plan.scope)
        assertEquals(2L*1024*1024,plan.bytes)
        assertFalse(plan.full)
        assertThrows(IllegalArgumentException::class.java) { UsbCapturePlan.range(medium64,medium64.blockCount-1,2) }
        assertThrows(IllegalArgumentException::class.java) { UsbCapturePlan.range(medium64,1,1048577) }
        assertThrows(IllegalArgumentException::class.java) { UsbCapturePlan.range(medium64,-1,1) }
        assertThrows(IllegalArgumentException::class.java) { UsbCapturePlan.create(medium64,UsbCaptureMode.CUSTOM_RANGE) }
    }
    @Test fun prefixNeverSilentlyBecomesFullImage() {
        val geometry = UsbGeometry(64L * 1024 * 1024 / 512, 512)
        assertThrows(IllegalArgumentException::class.java) {
            UsbCapturePlan.create(geometry, UsbCaptureMode.PREFIX_64_MIB)
        }
        assertThrows(IllegalArgumentException::class.java) { UsbCapturePlan(geometry, geometry.blockCount + 1) }
    }
}
