package com.example

import com.example.data.forensics.ExternalUsbInventory as Inventory
import org.junit.Assert.*
import org.junit.Test

class ExternalUsbInventoryTest {
    @Test fun identifiesInterfaceCandidatesWithoutClaimingDeviceIdentity() {
        val device = Inventory.Candidate("usb-test", 1, 2, false, listOf(
            Inventory.InterfaceInfo(0, 6, 1, 1), Inventory.InterfaceInfo(1, 255, 66, 1)))
        assertTrue(device.possibleMtp)
        assertTrue(device.possibleAdb)
        assertFalse(device.massStorage)
        assertFalse(device.permissionGranted)
        val storage = device.copy(interfaces = listOf(Inventory.InterfaceInfo(0, 8, 6, 80)))
        assertTrue(storage.massStorage)
        assertFalse(storage.possibleMtp)
        assertFalse(storage.possibleAdb)
    }
}
