package com.example.data.forensics.acquisition.usb

import org.junit.Assert.assertEquals
import org.junit.Test

class UsbStorageClassifierTest {
    private val bot = UsbInterfaceDescriptor(8, 6, 0x50, 1, 1)
    private val uas = UsbInterfaceDescriptor(8, 6, 0x62, 2, 2)

    @Test fun botWithRequiredEndpointsIsCandidate() {
        assertEquals(UsbStorageCompatibility.BOT_CANDIDATE, UsbStorageClassifier.classify(listOf(bot)))
    }

    @Test fun missingOrAmbiguousEndpointsAreNotSupported() {
        for (d in listOf(bot.copy(bulkInCount = 0), bot.copy(bulkOutCount = 0), bot.copy(bulkInCount = 2))) {
            assertEquals(UsbStorageCompatibility.OTHER_STORAGE, UsbStorageClassifier.classify(listOf(d)))
        }
    }

    @Test fun nonStorageInterfaceIsNotCandidate() {
        assertEquals(UsbStorageCompatibility.NOT_STORAGE, UsbStorageClassifier.classify(listOf(bot.copy(interfaceClass = 3))))
        assertEquals(UsbStorageCompatibility.NOT_STORAGE, UsbStorageClassifier.classify(emptyList()))
    }

    @Test fun uasOnlyIsNotBot() {
        assertEquals(UsbStorageCompatibility.UAS_ONLY, UsbStorageClassifier.classify(listOf(uas)))
    }

    @Test fun compositeDeviceIsClassifiedByItsInterfaces() {
        assertEquals(UsbStorageCompatibility.BOT_CANDIDATE,
            UsbStorageClassifier.classify(listOf(bot.copy(interfaceClass = 3), uas, bot)))
    }

    @Test fun unsupportedSubclassAndMixedStorageProtocolsAreNotBot() {
        assertEquals(UsbStorageCompatibility.OTHER_STORAGE,
            UsbStorageClassifier.classify(listOf(bot.copy(subclass = 5), uas)))
    }
}
