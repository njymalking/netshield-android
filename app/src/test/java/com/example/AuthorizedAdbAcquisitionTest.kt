package com.example

import com.example.data.forensics.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder

class AuthorizedAdbAcquisitionTest {
    @get:Rule val folder = TemporaryFolder()
    private val path = "/storage/emulated/0/Documents/test.txt"
    private val request = AdbAcquisitionScope.Request("LAB", "device", "/storage/emulated/0/Documents", path, true, true, true)
    private val context = ExternalAcquisitionPolicy.Context("LAB", "device", true, true, 1000, 3, true, true)
    private class Session(var source: AuthorizedAdbAcquisition.Source): AuthorizedAdbAcquisition.ReadSession {
        var authorized = true
        var changed = false
        var opened = false
        override fun isAuthorized() = authorized
        override fun stat(path: String) = if (changed && opened) source.copy(modified = 2) else source
        override fun openRead(source: AuthorizedAdbAcquisition.Source): java.io.InputStream {
            opened = true
            return "abc".byteInputStream()
        }
    }
    @Test fun verifiesCopyAndRejectsChangedSource() {
        val session = Session(AuthorizedAdbAcquisition.Source("device", path, 3, 1))
        val target = java.io.File(folder.root, "good")
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", AuthorizedAdbAcquisition.acquire(session, request, context, target).sha256)
        session.opened = false
        session.changed = true
        val bad = java.io.File(folder.root, "bad")
        assertTrue(runCatching { AuthorizedAdbAcquisition.acquire(session, request, context, bad) }.isFailure)
        assertFalse(bad.exists())
    }
    @Test fun rejectsWrongIdentityAndCanonicalPathBeforeOpening() {
        for (source in listOf(AuthorizedAdbAcquisition.Source("other", path, 3, 1),
            AuthorizedAdbAcquisition.Source("device", "/data/file", 3, 1))) {
            val session = Session(source)
            assertTrue(runCatching { AuthorizedAdbAcquisition.acquire(session, request, context, java.io.File(folder.root,"bad")) }.isFailure)
            assertFalse(session.opened)
        }
    }
}
