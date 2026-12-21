package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.data.recon.ScopeGuard
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ScopeGuardTest {
    private lateinit var guard: ScopeGuard

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        context.getSharedPreferences("netshield_scope", Context.MODE_PRIVATE)
            .edit().clear().commit()
        guard = ScopeGuard(context)
    }

    @Test
    fun `empty allowlist denies every target`() {
        assertTrue(guard.isEnforced())
        assertTrue(guard.getAllowlist().isEmpty())
        assertFalse(guard.isAllowed("example.com"))
    }

    @Test
    fun `only exact explicitly added host is allowed`() {
        assertTrue(guard.addTarget("https://lab.example.com").isSuccess)
        assertTrue(guard.isAllowed("lab.example.com"))
        assertFalse(guard.isAllowed("sub.lab.example.com"))
        assertFalse(guard.isAllowed("lab.example.com.evil.test"))
    }

    @Test
    fun `rejects malformed hosts and URL paths`() {
        assertFalse(guard.addTarget("https://example.com/admin").isSuccess)
        assertFalse(guard.addTarget("bad host").isSuccess)
        assertFalse(guard.addTarget("256.1.1.1").isSuccess)
    }

    @Test
    fun `normalizes domain case and optional port`() {
        assertTrue(guard.addTarget("HTTPS://Lab.Example.com:443").isSuccess)
        assertTrue(guard.isAllowed("lab.example.com"))
    }
}
