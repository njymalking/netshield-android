package com.example.data.defense

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import androidx.core.content.edit

/**
 * Optional local vault lock backed by the Android device credential / biometric lock screen.
 * Requires no extra permissions or third-party auth SDKs.
 */
class VaultLockManager(private val context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager

    fun isLockEnabled(): Boolean = prefs.getBoolean(KEY_ENABLED, false)

    fun setLockEnabled(enabled: Boolean) {
        prefs.edit { putBoolean(KEY_ENABLED, enabled) }
    }

    fun isDeviceSecure(): Boolean = keyguard?.isDeviceSecure == true

    @Suppress("DEPRECATION")
    fun createUnlockIntent(title: String, description: String): Intent? {
        if (!isDeviceSecure()) return null
        return keyguard?.createConfirmDeviceCredentialIntent(title, description)
    }

    private companion object {
        const val PREFS_NAME = "netshield_vault_lock"
        const val KEY_ENABLED = "vault_lock_enabled"
    }
}
