package com.example.data.forensics

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.util.Base64

data class CustodyHeadSignature(
    val algorithm: String,
    val keyAlias: String,
    val signedPayload: String,
    val signatureBase64: String,
    val publicKeyFingerprintSha256: String,
    val verifiedLocally: Boolean,
    val publicKeyBase64: String = ""
)

/**
 * Provides device-bound ECDSA P-256 signing for the custody chain head via Android Keystore.
 * Note: This attests device-local integrity and does not substitute for external trusted timestamping (TSA/PKI).
 */
object CustodySigner {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "netshield_custody_ec_v1"
    private const val SIGNATURE_ALGO = "SHA256withECDSA"

    fun signChainHead(headHash: String, sequence: Long): Result<CustodyHeadSignature> = runCatching {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (!ks.containsAlias(KEY_ALIAS)) {
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
            val spec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
            kpg.initialize(spec)
            kpg.generateKeyPair()
        }

        val entry = ks.getEntry(KEY_ALIAS, null) as KeyStore.PrivateKeyEntry
        val payload = "netshield-custody-head/v1|seq=$sequence|hash=$headHash"
        val payloadBytes = payload.toByteArray(Charsets.UTF_8)

        val sigBytes = Signature.getInstance(SIGNATURE_ALGO).run {
            initSign(entry.privateKey)
            update(payloadBytes)
            sign()
        }
        val verified = Signature.getInstance(SIGNATURE_ALGO).run {
            initVerify(entry.certificate.publicKey)
            update(payloadBytes)
            verify(sigBytes)
        }
        val pubFp = MessageDigest.getInstance("SHA-256")
            .digest(entry.certificate.publicKey.encoded)
            .joinToString("") { "%02x".format(it) }

        CustodyHeadSignature(
            algorithm = SIGNATURE_ALGO,
            keyAlias = KEY_ALIAS,
            signedPayload = payload,
            signatureBase64 = Base64.getEncoder().encodeToString(sigBytes),
            publicKeyFingerprintSha256 = pubFp,
            verifiedLocally = verified,
            publicKeyBase64 = Base64.getEncoder().encodeToString(entry.certificate.publicKey.encoded)
        )
    }
}
