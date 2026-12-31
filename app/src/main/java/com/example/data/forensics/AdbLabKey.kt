package com.example.data.forensics

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.RSAPublicKey

/** Dedicated local non-exportable investigator key; unrelated to APK signing. */
internal object AdbLabKey {
    private const val ALIAS="netshield-adb-lab-v1"
    private fun store()=KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    fun createIfMissing() {
        if(store().containsAlias(ALIAS)) return
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA,"AndroidKeyStore").apply {
            initialize(KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_SIGN)
                .setKeySize(2048).setDigests(KeyProperties.DIGEST_NONE)
                .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1).build())
        }.generateKeyPair()
    }
    fun sign(token:ByteArray):ByteArray {
        require(token.size==20)
        val key=store().getKey(ALIAS,null) as? java.security.PrivateKey ?: error("Prepare lab key first")
        val prefix=byteArrayOf(0x30,0x21,0x30,0x09,0x06,0x05,0x2b,0x0e,0x03,0x02,0x1a,0x05,0x00,0x04,0x14)
        return Signature.getInstance("NONEwithRSA").run { initSign(key); update(prefix+token); sign() }
    }
    fun publicPacket():ByteArray {
        val key=store().getCertificate(ALIAS).publicKey as RSAPublicKey
        require(key.modulus.bitLength()==2048 && key.publicExponent==BigInteger.valueOf(65537))
        val n=key.modulus; val two32=BigInteger.ONE.shiftLeft(32)
        val n0=n.mod(two32).modInverse(two32).negate().mod(two32).toInt()
        fun le(value:BigInteger)=ByteArray(256) { index -> value.shiftRight(index*8).toByte() }
        val blob=ByteBuffer.allocate(524).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(64).putInt(n0).put(le(n)).put(le(BigInteger.ONE.shiftLeft(4096).mod(n)))
            .putInt(key.publicExponent.toInt()).array()
        return (Base64.encodeToString(blob,Base64.NO_WRAP)+" netshield@lab\u0000").toByteArray()
    }
}
