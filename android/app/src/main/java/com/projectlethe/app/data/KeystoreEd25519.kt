package com.projectlethe.app.data

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.projectlethe.app.core.Crypto
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * AndroidKeyStore Ed25519 support (API 33+ in AOSP; vendor support is probed).
 *
 * AOSP's Curve25519 path uses EC key generation with the curve name
 * "ed25519" and pure Ed25519 signing with DIGEST_NONE. We sign with the
 * Keystore private key and verify the raw 32-byte public key with BouncyCastle;
 * verification never goes through AndroidKeyStore.
 */
object KeystoreEd25519 {
    const val PROBE_ALIAS = "lethe.probe.ed25519.v1"

    private val SPKI_PREFIX = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    )

    fun rawPublicKey(encoded: ByteArray?): ByteArray? {
        if (encoded == null || encoded.size != SPKI_PREFIX.size + 32) return null
        if (!encoded.copyOfRange(0, SPKI_PREFIX.size).contentEquals(SPKI_PREFIX)) return null
        return encoded.copyOfRange(SPKI_PREFIX.size, encoded.size)
    }

    fun generate(alias: String): KeyPair {
        check(Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            "AndroidKeyStore Ed25519 requires API 33+"
        }
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KeystoreCrypto.ANDROID_KEYSTORE)
        generator.initialize(
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
                .setDigests(KeyProperties.DIGEST_NONE)
                .build()
        )
        return generator.generateKeyPair()
    }

    fun sign(privateKey: PrivateKey, message: ByteArray): ByteArray {
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(privateKey)
        signer.update(message)
        return signer.sign()
    }

    /**
     * Throwaway probe: generate, sign a fixed message, verify with the raw key
     * via BouncyCastle, delete the alias. A negative result is never treated as
     * hardware-backed support.
     */
    fun probe(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return false
        val keystore = KeystoreCrypto.keyStore()
        return try {
            if (!KeystoreCrypto.deleteKey(PROBE_ALIAS)) return false
            val pair = generate(PROBE_ALIAS)
            val raw = rawPublicKey(pair.public.encoded) ?: return false
            val message = "lethe-keystore-probe".toByteArray(Charsets.UTF_8)
            val signature = sign(pair.private, message)
            signature.size == 64 && Crypto.ed25519Verify(raw, message, signature)
        } catch (_: Exception) {
            false
        } finally {
            KeystoreCrypto.deleteKey(PROBE_ALIAS)
        }
    }
}
