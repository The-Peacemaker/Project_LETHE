package com.projectlethe.app.data

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * AndroidKeyStore helpers for LETHE's at-rest wrapping.
 *
 * Envelope format for wrapped values: version(1) || IV(12) || ciphertext+tag.
 * Every wrap uses a fresh Keystore-generated GCM IV. Wrapping keys are
 * non-exportable, per-purpose/per-slot AES-256 keys.
 */
object KeystoreCrypto {
    const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val WRAP_VERSION: Byte = 1
    private const val IV_BYTES = 12
    private const val TAG_BYTES = 16

    fun keyStore(): KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    @Synchronized
    fun ensureAesKey(alias: String): SecretKey {
        // Strict existence check first: a transient getKey failure must never
        // be mistaken for "absent" and silently replaced by a new wrapping key.
        if (containsKeyStrict(alias)) {
            val existing = keyStore().getKey(alias, null)
                ?: throw IllegalStateException("Keystore alias '$alias' exists but getKey returned null")
            return existing as? SecretKey
                ?: throw IllegalStateException("Keystore alias '$alias' exists but is not an AES SecretKey")
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    /** Strict existence check: Keystore errors propagate instead of looking like "absent". */
    fun containsKeyStrict(alias: String): Boolean = keyStore().containsAlias(alias)

    /**
     * Delete an alias and CONFIRM it is gone. Returns true only after a strict
     * containsAlias check reports absence. Retries briefly, then fails false so
     * callers never report "key destroyed" unless deletion is verified.
     */
    fun deleteKey(alias: String): Boolean {
        repeat(3) { attempt ->
            try {
                val ks = keyStore()
                if (!ks.containsAlias(alias)) return true
                ks.deleteEntry(alias)
                if (!keyStore().containsAlias(alias)) return true
            } catch (_: Exception) {
                // fall through to retry / final verification
            }
            if (attempt < 2) {
                try {
                    Thread.sleep(25)
                } catch (_: InterruptedException) {
                    Thread.currentThread().interrupt()
                    return false
                }
            }
        }
        return try {
            !keyStore().containsAlias(alias)
        } catch (_: Exception) {
            false
        }
    }

    /** Wrap a secret under a non-exportable per-alias AndroidKeyStore AES-256-GCM key. */
    fun wrap(alias: String, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val key = ensureAesKey(alias)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        require(iv.size == IV_BYTES) { "unexpected GCM IV length" }
        val ciphertext = cipher.doFinal(plaintext)
        return ByteArray(1 + IV_BYTES + ciphertext.size).also { out ->
            out[0] = WRAP_VERSION
            System.arraycopy(iv, 0, out, 1, IV_BYTES)
            System.arraycopy(ciphertext, 0, out, 1 + IV_BYTES, ciphertext.size)
        }
    }

    /** Unwrap, or throw. A missing wrapping key or GCM tag failure fails closed. */
    fun unwrap(alias: String, wrapped: ByteArray): ByteArray {
        require(wrapped.size > 1 + IV_BYTES + TAG_BYTES) { "wrapped value is truncated" }
        require(wrapped[0] == WRAP_VERSION) { "unsupported wrap version" }
        val keystore = keyStore()
        val key = (keystore.getKey(alias, null) as? SecretKey)
            ?: throw IllegalStateException("wrapping key '$alias' is missing")
        val iv = wrapped.copyOfRange(1, 1 + IV_BYTES)
        val ciphertext = wrapped.copyOfRange(1 + IV_BYTES, wrapped.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher.doFinal(ciphertext)
    }

    /**
     * Report the security level of a Keystore key without ever upgrading an
     * unknown result to "hardware-backed". For Ed25519 keys the registered EC
     * KeyFactory is used, per AOSP's AndroidKeyStoreKeyFactorySpi behavior.
     */
    fun securityLevelOf(privateKey: PrivateKey, keyFactoryAlgorithm: String = "EC"): String {
        return try {
            val info = KeyFactory.getInstance(keyFactoryAlgorithm, ANDROID_KEYSTORE)
                .getKeySpec(privateKey, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "strongbox"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "tee"
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
                    else -> "unknown"
                }
            } else if (info.isInsideSecureHardware) {
                "secure-hardware"
            } else {
                "software"
            }
        } catch (_: Exception) {
            "unknown"
        }
    }

    fun humanSecurityLevel(level: String, keyMode: KeyMode): String = when {
        keyMode == KeyMode.WRAPPED_SOFTWARE -> "wrapped software (not hardware-backed signing)"
        level == "tee" -> "TEE-backed"
        level == "strongbox" -> "StrongBox-backed"
        level == "software" -> "Keystore software key"
        else -> "Keystore key (hardware backing not reported)"
    }
}
