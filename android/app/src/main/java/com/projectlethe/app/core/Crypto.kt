package com.projectlethe.app.core

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer as BcEd25519Signer
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cryptographic primitives used by LETHE v1.
 *
 * Ed25519 and X25519 come from BouncyCastle's lightweight API (RFC 8032 /
 * RFC 7748). HKDF-SHA256 is RFC 5869. AES-256-GCM uses the platform JCE
 * provider (NIST SP 800-38D). No custom curves or block ciphers.
 */
object Crypto {
    const val ED25519_KEY_BYTES = 32
    const val ED25519_SIG_BYTES = 64
    const val X25519_KEY_BYTES = 32
    const val AES_KEY_BYTES = 32
    const val GCM_NONCE_BYTES = 12
    const val GCM_TAG_BITS = 128
    const val GCM_TAG_BYTES = 16
    const val AES_GCM_INFO = "LETHE:AES256-GCM:v1"

    fun randomBytes(length: Int): ByteArray = ByteArray(length).also { secureRandom.nextBytes(it) }

    // ------------------------------------------------------------- Ed25519
    fun generateEd25519Seed(): ByteArray = randomBytes(ED25519_KEY_BYTES)

    fun ed25519PublicFromSeed(seed: ByteArray): ByteArray {
        require(seed.size == ED25519_KEY_BYTES) { "Ed25519 seed must be 32 bytes" }
        return Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
    }

    fun ed25519Sign(seed: ByteArray, message: ByteArray): ByteArray {
        require(seed.size == ED25519_KEY_BYTES) { "Ed25519 seed must be 32 bytes" }
        val signer = BcEd25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(seed, 0))
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    fun ed25519Verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (publicKey.size != ED25519_KEY_BYTES || signature.size != ED25519_SIG_BYTES) return false
        return try {
            val verifier = BcEd25519Signer()
            verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
            verifier.update(message, 0, message.size)
            verifier.verifySignature(signature)
        } catch (_: Exception) {
            false
        }
    }

    // ------------------------------------------------------------- X25519
    fun generateX25519KeyPair(): X25519KeyPair {
        val priv = X25519PrivateKeyParameters(secureRandom)
        return X25519KeyPair(priv.encoded, priv.generatePublicKey().encoded)
    }

    fun x25519PublicFromPrivate(privateKey: ByteArray): ByteArray {
        require(privateKey.size == X25519_KEY_BYTES) { "X25519 private key must be 32 bytes" }
        return X25519PrivateKeyParameters(privateKey, 0).generatePublicKey().encoded
    }

    /**
     * X25519 ECDH with the reference's low-order/zero checks. An all-zero peer
     * public key is rejected up front and an all-zero shared secret is rejected
     * after the exchange, per RFC 7748.
     */
    fun x25519Shared(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        if (peerPublicKey.size != X25519_KEY_BYTES) {
            throw LetheException.CryptoError("X25519 public keys are 32 bytes")
        }
        if (peerPublicKey.all { it == 0.toByte() }) {
            throw LetheException.CryptoError("X25519 peer public key must not be all zero")
        }
        if (privateKey.size != X25519_KEY_BYTES) {
            throw LetheException.CryptoError("X25519 private key must be 32 bytes")
        }
        val shared = try {
            val agreement = X25519Agreement()
            agreement.init(X25519PrivateKeyParameters(privateKey, 0))
            ByteArray(X25519_KEY_BYTES).also { out ->
                agreement.calculateAgreement(X25519PublicKeyParameters(peerPublicKey, 0), out, 0)
            }
        } catch (e: Exception) {
            throw LetheException.CryptoError("X25519 agreement failed: ${e.message}", e)
        }
        if (shared.all { it == 0.toByte() }) {
            wipe(shared)
            throw LetheException.CryptoError("X25519 shared secret is all zero -- aborting")
        }
        return shared
    }

    // --------------------------------------------------------------- HKDF
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        if (length <= 0 || length > 255 * 32) {
            throw LetheException.CryptoError("invalid HKDF output length")
        }
        return try {
            val generator = HKDFBytesGenerator(SHA256Digest())
            generator.init(HKDFParameters(ikm, salt, info))
            ByteArray(length).also { out -> generator.generateBytes(out, 0, length) }
        } catch (e: Exception) {
            throw LetheException.CryptoError("HKDF failed: ${e.message}", e)
        }
    }

    // ----------------------------------------------------------- AES-GCM
    fun aesGcmSeal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray? = null): ByteArray {
        checkAesArgs(key, nonce)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, nonce)
            )
            if (aad != null) cipher.updateAAD(aad)
            cipher.doFinal(plaintext)
        } catch (e: GeneralSecurityException) {
            throw LetheException.CryptoError("AES-GCM encryption failed", e)
        }
    }

    fun aesGcmOpen(key: ByteArray, nonce: ByteArray, sealed: ByteArray, aad: ByteArray? = null): ByteArray {
        checkAesArgs(key, nonce)
        if (sealed.size < GCM_TAG_BYTES) throw LetheException.CryptoError("ciphertext shorter than GCM tag")
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "AES"),
                GCMParameterSpec(GCM_TAG_BITS, nonce)
            )
            if (aad != null) cipher.updateAAD(aad)
            cipher.doFinal(sealed)
        } catch (e: GeneralSecurityException) {
            throw LetheException.CryptoError("AES-GCM authentication failed", e)
        }
    }

    private fun checkAesArgs(key: ByteArray, nonce: ByteArray) {
        if (key.size != AES_KEY_BYTES) throw LetheException.CryptoError("AES-256 key must be 32 bytes")
        if (nonce.size != GCM_NONCE_BYTES) throw LetheException.CryptoError("GCM nonce must be 12 bytes")
    }
}

data class X25519KeyPair(val privateKey: ByteArray, val publicKey: ByteArray) {
    fun wipe() = wipe(privateKey)
}

/** Minimal signer abstraction so the same core runs with software or Keystore keys. */
interface Ed25519Signer {
    val publicKey: ByteArray
    fun sign(data: ByteArray): ByteArray
}

/** Software Ed25519 identity used by tests, the virtual peer, and fallback storage. */
class SoftwareIdentity(seed: ByteArray) : Ed25519Signer {
    private val seed: ByteArray = seed.copyOf()
    override val publicKey: ByteArray = Crypto.ed25519PublicFromSeed(seed)

    override fun sign(data: ByteArray): ByteArray = Crypto.ed25519Sign(seed, data)

    companion object {
        fun generate(): SoftwareIdentity = SoftwareIdentity(Crypto.generateEd25519Seed())
    }
}
