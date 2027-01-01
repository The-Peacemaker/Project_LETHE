package com.projectlethe.app.core

import java.nio.charset.StandardCharsets

/**
 * Phase 5: X25519 ECDH -> HKDF-SHA256 -> 32-byte AES-256 key.
 *
 * HKDF inputs are the shared secret and the 16-byte session id only. The
 * admission score (AOTBC) is never an input: both sides complete the same
 * handshake and must derive the same key.
 */
object Keys {
    const val AES_KEY_BYTES = 32
    const val SESSION_ID_BYTES = 16
    val INFO: ByteArray = "LETHE:AES256-GCM:v1".toByteArray(StandardCharsets.UTF_8)

    /** One ephemeral X25519 keypair per handshake; private scalar is memory-only. */
    fun newEphemeral(): X25519KeyPair = Crypto.generateX25519KeyPair()

    fun sharedSecret(ephemeral: X25519KeyPair, peerPublicKey: ByteArray): ByteArray =
        Crypto.x25519Shared(ephemeral.privateKey, peerPublicKey)

    fun deriveAesKey(sharedSecret: ByteArray, sessionId: ByteArray): ByteArray {
        if (sharedSecret.size != 32) {
            throw LetheException.CryptoError("X25519 shared secret must be 32 bytes")
        }
        if (sessionId.size != SESSION_ID_BYTES) {
            throw LetheException.CryptoError("HKDF salt (session id) must be 16 bytes")
        }
        return Crypto.hkdfSha256(sharedSecret, sessionId, INFO, AES_KEY_BYTES)
    }
}

