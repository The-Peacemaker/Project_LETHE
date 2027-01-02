package com.projectlethe.app.core.v2

import com.projectlethe.app.BuildConfig
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.X25519KeyPair
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.wipe

/**
 * LETHE v2 key schedule (§3).
 *
 * `masterKey = HKDF(shared, salt=sessionId, info="LETHE:v2:master")`,
 * `manifestKey = HKDF(masterKey, salt=sessionId, info="LETHE:v2:manifest")`,
 * `receiptKey = HKDF(masterKey, salt=sessionId, info="LETHE:v2:receipt")`,
 * per-chunk `chunkKey_i = HKDF(masterKey, salt=sessionId,
 * info="LETHE:v2:FSKE" || BE32(i) || BE32(totalChunks))`.
 */
data class SessionKeysV2(
    val masterKey: ByteArray,
    val manifestKey: ByteArray,
    val receiptKey: ByteArray,
    val sessionId: ByteArray
) {
    init {
        if (masterKey.size != V2.KEY_BYTES) throw LetheException.CryptoError("masterKey must be 32 bytes")
        if (manifestKey.size != V2.KEY_BYTES) throw LetheException.CryptoError("manifestKey must be 32 bytes")
        if (receiptKey.size != V2.KEY_BYTES) throw LetheException.CryptoError("receiptKey must be 32 bytes")
        if (sessionId.size != V2.SESSION_ID_BYTES) throw LetheException.CryptoError("sessionId must be 16 bytes")
    }

    /** Best-effort wipe of every buffer in this key set. Returns true when all are zeroed. */
    fun wiped(): Boolean {
        wipe(masterKey, manifestKey, receiptKey, sessionId)
        return masterKey.all { it == 0.toByte() } &&
            manifestKey.all { it == 0.toByte() } &&
            receiptKey.all { it == 0.toByte() } &&
            sessionId.all { it == 0.toByte() }
    }

    val isWiped: Boolean
        get() = masterKey.all { it == 0.toByte() } &&
            manifestKey.all { it == 0.toByte() } &&
            receiptKey.all { it == 0.toByte() } &&
            sessionId.all { it == 0.toByte() }
}

object KeysV2 {
    fun newEphemeral(): X25519KeyPair = Crypto.generateX25519KeyPair()

    /**
     * Transient master key. Without an extra round this is the unchanged
     * `HKDF(shared, sessionId, "LETHE:v2:master")`. With an AOTBC extra round
     * the transcript hash is bound into the info string (v3 behavior):
     * `HKDF(shared, sessionId, "LETHE:v3:master" || extraHash(32))`.
     */
    fun deriveMaster(shared: ByteArray, sessionId: ByteArray, extraHash: ByteArray? = null): ByteArray {
        if (shared.size != V2.KEY_BYTES) {
            throw LetheException.CryptoError("X25519 shared secret must be 32 bytes")
        }
        if (sessionId.size != V2.SESSION_ID_BYTES) {
            throw LetheException.CryptoError("session id must be 16 bytes")
        }
        return Crypto.hkdfSha256(shared, sessionId, V3.masterInfo(extraHash), V2.KEY_BYTES)
    }

    /** Derive the three session keys from a 32-byte X25519 shared secret. */
    fun derive(
        shared: ByteArray,
        sessionId: ByteArray,
        extraHash: ByteArray? = null
    ): SessionKeysV2 {
        val master = deriveMaster(shared, sessionId, extraHash)
        val manifest = Crypto.hkdfSha256(master, sessionId, V2.MANIFEST_BYTES, V2.KEY_BYTES)
        val receipt = Crypto.hkdfSha256(master, sessionId, V2.RECEIPT_BYTES, V2.KEY_BYTES)
        return SessionKeysV2(master, manifest, receipt, sessionId.copyOf())
    }

    /** Convenience: X25519 agreement (zero checks enforced) then HKDF, wiping shared. */
    fun derive(
        ephemeral: X25519KeyPair,
        peerPublicKey: ByteArray,
        sessionId: ByteArray,
        extraHash: ByteArray? = null
    ): SessionKeysV2 {
        val shared = Crypto.x25519Shared(ephemeral.privateKey, peerPublicKey)
        return try {
            derive(shared, sessionId, extraHash)
        } finally {
            wipe(shared)
        }
    }

    /** Per-chunk FSKE key (§3). `index` is 0-based and must be < `total`. */
    fun chunkKey(masterKey: ByteArray, sessionId: ByteArray, index: Int, total: Int): ByteArray {
        if (masterKey.size != V2.KEY_BYTES) throw LetheException.CryptoError("masterKey must be 32 bytes")
        if (sessionId.size != V2.SESSION_ID_BYTES) throw LetheException.CryptoError("session id must be 16 bytes")
        if (total < 0) throw LetheException.CryptoError("totalChunks must not be negative")
        if (index < 0 || index >= total) {
            throw LetheException.CryptoError("chunk index $index out of range for totalChunks $total")
        }
        val info = V2.concat(V2.FSKE_BYTES, V2.be32(index), V2.be32(total))
        return try {
            Crypto.hkdfSha256(masterKey, sessionId, info, V2.KEY_BYTES)
        } finally {
            wipe(info)
        }
    }

    fun wiped(keys: SessionKeysV2): Boolean = keys.wiped()
}

/**
 * Pinned issuer public key plus the debug factory seed, all sourced from
 * BuildConfig (PROTOCOL_V2.md §1.1).
 *
 * Release/verifier builds pin only [publicKey] and compile no issuer private
 * seed at all: [factoryMode] is false, [provisionRing] throws RingError and
 * the seed accessors refuse to return anything. Debug/factory builds read the
 * non-production test seed from BuildConfig for ring provisioning.
 */
object IssuerV2 {
    /** Kept as a source-compatible alias for the BuildConfig pinned key hex. */
    val PINNED_PUBLIC_KEY_HEX: String get() = BuildConfig.LETHE_ISSUER_PUBLIC_KEY_HEX

    val factoryMode: Boolean
        get() = BuildConfig.LETHE_FACTORY_MODE && BuildConfig.LETHE_FACTORY_SEED_HEX.isNotEmpty()

    val publicKey: ByteArray
        get() = try {
            BuildConfig.LETHE_ISSUER_PUBLIC_KEY_HEX.hexToBytes()
        } catch (e: Exception) {
            throw LetheException.RingError("Pinned issuer public key is malformed: ${e.message}", e)
        }

    val pinnedPublicKey: ByteArray get() = publicKey

    /** Debug factory seed. Throws in verifier/release builds. */
    val debugFactorySeed: ByteArray
        get() {
            if (!factoryMode) {
                throw LetheException.RingError(
                    "Factory issuer seed is not available in verifier-only builds"
                )
            }
            return try {
                BuildConfig.LETHE_FACTORY_SEED_HEX.hexToBytes().also {
                    if (it.size != V2.KEY_BYTES) {
                        throw LetheException.RingError("Factory issuer seed must be 32 bytes")
                    }
                }
            } catch (e: LetheException.RingError) {
                throw e
            } catch (e: Exception) {
                throw LetheException.RingError("Factory issuer seed is malformed: ${e.message}", e)
            }
        }

    val testIssuerSeed: ByteArray get() = debugFactorySeed

    /** Ring provisioning is only available in debug/factory builds. */
    fun provisionRing(
        devicePublicKey: ByteArray,
        recoveryCode: String,
        ownerId: ByteArray? = null
    ): Ring {
        if (!factoryMode) {
            throw LetheException.RingError(
                "Ring provisioning is disabled in verifier-only builds (no factory issuer key)"
            )
        }
        val seed = debugFactorySeed
        return try {
            if (ownerId == null) {
                Ring.provision(devicePublicKey, recoveryCode, seed)
            } else {
                Ring.provision(devicePublicKey, recoveryCode, seed, ownerId)
            }
        } finally {
            wipe(seed)
        }
    }

    fun verifyRing(ring: Ring): Boolean = ring.verify(publicKey)

    /**
     * Pinned public key must decode to 32 bytes. In factory builds the
     * BuildConfig seed must additionally derive that exact public key.
     */
    fun selfCheck(): Boolean = try {
        val pub = publicKey
        if (pub.size != V2.KEY_BYTES) {
            false
        } else if (factoryMode) {
            val seed = debugFactorySeed
            try {
                Crypto.ed25519PublicFromSeed(seed).contentEquals(pub)
            } finally {
                wipe(seed)
            }
        } else {
            true
        }
    } catch (_: Exception) {
        false
    }
}
