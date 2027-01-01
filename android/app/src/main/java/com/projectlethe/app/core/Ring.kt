package com.projectlethe.app.core

import java.nio.charset.StandardCharsets

/**
 * Phase 2: issuer-attested ring identity (128 of NTAG215's 504 usable bytes).
 *
 * Layout (fixed width, big-endian-free byte concatenation):
 *   owner_id(16) || device_pub(32) || recovery_hash(16) || issuer_sig(64)
 *
 * Signature = Ed25519(issuer_sk, owner_id || device_pub || recovery_hash).
 * The ring is public data. It is a root of admission, not a secret store.
 */
class Ring(
    ownerId: ByteArray,
    devicePub: ByteArray,
    recoveryHash: ByteArray,
    signature: ByteArray
) {
    val ownerId: ByteArray = ownerId.copyOf()
    val devicePub: ByteArray = devicePub.copyOf()
    val recoveryHash: ByteArray = recoveryHash.copyOf()
    val signature: ByteArray = signature.copyOf()

    init {
        if (this.ownerId.size != OWNER_BYTES) {
            throw LetheException.RingError("Owner ID must be $OWNER_BYTES bytes")
        }
        if (this.devicePub.size != DEVICE_PUB_BYTES) {
            throw LetheException.RingError("Device public key must be 32 bytes (ed25519)")
        }
        if (this.recoveryHash.size != RECOVERY_HASH_BYTES) {
            throw LetheException.RingError("Recovery code hash must be 16 bytes")
        }
        if (this.signature.size != SIGNATURE_BYTES) {
            throw LetheException.RingError("Signature must be 64 bytes (ed25519)")
        }
    }

    val sizeBytes: Int get() = PACKED_BYTES

    /** 128-byte ring image written to the ring / carried in Tap1 and Tap2. */
    fun pack(): ByteArray {
        val out = ByteArray(PACKED_BYTES)
        System.arraycopy(ownerId, 0, out, 0, OWNER_BYTES)
        System.arraycopy(devicePub, 0, out, 16, DEVICE_PUB_BYTES)
        System.arraycopy(recoveryHash, 0, out, 48, RECOVERY_HASH_BYTES)
        System.arraycopy(signature, 0, out, 64, SIGNATURE_BYTES)
        return out
    }

    /** The signed preimage: owner_id || device_pub || recovery_hash. */
    fun canon(): ByteArray {
        val out = ByteArray(64)
        System.arraycopy(ownerId, 0, out, 0, 16)
        System.arraycopy(devicePub, 0, out, 16, 32)
        System.arraycopy(recoveryHash, 0, out, 48, 16)
        return out
    }

    /** True iff the ring was issued by the holder of the issuer private key. */
    fun verify(issuerPub: ByteArray): Boolean = Crypto.ed25519Verify(issuerPub, canon(), signature)

    fun copy(): Ring = Ring(ownerId, devicePub, recoveryHash, signature)

    companion object {
        const val RING_MAX_BYTES = 504
        const val OWNER_BYTES = 16
        const val DEVICE_PUB_BYTES = 32
        const val RECOVERY_HASH_BYTES = 16
        const val SIGNATURE_BYTES = 64
        const val PACKED_BYTES = 128
        const val NDEF_MIME_TYPE = "application/vnd.lethe.ring"

        /**
         * Accepts a 128..504 byte ring image. Bytes after the fixed 128-byte
         * layout are ignored, matching the reference's treatment of the rest
         * of NTAG215 user memory. Truncated images fail closed.
         */
        fun unpack(blob: ByteArray): Ring {
            if (blob.size > RING_MAX_BYTES) {
                throw LetheException.RingError(
                    "payload is not a valid NTAG215 image (${blob.size} bytes)"
                )
            }
            if (blob.size < PACKED_BYTES) {
                throw LetheException.RingError("truncated ring image")
            }
            return Ring(
                blob.copyOfRange(0, 16),
                blob.copyOfRange(16, 48),
                blob.copyOfRange(48, 64),
                blob.copyOfRange(64, 128)
            )
        }

        /**
         * Factory-side provisioning. `issuerPrivateSeed` is 32-byte Ed25519
         * seed. A fresh random owner id is used unless supplied for vectors.
         */
        fun provision(
            devicePublicKey: ByteArray,
            recoveryCode: String,
            issuerPrivateSeed: ByteArray,
            ownerId: ByteArray = Crypto.randomBytes(OWNER_BYTES)
        ): Ring {
            if (devicePublicKey.size != DEVICE_PUB_BYTES) {
                throw LetheException.RingError("Device public key must be 32 bytes (ed25519)")
            }
            if (ownerId.size != OWNER_BYTES) {
                throw LetheException.RingError("Owner ID must be 16 bytes")
            }
            if (issuerPrivateSeed.size != Crypto.ED25519_KEY_BYTES) {
                throw LetheException.RingError("Issuer private key must be 32 bytes")
            }
            val recoveryHash = recoveryCode.toByteArray(StandardCharsets.UTF_8).sha256().copyOf(16)
            val canon = ByteArray(64)
            System.arraycopy(ownerId, 0, canon, 0, 16)
            System.arraycopy(devicePublicKey, 0, canon, 16, 32)
            System.arraycopy(recoveryHash, 0, canon, 48, 16)
            val signature = try {
                Crypto.ed25519Sign(issuerPrivateSeed, canon)
            } catch (e: Exception) {
                throw LetheException.RingError("issuer signing failed: ${e.message}", e)
            }
            return Ring(ownerId, devicePublicKey, recoveryHash, signature)
        }

        fun rawPublicKeyForDisplay(pub: ByteArray): String = pub.toHex().take(8) + "..."
    }
}
