package com.projectlethe.app.core.v2

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.sha256

/** Parsed and verified TERA record (§6). */
data class TeraRecord(
    val version: Int,
    val ownerId: ByteArray,
    val ringHash16: ByteArray,
    val counter: Long,
    val signature: ByteArray
)

/**
 * TERA - Tamper-Evident Ring Attestation (§6).
 *
 * Record payload (105 bytes):
 * `version(1)=0x02 || owner_id(16) || ring_hash16(16) || counter(8 BE) || signature(64)`
 * where `ring_hash16 = SHA256(ring.pack())[0:16]` and the device Ed25519 key
 * bound in the ring signs
 * `ASCII("LETHE:TERA:v2") || 0x00 || version(1) || owner_id(16) ||
 * ring_hash16(16) || counter(8 BE)`.
 */
object TeraV2 {
    const val recordSize = 105
    const val VERSION = 0x02
    const val OWNER_BYTES = 16
    const val RING_HASH_BYTES = 16
    const val COUNTER_BYTES = 8
    const val SIGNATURE_BYTES = 64

    fun ringHash16(ring: Ring): ByteArray = ring.pack().sha256().copyOf(RING_HASH_BYTES)

    fun preimage(
        ownerId: ByteArray,
        ringHash16: ByteArray,
        counter: Long,
        version: Int = V2.PROTOCOL_VERSION
    ): ByteArray {
        if (version != V2.PROTOCOL_VERSION) throw LetheException.RingError("unsupported TERA version: $version")
        if (ownerId.size != OWNER_BYTES) throw LetheException.RingError("TERA owner_id must be 16 bytes")
        if (ringHash16.size != RING_HASH_BYTES) {
            throw LetheException.RingError("TERA ring_hash16 must be 16 bytes")
        }
        if (counter < 0) throw LetheException.RingError("TERA counter must be non-negative")
        return V2.concat(
            V2.TERA_BYTES,
            byteArrayOf(0),
            byteArrayOf(version.toByte()),
            ownerId,
            ringHash16,
            V2.be64(counter)
        )
    }

    /** Sign a TERA record for [counter] with the device key bound in [ring]. */
    fun sign(ring: Ring, deviceIdentity: Ed25519Signer, counter: Long): ByteArray {
        if (!deviceIdentity.publicKey.contentEquals(ring.devicePub)) {
            throw LetheException.RingError("TERA signing identity does not match the ring device key")
        }
        val message = preimage(ring.ownerId, ringHash16(ring), counter)
        val signature = try {
            deviceIdentity.sign(message)
        } catch (e: Exception) {
            throw LetheException.RingError("TERA signing failed: ${e.message}", e)
        }
        if (signature.size != SIGNATURE_BYTES) {
            throw LetheException.RingError("TERA signature must be 64 bytes")
        }
        return signature
    }

    /** Build the exact 105-byte TERA record payload. */
    fun createRecord(ring: Ring, deviceIdentity: Ed25519Signer, counter: Long): ByteArray {
        if (counter < 0) throw LetheException.RingError("TERA counter must be non-negative")
        val signature = sign(ring, deviceIdentity, counter)
        val record = V2.concat(
            byteArrayOf(VERSION.toByte()),
            ring.ownerId,
            ringHash16(ring),
            V2.be64(counter),
            signature
        )
        if (record.size != recordSize) throw LetheException.RingError("TERA record must be $recordSize bytes")
        return record
    }

    /**
     * Parse and verify a TERA record against the ring it claims to belong to.
     * Any length/version/owner/ring-hash/signature mismatch fails closed.
     */
    fun parseAndVerify(recordPayload: ByteArray, ring: Ring): TeraRecord {
        if (recordPayload.size != recordSize) {
            throw LetheException.RingError("TERA record must be $recordSize bytes, got ${recordPayload.size}")
        }
        val version = recordPayload[0].toInt() and 0xFF
        if (version != VERSION) throw LetheException.RingError("unsupported TERA version: $version")
        val ownerId = recordPayload.copyOfRange(1, 17)
        val ringHash = recordPayload.copyOfRange(17, 33)
        val counterBytes = recordPayload.copyOfRange(33, 41)
        val counter = V2.readBe64(counterBytes, 0)
        if (counter < 0) throw LetheException.RingError("TERA counter out of range")
        val signature = recordPayload.copyOfRange(41, 105)
        if (!ownerId.contentEquals(ring.ownerId)) {
            throw LetheException.RingError("TERA owner binding mismatch")
        }
        val expectedRingHash = ringHash16(ring)
        if (!ringHash.contentEquals(expectedRingHash)) {
            throw LetheException.RingError("TERA ring binding mismatch")
        }
        val message = preimage(ownerId, ringHash, counter, version)
        if (!Crypto.ed25519Verify(ring.devicePub, message, signature)) {
            throw LetheException.RingError("TERA signature invalid")
        }
        return TeraRecord(version, ownerId, ringHash, counter, signature)
    }

    /** Boolean convenience wrapper around [parseAndVerify]. */
    fun verify(recordPayload: ByteArray, ring: Ring): Boolean = try {
        parseAndVerify(recordPayload, ring)
        true
    } catch (_: Exception) {
        false
    }

    fun increment(counter: Long): Long {
        if (counter < 0) throw LetheException.RingError("TERA counter must be non-negative")
        if (counter == Long.MAX_VALUE) throw LetheException.RingError("TERA counter overflow")
        return counter + 1
    }

    /**
     * Owner self-attest: the tag record's counter must equal the locally
     * stored counter, otherwise report clone/rollback tamper.
     */
    fun checkSelfAttest(recordPayload: ByteArray, ring: Ring, localCounter: Long): TeraRecord {
        if (localCounter < 0) throw LetheException.RingError("TERA local counter must be non-negative")
        val record = parseAndVerify(recordPayload, ring)
        if (record.counter != localCounter) {
            throw LetheException.RingError(
                "TERA rollback/clone tamper: counter ${record.counter} != local counter $localCounter"
            )
        }
        return record
    }

    /**
     * Peer pin read: require `counter >= lastSeenCounter` for this ring.
     * A lower counter is a rollback/clone rejection; null means first contact.
     */
    fun checkPeerPin(recordPayload: ByteArray, ring: Ring, lastSeenCounter: Long?): TeraRecord {
        if (lastSeenCounter != null && lastSeenCounter < 0) {
            throw LetheException.RingError("TERA lastSeenCounter must be non-negative")
        }
        val record = parseAndVerify(recordPayload, ring)
        if (lastSeenCounter != null && record.counter < lastSeenCounter) {
            throw LetheException.RingError(
                "TERA rollback detected: counter ${record.counter} < last seen $lastSeenCounter"
            )
        }
        return record
    }
}
