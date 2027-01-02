package com.projectlethe.app.core.v2

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.base64ToBytes
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toBase64
import com.projectlethe.app.core.toHex

enum class SelfAttestAction { INCREMENT, REPAIR }

data class SelfAttestDecision(
    val record: TeraRecord,
    val action: SelfAttestAction,
    val targetCounter: Long
)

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
     * Owner self-attest update decision with interrupted-attestation repair.
     *
     * - tag counter == local: normal increment to local+1 (write required).
     * - tag counter == local+1 (verified signature/ring): the previous
     *   attestation wrote the tag but local persistence did not complete.
     *   Repair the local counter to the observed tag counter (no write).
     * - anything else: fail closed as rollback/clone tamper.
     */
    fun checkSelfAttestForUpdate(recordPayload: ByteArray, ring: Ring, localCounter: Long): SelfAttestDecision {
        if (localCounter < 0) throw LetheException.RingError("TERA local counter must be non-negative")
        val record = parseAndVerify(recordPayload, ring)
        if (record.counter == localCounter) {
            val next = increment(localCounter)
            return SelfAttestDecision(record, SelfAttestAction.INCREMENT, next)
        }
        if (localCounter != Long.MAX_VALUE && record.counter == localCounter + 1) {
            return SelfAttestDecision(record, SelfAttestAction.REPAIR, record.counter)
        }
        throw LetheException.RingError(
            "TERA rollback/clone tamper: counter ${record.counter} != local counter $localCounter (allowed equal or local+1)"
        )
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

/**
 * Signed per-tap TERA proof carried as `meta.tera` in v3 taps (D-TERA):
 * `{counter:<int>, ring_hash16:"<32 lowercase hex>", record:"<base64 105B>"}`.
 * The object is part of the canonical tap meta and therefore covered by the
 * device tap signature. Structural parsing lives in [fromMetaMap]; the
 * cryptographic record verification against the carrying ring happens in
 * [TeraV2.parseAndVerify] (used by the tap audit).
 */
class TapTeraProof(
    val counter: Long,
    val ringHash16: ByteArray,
    val record: ByteArray
) {
    init {
        if (counter < 0) throw LetheException.TapError("meta.tera.counter must be non-negative")
        if (ringHash16.size != TeraV2.RING_HASH_BYTES) {
            throw LetheException.TapError("meta.tera.ring_hash16 must be 16 bytes")
        }
        if (record.size != TeraV2.recordSize) {
            throw LetheException.TapError("meta.tera.record must be ${TeraV2.recordSize} bytes")
        }
    }

    fun toMetaMap(): Map<String, Any?> = linkedMapOf(
        "counter" to counter,
        "ring_hash16" to ringHash16.toHex(),
        "record" to record.toBase64()
    )

    companion object {
        private val KEYS = setOf("counter", "ring_hash16", "record")

        /** Build a fresh signed TERA proof for [counter] with the ring's device key. */
        fun create(ring: Ring, identity: Ed25519Signer, counter: Long): TapTeraProof {
            val record = TeraV2.createRecord(ring, identity, counter)
            return fromRecord(ring, record)
        }

        /** Parse/verify an existing 105-byte record under [ring] and derive the meta proof. */
        fun fromRecord(ring: Ring, record: ByteArray): TapTeraProof {
            val parsed = TeraV2.parseAndVerify(record, ring)
            return TapTeraProof(parsed.counter, parsed.ringHash16.copyOf(), record.copyOf())
        }

        /** Strict structural parse of a `meta.tera` value (no record crypto check yet). */
        fun fromMetaMap(raw: Any?): TapTeraProof {
            val map = raw as? Map<*, *>
                ?: throw LetheException.TapError("meta.tera must be an object")
            val converted = LinkedHashMap<String, Any?>()
            for ((k, v) in map) {
                val key = k as? String
                    ?: throw LetheException.TapError("meta.tera keys must be strings")
                if (key !in KEYS) throw LetheException.TapError("unknown meta.tera field: $key")
                converted[key] = v
            }
            for (key in KEYS) {
                if (!converted.containsKey(key)) throw LetheException.TapError("meta.tera missing field: $key")
            }
            val counterRaw = converted["counter"]
            val counter = when (counterRaw) {
                is Int -> counterRaw.toLong()
                is Long -> counterRaw
                is Short -> counterRaw.toLong()
                is Byte -> counterRaw.toLong()
                is java.math.BigInteger -> try {
                    V2.bigIntegerToLongExact(counterRaw)
                } catch (e: Exception) {
                    throw LetheException.TapError("meta.tera.counter must be a 64-bit integer", e)
                }
                else -> throw LetheException.TapError("meta.tera.counter must be an integer")
            }
            if (counter < 0) throw LetheException.TapError("meta.tera.counter must be non-negative")
            val hashHex = converted["ring_hash16"] as? String
                ?: throw LetheException.TapError("meta.tera.ring_hash16 must be a string")
            if (!isLowerHex(hashHex, TeraV2.RING_HASH_BYTES * 2)) {
                throw LetheException.TapError("meta.tera.ring_hash16 must be 32 lowercase hex characters")
            }
            val recordText = converted["record"] as? String
                ?: throw LetheException.TapError("meta.tera.record must be a base64 string")
            val record = try {
                recordText.base64ToBytes()
            } catch (e: Exception) {
                throw LetheException.TapError("meta.tera.record is not valid base64: ${e.message}", e)
            }
            if (record.size != TeraV2.recordSize) {
                throw LetheException.TapError("meta.tera.record must be ${TeraV2.recordSize} bytes")
            }
            return TapTeraProof(counter, hashHex.hexToBytes(), record)
        }

        /** Validate optional `meta.tera` when present; missing stays allowed for legacy v2 codec. */
        internal fun structuralCheck(meta: Map<String, Any?>) {
            if (meta.containsKey("tera")) fromMetaMap(meta["tera"])
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is TapTeraProof) return false
        return counter == other.counter &&
            ringHash16.contentEquals(other.ringHash16) &&
            record.contentEquals(other.record)
    }

    override fun hashCode(): Int {
        var result = counter.hashCode()
        result = 31 * result + ringHash16.contentHashCode()
        result = 31 * result + record.contentHashCode()
        return result
    }
}
