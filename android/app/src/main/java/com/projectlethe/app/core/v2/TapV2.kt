package com.projectlethe.app.core.v2

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.base64ToBytes
import com.projectlethe.app.core.toBase64
import org.json.JSONObject
import java.math.BigDecimal
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import kotlin.math.floor

/**
 * LETHE v2 signed tap transcript (§2).
 *
 * `canonV2(M) = ASCII("LETHE-TAP-v2") || 0x00 || LP(tag) || LP(sender_id) ||
 * ring(128) || eph_pub(32) || nonce(16) || challenge(32) ||
 * LP(CanonicalJson(meta)) || (response(64) if non-null)`.
 */
data class TapMessageV2(
    val tag: String,
    val senderId: String,
    val ring: Ring,
    val ephPub: ByteArray,
    val nonce: ByteArray,
    val challenge: ByteArray,
    val meta: Map<String, Any?>,
    val signature: ByteArray,
    val response: ByteArray? = null,
    val version: Int = V2.PROTOCOL_VERSION
) {
    fun canonV2(): ByteArray {
        if (version != V2.PROTOCOL_VERSION) throw LetheException.TapError("unsupported tap version: $version")
        if (tag != "tap1" && tag != "tap2") throw LetheException.TapError("unknown tap tag: $tag")
        if (ephPub.size != Crypto.X25519_KEY_BYTES) throw LetheException.TapError("eph_pub must be 32 bytes")
        if (nonce.size != V2.NONCE_BYTES) throw LetheException.TapError("nonce must be 16 bytes")
        if (challenge.size != V2.CHALLENGE_BYTES) throw LetheException.TapError("challenge must be 32 bytes")
        if (response != null && response.size != V2.SIGNATURE_BYTES) {
            throw LetheException.TapError("response must be 64 bytes when present")
        }
        val metaJson = try {
            CanonicalJsonV2.encode(meta)
        } catch (e: Exception) {
            throw LetheException.TapError("meta is not canonical JSON: ${e.message}", e)
        }
        return V2.concat(
            V2.TAP_BYTES,
            byteArrayOf(0),
            V2.lp(V2.utf8(tag)),
            V2.lp(V2.utf8(senderId)),
            ring.pack(),
            ephPub,
            nonce,
            challenge,
            V2.lp(V2.utf8(metaJson)),
            response ?: ByteArray(0)
        )
    }

    /** Verify the device signature under the key bound into the carried ring. */
    fun verify(): Boolean = try {
        signature.size == V2.SIGNATURE_BYTES &&
            Crypto.ed25519Verify(ring.devicePub, canonV2(), signature)
    } catch (_: Exception) {
        false
    }

    fun toTransportMap(): Map<String, Any?> = linkedMapOf(
        "version" to version,
        "tag" to tag,
        "sender_id" to senderId,
        "ring" to ring.pack().toBase64(),
        "eph_pub" to ephPub.toBase64(),
        "nonce" to nonce.toBase64(),
        "challenge" to challenge.toBase64(),
        "meta" to meta,
        "signature" to signature.toBase64(),
        "response" to response?.toBase64()
    )

    /** Compact canonical transport JSON. Field order is not part of the signature. */
    fun toJson(): String = CanonicalJsonV2.encode(toTransportMap())

    companion object {
        fun fromJson(json: String): TapMessageV2 = TapCodecV2.fromJson(json)
    }
}

/** Strict codec for v2 tap messages and full-transcript challenge responses. */
object TapCodecV2 {
    private val SESSION_RE = Regex("^[0-9a-f]{32}$")

    /**
     * Build and sign a v2 tap. Structural metadata types/ranges are validated
     * here; the AOTBC score-vs-trust consistency gate runs in the audit gate.
     */
    fun signMessage(
        tag: String,
        senderId: String,
        identity: Ed25519Signer,
        ring: Ring,
        ephPub: ByteArray,
        nonce: ByteArray,
        challenge: ByteArray,
        meta: Map<String, Any?>,
        response: ByteArray? = null,
        requireTera: Boolean = false
    ): TapMessageV2 {
        if (tag != "tap1" && tag != "tap2") throw LetheException.TapError("unknown tap tag: $tag")
        if (senderId.isBlank()) throw LetheException.TapError("sender_id must not be empty")
        if (ephPub.size != Crypto.X25519_KEY_BYTES) throw LetheException.TapError("eph_pub must be 32 bytes")
        if (nonce.size != V2.NONCE_BYTES) throw LetheException.TapError("nonce must be 16 bytes")
        if (challenge.size != V2.CHALLENGE_BYTES) throw LetheException.TapError("challenge must be 32 bytes")
        if (response != null && response.size != V2.SIGNATURE_BYTES) {
            throw LetheException.TapError("response must be 64 bytes when present")
        }
        if (tag == "tap1" && response != null) throw LetheException.TapError("tap1 must not carry a response")
        if (tag == "tap2" && response == null) throw LetheException.TapError("tap2 must carry a response")
        validateMetaStructure(meta)
        if (requireTera && !meta.containsKey("tera")) {
            throw LetheException.TapError("meta.tera is required for v3 taps")
        }
        if (meta["sender"] != senderId) {
            throw LetheException.TapError("meta.sender must equal sender_id")
        }
        val unsigned = TapMessageV2(
            tag = tag,
            senderId = senderId,
            ring = ring,
            ephPub = ephPub.copyOf(),
            nonce = nonce.copyOf(),
            challenge = challenge.copyOf(),
            meta = meta,
            signature = ByteArray(0),
            response = response?.copyOf()
        )
        val signature = try {
            identity.sign(unsigned.canonV2())
        } catch (e: Exception) {
            throw LetheException.TapError("device signing failed: ${e.message}", e)
        }
        if (signature.size != V2.SIGNATURE_BYTES) {
            throw LetheException.TapError("tap signature must be 64 bytes")
        }
        return unsigned.copy(signature = signature)
    }

    fun fromJson(json: String): TapMessageV2 {
        try {
            return fromJsonObject(JSONObject(json))
        } catch (e: LetheException.TapError) {
            throw e
        } catch (e: Exception) {
            throw LetheException.TapError("tap message unreadable: ${e.message}", e)
        }
    }

    fun fromJsonObject(obj: JSONObject): TapMessageV2 {
        try {
            val required = listOf(
                "version", "tag", "sender_id", "ring", "eph_pub", "nonce",
                "challenge", "meta", "signature", "response"
            )
            for (key in required) {
                if (!obj.has(key)) throw LetheException.TapError("tap missing field: $key")
            }
            val version = strictInt(obj.opt("version"), "version")
            if (version != V2.PROTOCOL_VERSION) {
                throw LetheException.TapError("unsupported tap version: $version")
            }
            val tag = obj.opt("tag") as? String
                ?: throw LetheException.TapError("tag must be a string")
            if (tag != "tap1" && tag != "tap2") {
                throw LetheException.TapError("unknown tap tag: $tag")
            }
            val senderId = obj.opt("sender_id") as? String
                ?: throw LetheException.TapError("sender_id must be a string")
            if (senderId.isBlank()) throw LetheException.TapError("sender_id must not be empty")

            val ringBlob = decodeBase64(obj.opt("ring"), "ring")
            if (ringBlob.size != Ring.PACKED_BYTES) {
                throw LetheException.TapError("ring must be exactly 128 bytes")
            }
            val ring = try {
                Ring.unpack(ringBlob)
            } catch (e: LetheException.RingError) {
                throw LetheException.TapError("ring invalid: ${e.message}", e)
            }
            val ephPub = decodeBase64(obj.opt("eph_pub"), "eph_pub")
            val nonce = decodeBase64(obj.opt("nonce"), "nonce")
            val challenge = decodeBase64(obj.opt("challenge"), "challenge")
            val signature = decodeBase64(obj.opt("signature"), "signature")
            if (ephPub.size != Crypto.X25519_KEY_BYTES) throw LetheException.TapError("eph_pub must be 32 bytes")
            if (nonce.size != V2.NONCE_BYTES) throw LetheException.TapError("nonce must be 16 bytes")
            if (challenge.size != V2.CHALLENGE_BYTES) throw LetheException.TapError("challenge must be 32 bytes")
            if (signature.size != V2.SIGNATURE_BYTES) throw LetheException.TapError("signature must be 64 bytes")

            val responseValue = obj.opt("response")
            val response = when {
                responseValue == null || responseValue == JSONObject.NULL -> null
                responseValue is String -> {
                    val bytes = decodeBase64(responseValue, "response")
                    if (bytes.size != V2.SIGNATURE_BYTES) {
                        throw LetheException.TapError("response must be 64 bytes when present")
                    }
                    bytes
                }
                else -> throw LetheException.TapError("response must be null or base64 string")
            }
            if (tag == "tap1" && response != null) throw LetheException.TapError("tap1 must not carry a response")
            if (tag == "tap2" && response == null) throw LetheException.TapError("tap2 must carry a response")

            val metaObj = obj.opt("meta") as? JSONObject
                ?: throw LetheException.TapError("meta must be a JSON object")
            val meta = jsonObjectToMap(metaObj)
            validateMetaStructure(meta)
            if (meta["sender"] != senderId) {
                throw LetheException.TapError("meta.sender must equal sender_id")
            }
            return TapMessageV2(
                tag = tag,
                senderId = senderId,
                ring = ring,
                ephPub = ephPub,
                nonce = nonce,
                challenge = challenge,
                meta = meta,
                signature = signature,
                response = response,
                version = version
            )
        } catch (e: LetheException.TapError) {
            throw e
        } catch (e: LetheException.RingError) {
            throw LetheException.TapError("tap message unreadable: ${e.message}", e)
        } catch (e: Exception) {
            throw LetheException.TapError("tap message unreadable: ${e.message}", e)
        }
    }

    /**
     * Full-transcript challenge response canonical bytes (§2.1):
     * `ASCII("LETHE-RESPONSE-v2") || 0x00 || tap1Hash32 || challenge(32) ||
     * LP(receiver_id) || receiver_ring(128) || LP(session_hex)`.
     */
    fun canonicalResponse(
        tap1Hash: ByteArray,
        challenge: ByteArray,
        receiverId: String,
        receiverRing: Ring,
        sessionHex: String
    ): ByteArray {
        if (tap1Hash.size != 32) throw LetheException.TapError("tap1 hash must be 32 bytes")
        if (challenge.size != V2.CHALLENGE_BYTES) throw LetheException.TapError("challenge must be 32 bytes")
        if (receiverId.isBlank()) throw LetheException.TapError("receiver_id must not be empty")
        if (!SESSION_RE.matches(sessionHex)) {
            throw LetheException.TapError("session must be 32 lowercase hex characters")
        }
        return V2.concat(
            V2.RESPONSE_BYTES,
            byteArrayOf(0),
            tap1Hash,
            challenge,
            V2.lp(V2.utf8(receiverId)),
            receiverRing.pack(),
            V2.lp(V2.utf8(sessionHex))
        )
    }

    /** Verify a v2 response under the answering ring's device key. */
    fun verifyResponse(
        tap1Hash: ByteArray,
        challenge: ByteArray,
        receiverId: String,
        receiverRing: Ring,
        sessionHex: String,
        response: ByteArray
    ): Boolean = try {
        response.size == V2.SIGNATURE_BYTES &&
            Crypto.ed25519Verify(
                receiverRing.devicePub,
                canonicalResponse(tap1Hash, challenge, receiverId, receiverRing, sessionHex),
                response
            )
    } catch (_: Exception) {
        false
    }

    /** Validate `meta` types/ranges without enforcing the admission threshold. */
    internal fun validateMetaStructure(meta: Map<String, Any?>) {
        val sender = meta["sender"] as? String
            ?: throw LetheException.TapError("meta.sender must be a string")
        val receiver = meta["receiver"] as? String
            ?: throw LetheException.TapError("meta.receiver must be a string")
        if (sender.isBlank() || receiver.isBlank()) {
            throw LetheException.TapError("meta sender/receiver labels must not be empty")
        }
        val session = meta["session"] as? String
            ?: throw LetheException.TapError("meta.session must be a string")
        if (!SESSION_RE.matches(session)) {
            throw LetheException.TapError("meta.session must be 32 lowercase hex characters")
        }
        if (!meta.containsKey("ts")) throw LetheException.TapError("meta.ts is required")
        val tsRaw = meta["ts"]
        if (tsRaw !is Number) {
            throw LetheException.TapError("meta.ts must be an integer")
        }
        val tsDouble = tsRaw.toDouble()
        if (!tsDouble.isFinite() || tsDouble != floor(tsDouble) ||
            tsDouble < Long.MIN_VALUE.toDouble() || tsDouble > Long.MAX_VALUE.toDouble()
        ) {
            throw LetheException.TapError("meta.ts must be an integer")
        }
        val trustRaw = meta["trust_score"]
        if (trustRaw !is Number) {
            throw LetheException.TapError("meta.trust_score must be a number")
        }
        val trust = trustRaw.toDouble()
        if (!trust.isFinite()) {
            throw LetheException.TapError("meta.trust_score must be finite")
        }
        if (trust < 0.0 || trust > 1.0) {
            throw LetheException.TapError("meta.trust_score must be within [0, 1]")
        }
        // Measured AOTBC metadata is mandatory in v2 taps; the legacy
        // "trust_score only" path is removed. Missing/malformed aotbc fails
        // closed at strict decode and again in the audit gate.
        if (!meta.containsKey("aotbc") || meta["aotbc"] == null) {
            throw LetheException.TapError("meta.aotbc is required (measured AOTBC metadata missing)")
        }
        val aotbcMap = meta["aotbc"] as? Map<*, *>
            ?: throw LetheException.TapError("meta.aotbc must be an object")
        val converted = LinkedHashMap<String, Any?>()
        for ((k, v) in aotbcMap) {
            val key = k as? String ?: throw LetheException.TapError("meta.aotbc keys must be strings")
            converted[key] = v
        }
        AotbcInput.fromMap(converted)
        // Optional per-tap TERA proof (v3): validated structurally here and
        // cryptographically against the carrying ring during the device audit.
        TapTeraProof.structuralCheck(meta)
    }

    private fun decodeBase64(value: Any?, name: String): ByteArray {
        val text = value as? String
            ?: throw LetheException.TapError("$name must be a base64 string")
        return try {
            text.base64ToBytes()
        } catch (e: Exception) {
            throw LetheException.TapError("invalid base64 field $name: ${e.message}", e)
        }
    }

    private fun strictInt(value: Any?, name: String): Int {
        if (value !is Number) {
            throw LetheException.TapError("$name must be an integer")
        }
        val longValue = when (value) {
            is Int, is Long, is Short, is Byte -> value.toLong()
            is BigInteger -> try {
                V2.bigIntegerToLongExact(value)
            } catch (e: Exception) {
                throw LetheException.TapError("$name must be an integer", e)
            }
            is BigDecimal -> try {
                V2.bigDecimalToLongExact(value)
            } catch (e: Exception) {
                throw LetheException.TapError("$name must be an integer", e)
            }
            else -> {
                val d = value.toDouble()
                if (!d.isFinite() || d != floor(d) ||
                    d < Int.MIN_VALUE.toDouble() || d > Int.MAX_VALUE.toDouble()
                ) {
                    throw LetheException.TapError("$name must be an integer")
                }
                d.toLong()
            }
        }
        if (longValue < Int.MIN_VALUE || longValue > Int.MAX_VALUE) {
            throw LetheException.TapError("$name must be an integer")
        }
        return longValue.toInt()
    }
}
