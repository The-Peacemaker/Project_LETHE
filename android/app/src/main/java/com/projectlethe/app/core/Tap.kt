package com.projectlethe.app.core

import org.json.JSONObject
import java.nio.charset.StandardCharsets

/**
 * Phase 3/4 signed tap transcript.
 *
 * canon(M) = UTF8(tag) || UTF8(sender_id) || ring(128) || eph_pub(32) ||
 *            nonce(16) || challenge(32) || PythonJson(meta, sorted) ||
 *            (response if non-null)
 *
 * `PythonJson(meta, sorted)` deliberately matches CPython's
 * `json.dumps(meta, sort_keys=True)` including its default separators. This is
 * the reference's v1 byte format; see docs/PROTOCOL.md for the interop warning.
 */
data class TapMessage(
    val tag: String,
    val senderId: String,
    val ring: Ring,
    val ephPub: ByteArray,
    val nonce: ByteArray,
    val challenge: ByteArray,
    val meta: Map<String, Any?>,
    val signature: ByteArray,
    val response: ByteArray? = null
) {
    fun canon(): ByteArray {
        val parts = ArrayList<ByteArray>(8)
        parts += tag.toByteArray(StandardCharsets.UTF_8)
        parts += senderId.toByteArray(StandardCharsets.UTF_8)
        parts += ring.pack()
        parts += ephPub
        parts += nonce
        parts += challenge
        parts += PythonJson.encode(meta, sortKeys = true, compact = false).toByteArray(StandardCharsets.UTF_8)
        if (response != null) parts += response
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var offset = 0
        for (part in parts) {
            System.arraycopy(part, 0, out, offset, part.size)
            offset += part.size
        }
        return out
    }

    /** Verify the device signature under the key bound into the carried ring. */
    fun verify(): Boolean = Crypto.ed25519Verify(ring.devicePub, canon(), signature)

    fun toTransportMap(): Map<String, Any?> = linkedMapOf(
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

    /** Compact JSON for files/QR. Field order is not part of the signature. */
    fun toJson(): String = PythonJson.encode(toTransportMap(), sortKeys = false, compact = true)
}

object TapCodec {
    private val SESSION_RE = Regex("^[0-9a-f]{32}$")

    fun signMessage(
        tag: String,
        senderId: String,
        identity: Ed25519Signer,
        ring: Ring,
        ephPub: ByteArray,
        nonce: ByteArray,
        challenge: ByteArray,
        meta: Map<String, Any?>,
        response: ByteArray? = null
    ): TapMessage {
        val unsigned = TapMessage(
            tag = tag,
            senderId = senderId,
            ring = ring,
            ephPub = ephPub,
            nonce = nonce,
            challenge = challenge,
            meta = meta,
            signature = ByteArray(0),
            response = response
        )
        val signature = try {
            identity.sign(unsigned.canon())
        } catch (e: Exception) {
            throw LetheException.TapError("device signing failed: ${e.message}", e)
        }
        return unsigned.copy(signature = signature)
    }

    /**
     * Strict transport decode. Unlike the reference's permissive JSON load,
     * malformed Base64, wrong field lengths, unknown tags and missing/mistyped
     * protocol metadata are rejected here before reaching the audit gate.
     */
    fun fromJson(json: String): TapMessage {
        try {
            val obj = JSONObject(json)
            return fromJsonObject(obj)
        } catch (e: LetheException.TapError) {
            throw e
        } catch (e: Exception) {
            throw LetheException.TapError("tap message unreadable: ${e.message}", e)
        }
    }

    fun fromJsonObject(obj: JSONObject): TapMessage {
        try {
            val tag = obj.getString("tag")
            if (tag != "tap1" && tag != "tap2") {
                throw LetheException.TapError("unknown tap tag: $tag")
            }
            val senderId = obj.getString("sender_id")
            val ring = Ring.unpack(decode(obj.getString("ring")))
            val ephPub = decode(obj.getString("eph_pub"))
            val nonce = decode(obj.getString("nonce"))
            val challenge = decode(obj.getString("challenge"))
            val signature = decode(obj.getString("signature"))
            val response = if (obj.isNull("response") || !obj.has("response")) {
                null
            } else {
                decode(obj.getString("response"))
            }
            if (ephPub.size != Crypto.X25519_KEY_BYTES) throw LetheException.TapError("eph_pub must be 32 bytes")
            if (nonce.size != 16) throw LetheException.TapError("nonce must be 16 bytes")
            if (challenge.size != 32) throw LetheException.TapError("challenge must be 32 bytes")
            if (signature.size != 64) throw LetheException.TapError("signature must be 64 bytes")
            if (response != null && response.size != 64) {
                throw LetheException.TapError("response must be 64 bytes when present")
            }
            if (tag == "tap1" && response != null) throw LetheException.TapError("tap1 must not carry a response")
            if (tag == "tap2" && response == null) throw LetheException.TapError("tap2 must carry a response")

            val metaJson = obj.optJSONObject("meta")
                ?: throw LetheException.TapError("meta must be a JSON object")
            val meta = metaJson.toPlainMap()
            validateMeta(meta)

            return TapMessage(
                tag = tag,
                senderId = senderId,
                ring = ring,
                ephPub = ephPub,
                nonce = nonce,
                challenge = challenge,
                meta = meta,
                signature = signature,
                response = response
            )
        } catch (e: LetheException.TapError) {
            throw e
        } catch (e: LetheException.RingError) {
            throw LetheException.TapError("tap message unreadable: ${e.message}", e)
        } catch (e: Exception) {
            throw LetheException.TapError("tap message unreadable: ${e.message}", e)
        }
    }

    private fun validateMeta(meta: Map<String, Any?>) {
        val receiver = meta["receiver"] as? String
            ?: throw LetheException.TapError("meta.receiver must be a string")
        val sender = meta["sender"] as? String
            ?: throw LetheException.TapError("meta.sender must be a string")
        if (receiver.isEmpty() || sender.isEmpty()) {
            throw LetheException.TapError("meta sender/receiver labels must not be empty")
        }
        val session = meta["session"] as? String
            ?: throw LetheException.TapError("meta.session must be a string")
        if (!SESSION_RE.matches(session)) {
            throw LetheException.TapError("meta.session must be 32 lowercase hex characters")
        }
        val ts = meta["ts"] as? Number
            ?: throw LetheException.TapError("meta.ts must be a number")
        if (ts.toDouble() != Math.floor(ts.toDouble())) {
            throw LetheException.TapError("meta.ts must be an integer")
        }
        val trust = meta["trust_score"] as? Number
            ?: throw LetheException.TapError("meta.trust_score must be a number")
        if (!trust.toDouble().isFinite()) {
            throw LetheException.TapError("meta.trust_score must be finite")
        }
    }

    private fun decode(text: String): ByteArray = try {
        text.base64ToBytes()
    } catch (e: Exception) {
        throw LetheException.TapError("invalid base64 field: ${e.message}", e)
    }
}

