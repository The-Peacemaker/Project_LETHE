package com.projectlethe.app.core.v2

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.X25519KeyPair
import com.projectlethe.app.core.base64ToBytes
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.toBase64
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.sha256
import org.json.JSONObject
import kotlin.math.abs
import kotlin.math.floor

/**
 * LETHE v3 signed AOTBC extra verification round (D-AOTBC).
 *
 * SRS/SDD require that a tap scoring below 0.70 does not fail closed
 * immediately but triggers one additional signed verification round with
 * fresh challenges/nonces and a fresh measured AOTBC input. Hard gates
 * (missing/malformed aotbc, attestation=false, tap_ms outside [50,5000],
 * motion_var > 0.5, retries > 3, score/trust mismatch) still fail closed with
 * no extra round. A valid score < 0.70 marks the session `extraRequired`.
 *
 * Canonical signed bytes (`TapExtraV3.canonExtra`):
 *   ASCII("LETHE-EXTRA-v3") || 0x00 ||
 *   LP(UTF8("tap_extra")) || LP(UTF8(sender_id)) || ring(128) ||
 *   extra_nonce(16) || extra_challenge(32) ||
 *   SHA256(canonV2(tap1)) || SHA256(canonV2(tap2)) ||
 *   LP(UTF8(CanonicalJson(meta_extra)))
 * where
 *   meta_extra = {sender, receiver, session, ts, trust_score, aotbc, round}
 * and signature = Ed25519(ring.device key, canonExtra). The extra message is
 * signed by the owner of the weak tap (sender device for a weak Tap1,
 * receiver device for a weak Tap2).
 *
 * Honest scope: the extra round binds fresh challenges, nonces, transcript
 * hashes and a fresh self-reported measurement into a signed exchange that
 * both sides must verify before deriving keys. It is a liveness/freshness and
 * transcript-binding control, not a relay-distance or clone proof; AOTBC
 * inputs remain device-reported measurements. The transcript hash is bound
 * into the master-key HKDF info so stripping the extra round yields different
 * keys and breaks every MAC/GCM check.
 */
data class TapExtraV3(
    val tag: String = V3.TAP_EXTRA_TAG,
    val senderId: String,
    val ring: Ring,
    val extraNonce: ByteArray,
    val extraChallenge: ByteArray,
    val tap1Hash: ByteArray,
    val tap2Hash: ByteArray,
    val meta: Map<String, Any?>,
    val signature: ByteArray,
    val version: Int = V3.EXTRA_VERSION
) {
    fun canonExtra(): ByteArray {
        if (version != V3.EXTRA_VERSION) throw LetheException.TapError("unsupported tap_extra version: $version")
        if (tag != V3.TAP_EXTRA_TAG) throw LetheException.TapError("unknown tap_extra tag: $tag")
        if (senderId.isBlank()) throw LetheException.TapError("extra sender_id must not be empty")
        if (extraNonce.size != V2.NONCE_BYTES) throw LetheException.TapError("extra_nonce must be 16 bytes")
        if (extraChallenge.size != V2.CHALLENGE_BYTES) {
            throw LetheException.TapError("extra_challenge must be 32 bytes")
        }
        if (tap1Hash.size != 32 || tap2Hash.size != 32) {
            throw LetheException.TapError("tap1_hash/tap2_hash must be 32 bytes")
        }
        val metaJson = try {
            CanonicalJsonV2.encode(meta)
        } catch (e: Exception) {
            throw LetheException.TapError("extra meta is not canonical JSON: ${e.message}", e)
        }
        return V2.concat(
            V3.EXTRA_BYTES,
            byteArrayOf(0),
            V2.lp(V2.utf8(tag)),
            V2.lp(V2.utf8(senderId)),
            ring.pack(),
            extraNonce,
            extraChallenge,
            tap1Hash,
            tap2Hash,
            V2.lp(V2.utf8(metaJson))
        )
    }

    /** Verify the device signature under the key bound into the carried ring. */
    fun verify(): Boolean = try {
        signature.size == V2.SIGNATURE_BYTES &&
            Crypto.ed25519Verify(ring.devicePub, canonExtra(), signature)
    } catch (_: Exception) {
        false
    }

    val round: Int get() = (meta["round"] as Number).toInt()

    fun toTransportMap(): Map<String, Any?> = linkedMapOf(
        "version" to version,
        "tag" to tag,
        "sender_id" to senderId,
        "ring" to ring.pack().toBase64(),
        "extra_nonce" to extraNonce.toBase64(),
        "extra_challenge" to extraChallenge.toBase64(),
        "tap1_hash" to tap1Hash.toBase64(),
        "tap2_hash" to tap2Hash.toBase64(),
        "meta" to meta,
        "signature" to signature.toBase64()
    )

    fun toJson(): String = CanonicalJsonV2.encode(toTransportMap())

    companion object {
        fun fromJson(json: String): TapExtraV3 = TapCodecV3Extra.fromJson(json)
    }
}

/** Strict codec/validator for TapExtraV3 and its meta. */
object TapCodecV3Extra {
    private val SESSION_RE = Regex("^[0-9a-f]{32}$")
    private val META_KEYS = setOf("sender", "receiver", "session", "ts", "trust_score", "aotbc", "round")
    private val TRANSPORT_KEYS = setOf(
        "version", "tag", "sender_id", "ring", "extra_nonce", "extra_challenge",
        "tap1_hash", "tap2_hash", "meta", "signature"
    )

    fun tapHash(tap: TapMessageV2): ByteArray = tap.canonV2().sha256()

    /** Validate `meta_extra` types/ranges/score consistency without hard gates. */
    internal fun validateExtraMeta(meta: Map<String, Any?>) {
        for (key in meta.keys) {
            if (key !in META_KEYS) throw LetheException.TapError("unknown tap_extra meta field: $key")
        }
        for (key in META_KEYS) {
            if (!meta.containsKey(key)) throw LetheException.TapError("tap_extra meta missing field: $key")
        }
        val sender = meta["sender"] as? String
            ?: throw LetheException.TapError("extra meta.sender must be a string")
        val receiver = meta["receiver"] as? String
            ?: throw LetheException.TapError("extra meta.receiver must be a string")
        if (sender.isBlank() || receiver.isBlank()) {
            throw LetheException.TapError("extra meta sender/receiver labels must not be empty")
        }
        val session = meta["session"] as? String
            ?: throw LetheException.TapError("extra meta.session must be a string")
        if (!SESSION_RE.matches(session)) {
            throw LetheException.TapError("extra meta.session must be 32 lowercase hex characters")
        }
        val tsRaw = meta["ts"]
        if (tsRaw !is Number) throw LetheException.TapError("extra meta.ts must be an integer")
        val tsDouble = tsRaw.toDouble()
        if (!tsDouble.isFinite() || tsDouble != floor(tsDouble) ||
            tsDouble < Long.MIN_VALUE.toDouble() || tsDouble > Long.MAX_VALUE.toDouble()
        ) {
            throw LetheException.TapError("extra meta.ts must be an integer")
        }
        val trustRaw = meta["trust_score"]
        if (trustRaw !is Number) throw LetheException.TapError("extra meta.trust_score must be a number")
        val trust = trustRaw.toDouble()
        if (!trust.isFinite() || trust < 0.0 || trust > 1.0) {
            throw LetheException.TapError("extra meta.trust_score must be within [0, 1]")
        }
        val roundRaw = meta["round"]
        if (roundRaw !is Number) throw LetheException.TapError("extra meta.round must be an integer")
        val roundDouble = roundRaw.toDouble()
        if (!roundDouble.isFinite() || roundDouble != floor(roundDouble) ||
            roundDouble < 1.0 || roundDouble > V3.MAX_EXTRA_ROUNDS.toDouble()
        ) {
            throw LetheException.TapError(
                "extra meta.round must be an integer in [1, ${V3.MAX_EXTRA_ROUNDS}]"
            )
        }
        val aotbcMap = meta["aotbc"] as? Map<*, *>
            ?: throw LetheException.TapError("extra meta.aotbc must be an object")
        val converted = LinkedHashMap<String, Any?>()
        for ((k, v) in aotbcMap) {
            val key = k as? String ?: throw LetheException.TapError("extra meta.aotbc keys must be strings")
            converted[key] = v
        }
        val input = AotbcInput.fromMap(converted)
        val score = try {
            input.score()
        } catch (e: LetheException.TapError) {
            throw LetheException.TapError("extra AOTBC metadata invalid: ${e.message}", e)
        }
        if (abs(score - trust) >= 0.0005) {
            throw LetheException.TapError("extra AOTBC score does not match trust_score")
        }
    }

    fun signExtra(
        senderId: String,
        identity: Ed25519Signer,
        ring: Ring,
        extraNonce: ByteArray,
        extraChallenge: ByteArray,
        tap1Hash: ByteArray,
        tap2Hash: ByteArray,
        meta: Map<String, Any?>
    ): TapExtraV3 {
        if (senderId.isBlank()) throw LetheException.TapError("extra sender_id must not be empty")
        if (extraNonce.size != V2.NONCE_BYTES) throw LetheException.TapError("extra_nonce must be 16 bytes")
        if (extraChallenge.size != V2.CHALLENGE_BYTES) {
            throw LetheException.TapError("extra_challenge must be 32 bytes")
        }
        if (tap1Hash.size != 32 || tap2Hash.size != 32) {
            throw LetheException.TapError("tap1_hash/tap2_hash must be 32 bytes")
        }
        validateExtraMeta(meta)
        if (meta["sender"] != senderId) {
            throw LetheException.TapError("extra meta.sender must equal sender_id")
        }
        val unsigned = TapExtraV3(
            senderId = senderId,
            ring = ring,
            extraNonce = extraNonce.copyOf(),
            extraChallenge = extraChallenge.copyOf(),
            tap1Hash = tap1Hash.copyOf(),
            tap2Hash = tap2Hash.copyOf(),
            meta = meta,
            signature = ByteArray(0)
        )
        val signature = try {
            identity.sign(unsigned.canonExtra())
        } catch (e: Exception) {
            throw LetheException.TapError("extra device signing failed: ${e.message}", e)
        }
        if (signature.size != V2.SIGNATURE_BYTES) {
            throw LetheException.TapError("extra signature must be 64 bytes")
        }
        return unsigned.copy(signature = signature)
    }

    fun fromJson(json: String): TapExtraV3 {
        try {
            return fromJsonObject(JSONObject(json))
        } catch (e: LetheException.TapError) {
            throw e
        } catch (e: Exception) {
            throw LetheException.TapError("tap_extra unreadable: ${e.message}", e)
        }
    }

    fun fromJsonObject(obj: JSONObject): TapExtraV3 {
        try {
            val keys = LinkedHashSet<String>()
            val iter = obj.keys()
            while (iter.hasNext()) keys += iter.next()
            for (key in keys) {
                if (key !in TRANSPORT_KEYS) throw LetheException.TapError("unknown tap_extra field: $key")
            }
            for (key in TRANSPORT_KEYS) {
                if (!obj.has(key)) throw LetheException.TapError("tap_extra missing field: $key")
            }
            val version = strictInt(obj.opt("version"), "version")
            if (version != V3.EXTRA_VERSION) {
                throw LetheException.TapError("unsupported tap_extra version: $version")
            }
            val tag = obj.opt("tag") as? String
                ?: throw LetheException.TapError("tap_extra tag must be a string")
            if (tag != V3.TAP_EXTRA_TAG) throw LetheException.TapError("unknown tap_extra tag: $tag")
            val senderId = obj.opt("sender_id") as? String
                ?: throw LetheException.TapError("tap_extra sender_id must be a string")
            if (senderId.isBlank()) throw LetheException.TapError("tap_extra sender_id must not be empty")
            val ringBlob = decodeBase64(obj.opt("ring"), "ring")
            if (ringBlob.size != Ring.PACKED_BYTES) {
                throw LetheException.TapError("tap_extra ring must be 128 bytes")
            }
            val ring = try {
                Ring.unpack(ringBlob)
            } catch (e: LetheException.RingError) {
                throw LetheException.TapError("tap_extra ring invalid: ${e.message}", e)
            }
            val extraNonce = decodeBase64(obj.opt("extra_nonce"), "extra_nonce")
            val extraChallenge = decodeBase64(obj.opt("extra_challenge"), "extra_challenge")
            val tap1Hash = decodeBase64(obj.opt("tap1_hash"), "tap1_hash")
            val tap2Hash = decodeBase64(obj.opt("tap2_hash"), "tap2_hash")
            val signature = decodeBase64(obj.opt("signature"), "signature")
            if (extraNonce.size != V2.NONCE_BYTES) throw LetheException.TapError("extra_nonce must be 16 bytes")
            if (extraChallenge.size != V2.CHALLENGE_BYTES) {
                throw LetheException.TapError("extra_challenge must be 32 bytes")
            }
            if (tap1Hash.size != 32 || tap2Hash.size != 32) {
                throw LetheException.TapError("tap1_hash/tap2_hash must be 32 bytes")
            }
            if (signature.size != V2.SIGNATURE_BYTES) {
                throw LetheException.TapError("extra signature must be 64 bytes")
            }
            val metaObj = obj.opt("meta") as? JSONObject
                ?: throw LetheException.TapError("tap_extra meta must be a JSON object")
            val meta = jsonObjectToMap(metaObj)
            validateExtraMeta(meta)
            if (meta["sender"] != senderId) {
                throw LetheException.TapError("extra meta.sender must equal sender_id")
            }
            return TapExtraV3(
                tag = tag,
                senderId = senderId,
                ring = ring,
                extraNonce = extraNonce,
                extraChallenge = extraChallenge,
                tap1Hash = tap1Hash,
                tap2Hash = tap2Hash,
                meta = meta,
                signature = signature,
                version = version
            )
        } catch (e: LetheException.TapError) {
            throw e
        } catch (e: Exception) {
            throw LetheException.TapError("tap_extra unreadable: ${e.message}", e)
        }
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
        if (value !is Number) throw LetheException.TapError("$name must be an integer")
        val d = value.toDouble()
        if (!d.isFinite() || d != floor(d) || d < Int.MIN_VALUE.toDouble() || d > Int.MAX_VALUE.toDouble()) {
            throw LetheException.TapError("$name must be an integer")
        }
        return d.toInt()
    }
}

/**
 * Unsigned fresh extra-round request sent by the verifying side over the peer
 * link (FrameType EXTRA). Its challenge/hashes/round are echoed inside the
 * signed TapExtra, so tampering with the request is detected by verification.
 */
data class ExtraChallengeV3(
    val forTap: String,
    val sessionId: ByteArray,
    val challenge: ByteArray,
    val tap1Hash: ByteArray,
    val tap2Hash: ByteArray,
    val round: Int
) {
    init {
        if (forTap != "tap1" && forTap != "tap2") {
            throw LetheException.TapError("extra challenge for must be tap1 or tap2")
        }
        if (sessionId.size != V2.SESSION_ID_BYTES) throw LetheException.TapError("session id must be 16 bytes")
        if (challenge.size != V2.CHALLENGE_BYTES) throw LetheException.TapError("challenge must be 32 bytes")
        if (tap1Hash.size != 32 || tap2Hash.size != 32) {
            throw LetheException.TapError("tap hashes must be 32 bytes")
        }
        if (round < 1 || round > V3.MAX_EXTRA_ROUNDS) {
            throw LetheException.TapError("extra round must be in [1, ${V3.MAX_EXTRA_ROUNDS}]")
        }
    }

    fun toTransportMap(): Map<String, Any?> = linkedMapOf(
        "kind" to "extra_request",
        "for" to forTap,
        "session" to sessionId.toHex(),
        "challenge" to challenge.toBase64(),
        "tap1_hash" to tap1Hash.toBase64(),
        "tap2_hash" to tap2Hash.toBase64(),
        "round" to round
    )

    fun toJson(): String = CanonicalJsonV2.encode(toTransportMap())

    companion object {
        private val KEYS = setOf("kind", "for", "session", "challenge", "tap1_hash", "tap2_hash", "round")

        fun make(
            forTap: String,
            sessionId: ByteArray,
            tap1: TapMessageV2,
            tap2: TapMessageV2,
            round: Int,
            challenge: ByteArray = Crypto.randomBytes(V2.CHALLENGE_BYTES)
        ): ExtraChallengeV3 = ExtraChallengeV3(
            forTap = forTap,
            sessionId = sessionId.copyOf(),
            challenge = challenge.copyOf(),
            tap1Hash = TapCodecV3Extra.tapHash(tap1),
            tap2Hash = TapCodecV3Extra.tapHash(tap2),
            round = round
        )

        fun parseJson(json: String): ExtraChallengeV3 {
            try {
                return parse(JSONObject(json))
            } catch (e: LetheException.TapError) {
                throw e
            } catch (e: Exception) {
                throw LetheException.TapError("extra request unreadable: ${e.message}", e)
            }
        }

        fun parse(obj: JSONObject): ExtraChallengeV3 {
            val keys = LinkedHashSet<String>()
            val iter = obj.keys()
            while (iter.hasNext()) keys += iter.next()
            if (keys != KEYS) throw LetheException.TapError("extra request has missing or unknown fields")
            if (obj.optString("kind") != "extra_request") {
                throw LetheException.TapError("unexpected extra request kind")
            }
            val forTap = obj.optString("for")
            val sessionHex = obj.optString("session")
            if (!isLowerHex(sessionHex, V2.SESSION_ID_BYTES * 2)) {
                throw LetheException.TapError("extra request session must be 32 lowercase hex characters")
            }
            val roundRaw = obj.opt("round")
            if (roundRaw !is Number) throw LetheException.TapError("extra request round must be an integer")
            val roundDouble = roundRaw.toDouble()
            if (!roundDouble.isFinite() || roundDouble != floor(roundDouble)) {
                throw LetheException.TapError("extra request round must be an integer")
            }
            fun b64(name: String): ByteArray {
                val text = obj.opt(name) as? String
                    ?: throw LetheException.TapError("extra request $name must be a base64 string")
                return try {
                    text.base64ToBytes()
                } catch (e: Exception) {
                    throw LetheException.TapError("invalid base64 field $name", e)
                }
            }
            return ExtraChallengeV3(
                forTap = forTap,
                sessionId = sessionHex.hexToBytes(),
                challenge = b64("challenge"),
                tap1Hash = b64("tap1_hash"),
                tap2Hash = b64("tap2_hash"),
                round = roundDouble.toInt()
            )
        }
    }
}

/** Pending extra-round descriptor exposed to the caller / peer link layer. */
data class ExtraPendingV3(
    val tap1: TapMessageV2,
    val tap2: TapMessageV2,
    val sessionId: ByteArray,
    val peerName: String,
    val peerRing: Ring,
    val tap1Low: Boolean,
    val tap2Low: Boolean,
    /** "tap1" when this device is the receiver (verifies sender's Tap1 extra); "tap2" when sender. */
    val verifierFor: String,
    /** Fresh challenge this device must send to the weak peer, if it is that tap's verifier. */
    val verifierChallenge: ExtraChallengeV3?
) {
    val requiresExtra: Boolean get() = tap1Low || tap2Low

    /** The weak tap direction this device must answer as responder. */
    val responderFor: String get() = if (verifierFor == "tap1") "tap2" else "tap1"
    val responderRequired: Boolean get() = if (responderFor == "tap1") tap1Low else tap2Low

    fun tapFor(direction: String): TapMessageV2 = if (direction == "tap1") tap1 else tap2

    fun ownerIdFor(direction: String): String = tapFor(direction).senderId

    fun ownerRingFor(direction: String): Ring = tapFor(direction).ring
}

sealed class ReceiveOutcomeV3 {
    data class Completed(val result: ReceiveResult) : ReceiveOutcomeV3()
    data class ExtraRequired(
        val pending: ExtraPendingV3,
        val reply: TapMessageV2
    ) : ReceiveOutcomeV3()
}

sealed class CompleteOutcomeV3 {
    data class Completed(val result: CompleteResult) : CompleteOutcomeV3()
    data class ExtraRequired(val pending: ExtraPendingV3) : CompleteOutcomeV3()
}

data class VerifiedExtraV3(
    val extra: TapExtraV3,
    val aotbc: AotbcInput,
    val score: Double,
    val retryRequired: Boolean,
    val nextChallenge: ExtraChallengeV3?,
    val forTap: String
)

data class ExtraCompleteResultV3(
    val keys: SessionKeysV2,
    val sessionId: ByteArray,
    val peerName: String,
    val peerDevicePub: ByteArray,
    val peerRing: Ring,
    val tap1: TapMessageV2,
    val tap2: TapMessageV2,
    val extraHash: ByteArray?,
    val extraMessages: Int,
    val extraUsed: Boolean = extraHash != null
) {
    val masterKey: ByteArray get() = keys.masterKey
    val manifestKey: ByteArray get() = keys.manifestKey
    val receiptKey: ByteArray get() = keys.receiptKey
}
