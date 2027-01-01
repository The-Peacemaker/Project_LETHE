package com.projectlethe.app.core

import java.nio.charset.StandardCharsets
import java.util.Locale
import kotlin.math.abs

/**
 * A logical NFC field. The reference uses a directory of signed JSON files.
 * The Android POC uses an in-memory field for its guided ceremony (and can
 * persist the same messages as artifacts or QR frames). Only signed tap
 * messages ever cross this interface; file bytes never do.
 */
interface TapField {
    fun put(message: TapMessage)
    fun take(expectedTag: String? = null): TapMessage
    fun flush()
}

class InMemoryTapField : TapField {
    private val messages = LinkedHashMap<String, TapMessage>()

    override fun put(message: TapMessage) {
        messages[message.tag] = message
    }

    override fun take(expectedTag: String?): TapMessage {
        if (expectedTag != null) {
            return messages[expectedTag]
                ?: throw LetheException.TapError(
                    "field holds no $expectedTag -- tap missing or out of order"
                )
        }
        return messages.values.lastOrNull()
            ?: throw LetheException.TapError("field is empty -- no tap detected")
    }

    override fun flush() {
        messages.clear()
    }
}

data class BootstrapResult(
    val ephemeral: X25519KeyPair,
    val message: TapMessage,
    val sessionId: ByteArray
)

data class ReceiveResult(
    val reply: TapMessage,
    val aesKey: ByteArray,
    val sessionId: ByteArray,
    val peerName: String,
    val peerDevicePub: ByteArray,
    val peerRing: Ring,
    val tap1: TapMessage
)

data class CompleteResult(
    val aesKey: ByteArray,
    val sessionId: ByteArray,
    val peerName: String,
    val peerDevicePub: ByteArray,
    val peerRing: Ring,
    val tap2: TapMessage
)

/**
 * Phase 3-5 state machine for one device.
 *
 * The device name is a human label, bound into signed messages but not a
 * cryptographic identity; the ring's Ed25519 device key is the identity.
 *
 * Android hardening over the Python v1 reference (wire format unchanged):
 *  - Tap1's `meta.receiver` must equal this device's name before answering.
 *  - Tap2 must come from the device named as receiver in Tap1.
 *  - A non-finite AOTBC score is rejected fail-closed.
 *  - Replay memory can be persisted by the host (see replayMemory).
 */
class LetheDevice(
    val name: String,
    val identity: Ed25519Signer,
    val ring: Ring,
    val issuerPub: ByteArray,
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L },
    replaySnapshot: List<String> = emptyList()
) {
    private val seenNonces = LinkedHashMap<String, Boolean>()

    init {
        replaySnapshot.takeLast(REPLAY_MEMORY).forEach { seenNonces[it] = true }
    }

    val replayMemory: List<String> get() = seenNonces.keys.toList()

    fun bootstrapTap(
        field: TapField,
        receiverId: String,
        trustScore: Double = 1.0,
        sessionId: ByteArray = Crypto.randomBytes(Keys.SESSION_ID_BYTES)
    ): BootstrapResult {
        if (receiverId.isBlank()) throw LetheException.HandshakeError("receiver label must not be empty")
        if (!trustScore.isFinite()) {
            throw LetheException.HandshakeError("AOTBC trust score must be finite")
        }
        if (sessionId.size != Keys.SESSION_ID_BYTES) {
            throw LetheException.HandshakeError("session id must be 16 bytes")
        }
        val ephemeral = Keys.newEphemeral()
        val meta = linkedMapOf<String, Any?>(
            "receiver" to receiverId,
            "sender" to name,
            "session" to sessionId.toHex(),
            "ts" to clock(),
            "trust_score" to PythonJson.roundTrustScore(trustScore)
        )
        val message = TapCodec.signMessage(
            tag = "tap1",
            senderId = name,
            identity = identity,
            ring = ring,
            ephPub = ephemeral.publicKey,
            nonce = Crypto.randomBytes(16),
            challenge = Crypto.randomBytes(32),
            meta = meta
        )
        field.put(message)
        return BootstrapResult(ephemeral, message, sessionId)
    }

    /**
     * Receiver accepts Tap1, authenticates it, answers the challenge with its
     * Keystore-backed identity, and derives its copy of the session key.
     */
    fun receiveTap(field: TapField): ReceiveResult {
        val msg = field.take("tap1")
        audit(msg)
        val receiver = msg.meta["receiver"] as? String
            ?: throw LetheException.HandshakeError("tap is missing a receiver label")
        if (receiver != name) {
            throw LetheException.HandshakeError(
                "tap addressed to '$receiver', not this device ('$name')"
            )
        }
        val senderLabel = msg.meta["sender"] as? String
            ?: throw LetheException.HandshakeError("tap is missing a sender label")
        if (senderLabel != msg.senderId) {
            throw LetheException.HandshakeError("tap sender label does not match signed sender id")
        }
        val sessionHex = msg.meta["session"] as? String
            ?: throw LetheException.HandshakeError("tap is missing a session id")
        val sessionId = parseSessionId(sessionHex)

        val eph = Keys.newEphemeral()
        try {
            val response = try {
                identity.sign(msg.challenge)
            } catch (e: Exception) {
                throw LetheException.HandshakeError("device signing failed: ${e.message}")
            }
            val replyMeta = linkedMapOf<String, Any?>(
                "sender" to name,
                "receiver" to msg.senderId,
                "session" to sessionHex,
                "ts" to clock(),
                "trust_score" to 1.0
            )
            val reply = TapCodec.signMessage(
                tag = "tap2",
                senderId = name,
                identity = identity,
                ring = ring,
                ephPub = eph.publicKey,
                nonce = Crypto.randomBytes(16),
                challenge = msg.challenge,
                meta = replyMeta,
                response = response
            )
            field.put(reply)
            val aesKey = derive(eph, msg.ephPub, sessionId)
            return ReceiveResult(
                reply = reply,
                aesKey = aesKey,
                sessionId = sessionId,
                peerName = msg.senderId,
                peerDevicePub = msg.ring.devicePub,
                peerRing = msg.ring.copy(),
                tap1 = msg
            )
        } finally {
            eph.privateKey.fill(0)
        }
    }

    /**
     * Sender accepts Tap2, verifies the challenge response under the ring's
     * device key, and derives its identical copy of the session key.
     */
    fun completeHandshake(
        field: TapField,
        senderEphemeral: X25519KeyPair,
        original: TapMessage
    ): CompleteResult {
        val msg = field.take("tap2")
        try {
            if (msg.tag != "tap2") throw LetheException.HandshakeError("expected a tap2 answer")
            val receiverLabel = msg.meta["receiver"] as? String
                ?: throw LetheException.HandshakeError("answer is missing a receiver label")
            if (receiverLabel != name) {
                throw LetheException.HandshakeError("answer addressed to someone else")
            }
            val originalSession = original.meta["session"] as? String
                ?: throw LetheException.HandshakeError("original tap is missing a session")
            if (msg.meta["session"] != originalSession) {
                throw LetheException.HandshakeError("session mismatch -- cross-wired transfer")
            }
            val response = msg.response
                ?: throw LetheException.HandshakeError("peer never answered the challenge")
            if (!constantTimeEquals(msg.challenge, original.challenge)) {
                throw LetheException.HandshakeError("challenge mismatch -- peer signed a different nonce")
            }
            val expectedPeer = original.meta["receiver"] as? String
            if (expectedPeer != msg.senderId) {
                throw LetheException.HandshakeError("answer came from an unexpected sender label")
            }
            val senderLabel = msg.meta["sender"] as? String
            if (senderLabel != msg.senderId) {
                throw LetheException.HandshakeError("answer sender label does not match signed sender id")
            }
            audit(msg)
            if (!Crypto.ed25519Verify(msg.ring.devicePub, original.challenge, response)) {
                throw LetheException.HandshakeError(
                    "challenge-response failed -- authentication rejected"
                )
            }
            val sessionId = parseSessionId(originalSession)
            val aesKey = derive(senderEphemeral, msg.ephPub, sessionId)
            return CompleteResult(
                aesKey = aesKey,
                sessionId = sessionId,
                peerName = msg.senderId,
                peerDevicePub = msg.ring.devicePub,
                peerRing = msg.ring.copy(),
                tap2 = msg
            )
        } finally {
            senderEphemeral.privateKey.fill(0)
        }
    }

    /**
     * Audit gate: issuer seal -> device signature over the transcript ->
     * freshness window -> replay memory -> AOTBC admission threshold.
     * Only after every gate passes is the nonce remembered.
     */
    private fun audit(msg: TapMessage) {
        if (!msg.ring.verify(issuerPub)) {
            throw LetheException.HandshakeError("ring signature invalid -- not made by LETHE")
        }
        if (!msg.verify()) {
            throw LetheException.HandshakeError("tap signature invalid -- not signed by the ring holder")
        }
        val ts = (msg.meta["ts"] as? Number)?.toLong()
            ?: throw LetheException.HandshakeError("tap is stale -- timestamp outside window")
        val now = clock()
        if (abs(now - ts) > TP_WINDOW) {
            throw LetheException.HandshakeError("tap is stale -- timestamp outside window")
        }
        val nonceHex = msg.nonce.toHex()
        if (seenNonces.containsKey(nonceHex)) {
            throw LetheException.HandshakeError("replay detected -- nonce already seen")
        }
        // The reference defaults a missing score to 1.0; an explicit score
        // must be finite and pass the fail-closed admission threshold.
        val trust = (msg.meta["trust_score"] as? Number)?.toDouble() ?: 1.0
        if (!trust.isFinite() || trust < AOTBC_MIN) {
            throw LetheException.HandshakeError(
                "AOTBC: trust score ${String.format(Locale.US, "%.2f", trust)} < " +
                    String.format(Locale.US, "%.1f", AOTBC_MIN) +
                    " -- tap rejected fail-closed (admission gate; no extra round in this build)"
            )
        }
        seenNonces[nonceHex] = true
        while (seenNonces.size > REPLAY_MEMORY) {
            val oldest = seenNonces.keys.first()
            seenNonces.remove(oldest)
        }
    }

    private fun derive(
        ephemeral: X25519KeyPair,
        peerPublicKey: ByteArray,
        sessionId: ByteArray
    ): ByteArray {
        val shared = try {
            Keys.sharedSecret(ephemeral, peerPublicKey)
        } catch (e: LetheException.CryptoError) {
            throw LetheException.HandshakeError(e.message ?: "X25519 key agreement failed")
        }
        return try {
            Keys.deriveAesKey(shared, sessionId)
        } catch (e: LetheException.CryptoError) {
            throw LetheException.HandshakeError(e.message ?: "HKDF failed")
        } finally {
            wipe(shared)
        }
    }

    private fun parseSessionId(hex: String): ByteArray {
        if (hex.length != 32 || !hex.all { it in '0'..'9' || it in 'a'..'f' }) {
            throw LetheException.HandshakeError("session id must be 32 lowercase hex characters")
        }
        return hex.hexToBytes()
    }

    companion object {
        const val TP_WINDOW = 60L          // seconds a tap stays fresh
        const val REPLAY_MEMORY = 128      // nonces remembered per device (FIFO)
        const val AOTBC_MIN = 0.7          // admission gate; never enters HKDF
    }
}

