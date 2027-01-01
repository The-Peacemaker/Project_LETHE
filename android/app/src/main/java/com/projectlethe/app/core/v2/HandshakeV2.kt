package com.projectlethe.app.core.v2

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.X25519KeyPair
import com.projectlethe.app.core.constantTimeEquals
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.wipe
import java.util.Locale
import kotlin.math.abs
import kotlin.math.floor

/**
 * Logical NFC field for v2 tap messages. The v1 TapField carries v1
 * TapMessage values, so v2 uses this parallel interface. Implementations
 * only ever carry signed v2 tap transcripts.
 */
interface TapFieldV2 {
    fun put(message: TapMessageV2)
    fun take(expectedTag: String? = null): TapMessageV2
    fun flush()
}

class InMemoryTapFieldV2 : TapFieldV2 {
    private val messages = LinkedHashMap<String, TapMessageV2>()

    override fun put(message: TapMessageV2) {
        messages[message.tag] = message
    }

    override fun take(expectedTag: String?): TapMessageV2 {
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
    val message: TapMessageV2,
    val sessionId: ByteArray
)

data class ReceiveResult(
    val reply: TapMessageV2,
    val keys: SessionKeysV2,
    val sessionId: ByteArray,
    val peerName: String,
    val peerDevicePub: ByteArray,
    val peerRing: Ring,
    val tap1: TapMessageV2
) {
    val masterKey: ByteArray get() = keys.masterKey
    val manifestKey: ByteArray get() = keys.manifestKey
    val receiptKey: ByteArray get() = keys.receiptKey
}

data class CompleteResult(
    val keys: SessionKeysV2,
    val sessionId: ByteArray,
    val peerName: String,
    val peerDevicePub: ByteArray,
    val peerRing: Ring,
    val tap2: TapMessageV2
) {
    val masterKey: ByteArray get() = keys.masterKey
    val manifestKey: ByteArray get() = keys.manifestKey
    val receiptKey: ByteArray get() = keys.receiptKey
}

/**
 * Phase 3-5 v2 handshake state machine for one device.
 *
 * Wire transcript and key schedule follow docs/PROTOCOL_V2.md §§2-3. The
 * audit order is normative: issuer seal -> tap device signature -> freshness
 * (|now - ts| <= 60) -> replay nonce memory (128 FIFO) -> addressing/sender
 * labels -> AOTBC gate -> remember nonce. The challenge-response is checked
 * in [completeHandshake] with full-transcript binding.
 */
class LetheDeviceV2(
    val name: String,
    val identity: Ed25519Signer,
    val ring: Ring,
    val issuerPub: ByteArray,
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L },
    replaySnapshot: List<String> = emptyList()
) {
    private val seenNonces = LinkedHashMap<String, Boolean>()

    init {
        if (name.isBlank()) throw LetheException.HandshakeError("device label must not be empty")
        if (issuerPub.size != V2.KEY_BYTES) {
            throw LetheException.HandshakeError("issuer public key must be 32 bytes")
        }
        replaySnapshot.takeLast(REPLAY_MEMORY).forEach { seenNonces[it] = true }
    }

    val replayMemory: List<String> get() = seenNonces.keys.toList()

    fun bootstrapTap(
        field: TapFieldV2,
        receiverId: String,
        sessionId: ByteArray = Crypto.randomBytes(V2.SESSION_ID_BYTES),
        aotbc: AotbcInput = DEFAULT_AOTBC
    ): BootstrapResult {
        if (receiverId.isBlank()) throw LetheException.HandshakeError("receiver label must not be empty")
        if (sessionId.size != V2.SESSION_ID_BYTES) {
            throw LetheException.HandshakeError("session id must be 16 bytes")
        }
        val effectiveTrust = try {
            aotbc.score()
        } catch (e: LetheException.TapError) {
            throw LetheException.HandshakeError("AOTBC metadata invalid: ${e.message}")
        }
        val meta = linkedMapOf<String, Any?>(
            "sender" to name,
            "receiver" to receiverId,
            "session" to sessionId.toHex(),
            "ts" to clock(),
            "trust_score" to effectiveTrust,
            "aotbc" to aotbc.asMap()
        )

        val ephemeral = KeysV2.newEphemeral()
        try {
            val message = TapCodecV2.signMessage(
                tag = "tap1",
                senderId = name,
                identity = identity,
                ring = ring,
                ephPub = ephemeral.publicKey,
                nonce = Crypto.randomBytes(V2.NONCE_BYTES),
                challenge = Crypto.randomBytes(V2.CHALLENGE_BYTES),
                meta = meta
            )
            field.put(message)
            return BootstrapResult(ephemeral, message, sessionId.copyOf())
        } catch (e: Throwable) {
            wipe(ephemeral.privateKey)
            throw e
        }
    }

    /**
     * Receiver accepts Tap1, audits it, answers the full-transcript challenge
     * with its own device key and derives its copy of the v2 session keys.
     * [aotbc] is the receiver's measured AOTBC input and is always carried in
     * Tap2's metadata (measured metadata is mandatory; no legacy path).
     */
    fun receiveTap(field: TapFieldV2, aotbc: AotbcInput = DEFAULT_AOTBC): ReceiveResult {
        val msg = field.take("tap1")
        if (msg.tag != "tap1") throw LetheException.HandshakeError("expected a tap1 message")
        audit(msg)
        val receiver = msg.meta["receiver"] as? String
            ?: throw LetheException.HandshakeError("tap is missing a receiver label")
        if (receiver != name) {
            throw LetheException.HandshakeError("tap addressed to '$receiver', not this device ('$name')")
        }
        val senderLabel = msg.meta["sender"] as? String
            ?: throw LetheException.HandshakeError("tap is missing a sender label")
        if (senderLabel != msg.senderId) {
            throw LetheException.HandshakeError("tap sender label does not match signed sender id")
        }
        val sessionHex = msg.meta["session"] as? String
            ?: throw LetheException.HandshakeError("tap is missing a session id")
        val sessionId = parseSessionId(sessionHex)

        val ephemeral = KeysV2.newEphemeral()
        try {
            val tap1Hash = msg.canonV2().sha256()
            val response = try {
                identity.sign(
                    TapCodecV2.canonicalResponse(
                        tap1Hash = tap1Hash,
                        challenge = msg.challenge,
                        receiverId = name,
                        receiverRing = ring,
                        sessionHex = sessionHex
                    )
                )
            } catch (e: Exception) {
                throw LetheException.HandshakeError("device signing failed: ${e.message}")
            }
            if (response.size != V2.SIGNATURE_BYTES) {
                throw LetheException.HandshakeError("challenge response has wrong length")
            }
            val replyTrust = try {
                aotbc.score()
            } catch (e: LetheException.TapError) {
                throw LetheException.HandshakeError("AOTBC metadata invalid: ${e.message}")
            }
            val replyMeta = linkedMapOf<String, Any?>(
                "sender" to name,
                "receiver" to msg.senderId,
                "session" to sessionHex,
                "ts" to clock(),
                "trust_score" to replyTrust,
                "aotbc" to aotbc.asMap()
            )
            val reply = TapCodecV2.signMessage(
                tag = "tap2",
                senderId = name,
                identity = identity,
                ring = ring,
                ephPub = ephemeral.publicKey,
                nonce = Crypto.randomBytes(V2.NONCE_BYTES),
                challenge = msg.challenge,
                meta = replyMeta,
                response = response
            )
            field.put(reply)
            val keys = deriveKeys(ephemeral, msg.ephPub, sessionId)
            return ReceiveResult(
                reply = reply,
                keys = keys,
                sessionId = sessionId,
                peerName = msg.senderId,
                peerDevicePub = msg.ring.devicePub.copyOf(),
                peerRing = msg.ring.copy(),
                tap1 = msg
            )
        } finally {
            wipe(ephemeral.privateKey)
        }
    }

    /**
     * Sender accepts Tap2, verifies the full-transcript challenge response
     * under the answering ring's device key, and derives the same v2 keys.
     */
    fun completeHandshake(
        field: TapFieldV2,
        senderEphemeral: X25519KeyPair,
        original: TapMessageV2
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
            val tap1Hash = original.canonV2().sha256()
            if (!TapCodecV2.verifyResponse(
                    tap1Hash = tap1Hash,
                    challenge = original.challenge,
                    receiverId = msg.senderId,
                    receiverRing = msg.ring,
                    sessionHex = originalSession,
                    response = response
                )
            ) {
                throw LetheException.HandshakeError(
                    "challenge-response failed -- authentication rejected"
                )
            }
            val sessionId = parseSessionId(originalSession)
            val keys = deriveKeys(senderEphemeral, msg.ephPub, sessionId)
            return CompleteResult(
                keys = keys,
                sessionId = sessionId,
                peerName = msg.senderId,
                peerDevicePub = msg.ring.devicePub.copyOf(),
                peerRing = msg.ring.copy(),
                tap2 = msg
            )
        } finally {
            wipe(senderEphemeral.privateKey)
        }
    }

    private fun deriveKeys(
        ephemeral: X25519KeyPair,
        peerPublicKey: ByteArray,
        sessionId: ByteArray
    ): SessionKeysV2 {
        val shared = try {
            Crypto.x25519Shared(ephemeral.privateKey, peerPublicKey)
        } catch (e: LetheException.CryptoError) {
            throw LetheException.HandshakeError(e.message ?: "X25519 key agreement failed")
        }
        return try {
            KeysV2.derive(shared, sessionId)
        } catch (e: LetheException.CryptoError) {
            throw LetheException.HandshakeError(e.message ?: "HKDF failed")
        } finally {
            wipe(shared)
        }
    }

    /**
     * Normative audit order (§2.2): issuer seal -> device signature ->
     * freshness -> replay memory -> addressing/sender labels -> AOTBC gate ->
     * remember nonce. Nonces are remembered only after every gate passes.
     */
    private fun audit(msg: TapMessageV2) {
        if (!msg.ring.verify(issuerPub)) {
            throw LetheException.HandshakeError("ring signature invalid -- not made by LETHE")
        }
        if (!msg.verify()) {
            throw LetheException.HandshakeError("tap signature invalid -- not signed by the ring holder")
        }
        val tsRaw = msg.meta["ts"]
        if (tsRaw !is Number) {
            throw LetheException.HandshakeError("tap is stale -- timestamp outside window")
        }
        val tsDouble = tsRaw.toDouble()
        if (!tsDouble.isFinite() || tsDouble != floor(tsDouble)) {
            throw LetheException.HandshakeError("tap is stale -- timestamp outside window")
        }
        val ts = tsDouble.toLong()
        val now = clock()
        if (abs(now - ts) > V2.TP_WINDOW) {
            throw LetheException.HandshakeError("tap is stale -- timestamp outside window")
        }
        val nonceHex = msg.nonce.toHex()
        if (seenNonces.containsKey(nonceHex)) {
            throw LetheException.HandshakeError("replay detected -- nonce already seen")
        }
        val senderLabel = msg.meta["sender"] as? String
            ?: throw LetheException.HandshakeError("tap is missing a sender label")
        if (senderLabel != msg.senderId) {
            throw LetheException.HandshakeError("tap sender label does not match signed sender id")
        }
        val receiver = msg.meta["receiver"] as? String
            ?: throw LetheException.HandshakeError("tap is missing a receiver label")
        if (receiver.isBlank()) {
            throw LetheException.HandshakeError("tap receiver label must not be empty")
        }
        if (receiver != name) {
            throw LetheException.HandshakeError("tap addressed to '$receiver', not this device ('$name')")
        }
        val session = msg.meta["session"] as? String
            ?: throw LetheException.HandshakeError("tap is missing a session id")
        parseSessionId(session)

        val trustRaw = msg.meta["trust_score"]
        if (trustRaw !is Number) {
            throw LetheException.HandshakeError("AOTBC fail-closed: missing trust score -- tap rejected fail-closed")
        }
        val trust = trustRaw.toDouble()
        if (!trust.isFinite()) {
            throw LetheException.HandshakeError("AOTBC fail-closed: non-finite trust score -- tap rejected fail-closed")
        }
        if (trust < 0.0 || trust > 1.0) {
            throw LetheException.HandshakeError(
                "AOTBC fail-closed: trust_score $trust outside [0, 1] -- tap rejected fail-closed"
            )
        }
        val aotbcRaw = msg.meta["aotbc"]
            ?: throw LetheException.HandshakeError(
                "AOTBC fail-closed: measured meta.aotbc is required -- tap rejected fail-closed"
            )
        val aotbcMap = aotbcRaw as? Map<*, *>
            ?: throw LetheException.HandshakeError("AOTBC fail-closed: malformed aotbc metadata")
        val converted = LinkedHashMap<String, Any?>()
        for ((k, v) in aotbcMap) {
            val key = k as? String
                ?: throw LetheException.HandshakeError("AOTBC fail-closed: malformed aotbc metadata")
            converted[key] = v
        }
        val input = try {
            AotbcInput.fromMap(converted)
        } catch (e: LetheException.TapError) {
            throw LetheException.HandshakeError("AOTBC fail-closed: ${e.message}")
        }
        val score = try {
            input.score()
        } catch (e: LetheException.TapError) {
            throw LetheException.HandshakeError("AOTBC fail-closed: ${e.message}")
        }
        if (abs(score - trust) >= 0.0005) {
            throw LetheException.HandshakeError(
                "AOTBC component mismatch: computed $score != trust_score $trust -- tap rejected fail-closed"
            )
        }
        if (trust < V2.AOTBC_MIN) {
            throw LetheException.HandshakeError(
                "AOTBC fail-closed: trust score ${String.format(Locale.US, "%.2f", trust)} < " +
                    String.format(Locale.US, "%.1f", V2.AOTBC_MIN) +
                    " -- tap rejected fail-closed"
            )
        }
        seenNonces[nonceHex] = true
        while (seenNonces.size > REPLAY_MEMORY) {
            val oldest = seenNonces.keys.first()
            seenNonces.remove(oldest)
        }
    }

    private fun parseSessionId(hex: String): ByteArray {
        if (!isLowerHex(hex, V2.SESSION_ID_BYTES * 2)) {
            throw LetheException.HandshakeError("session id must be 32 lowercase hex characters")
        }
        return hex.hexToBytes()
    }

    companion object {
        const val REPLAY_MEMORY = 128
        val DEFAULT_AOTBC = AotbcInput(420.0, 0.02, 0, true)
    }
}
