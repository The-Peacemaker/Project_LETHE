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
    val sessionId: ByteArray,
    /** True when the signed Tap1 scored below 0.70 (valid gates): extra round required. */
    val extraRequired: Boolean = false
)

data class ReceiveResult(
    val reply: TapMessageV2,
    val keys: SessionKeysV2,
    val sessionId: ByteArray,
    val peerName: String,
    val peerDevicePub: ByteArray,
    val peerRing: Ring,
    val tap1: TapMessageV2,
    /** Non-null when an AOTBC extra round was verified and bound into key derivation. */
    val extraHash: ByteArray? = null,
    val extraUsed: Boolean = false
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
    val tap2: TapMessageV2,
    val extraHash: ByteArray? = null,
    val extraUsed: Boolean = false
) {
    val masterKey: ByteArray get() = keys.masterKey
    val manifestKey: ByteArray get() = keys.manifestKey
    val receiptKey: ByteArray get() = keys.receiptKey
}

/**
 * Phase 3-5 v2/v3 handshake state machine for one device.
 *
 * Wire transcript and key schedule follow docs/PROTOCOL_V2.md §§2-3. The
 * audit order is normative: issuer seal -> tap device signature -> freshness
 * (|now - ts| <= 60) -> timestamped replay cache (covers the 60 s freshness
 * window, hard cap 4096; fail closed rather than evicting a live nonce) ->
 * addressing/sender labels -> AOTBC hard gates -> TERA proof verification and
 * peer counter monotonicity -> remember nonce. The challenge-response is
 * checked in [completeHandshake] with full-transcript binding.
 *
 * v3 product behavior implemented here:
 *  - D-TERA: every tap built by this device carries a signed `meta.tera`
 *    proof `{counter, ring_hash16, record}`; auditing verifies the 105-byte
 *    TERA record under the carrying ring, requires the meta counter/hash to
 *    match, rejects counters <= last seen and < pinned baseline, and exposes
 *    the accepted counter through [lastSeenPeerTeraCounter] / callback.
 *    [requireTera] makes a missing meta.tera fail closed (RealSessionV2 and
 *    v3 tests set it; legacy v2-style callers may accept tera-less taps).
 *  - D-AOTBC: a valid tap scoring < 0.70 does not fail closed immediately.
 *    [bootstrapTap] reports `extraRequired`, [receiveTapV3] /
 *    [completeHandshakeV3] return an extra-round request instead of keys, and
 *    a fresh-challenge TapExtraV3 signed by the weak tap's owner must verify
 *    via [receiveExtra] before [completeExtraHandshake] derives keys with the
 *    extra transcript hash bound into HKDF. Hard gates (missing/malformed
 *    aotbc, attestation=false, ranges, score/trust mismatch) still fail
 *    closed immediately. The legacy [receiveTap]/[completeHandshake] wrappers
 *    throw a "fail-closed until verified" error on the extra-required path.
 *
 * Honest scope: the extra round is a signed liveness/transcript-binding
 * control, not relay-distance or clone proof; AOTBC measurements remain
 * self-reported by the signing device. TERA per-tap monotonicity detects
 * sequential clone/rollback, not a simultaneous clone made before the next
 * owner attestation.
 */
class LetheDeviceV2(
    val name: String,
    val identity: Ed25519Signer,
    val ring: Ring,
    val issuerPub: ByteArray,
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L },
    replaySnapshot: List<String> = emptyList(),
    /** v3 product sessions: require meta.tera on every built and audited tap. */
    val requireTera: Boolean = false,
    peerLastSeenTeraCounter: Long? = null,
    peerPinnedTeraCounter: Long? = null,
    private val onPeerTeraCounter: (Long) -> Unit = {},
    extraReplaySnapshot: List<String> = emptyList(),
    private val maxExtraRounds: Int = V3.MAX_EXTRA_ROUNDS
) {
    /**
     * nonceHex -> first-seen Unix seconds. Entries older than [V2.TP_WINDOW]
     * are pruned; duplicates inside the window are rejected; if the cache is
     * still full at [REPLAY_CAPACITY] a new nonce is rejected fail-closed
     * instead of evicting a still-fresh entry.
     */
    private val seenNonces = LinkedHashMap<String, Long>()
    private val seenExtraNonces = LinkedHashMap<String, Long>()

    /** Peer TERA baseline/observations. Updated only after a peer tap passes every audit gate. */
    var lastSeenPeerTeraCounter: Long? = peerLastSeenTeraCounter
        private set
    private val initialPeerLastSeenTeraCounter: Long? = peerLastSeenTeraCounter
    private val pinnedPeerTeraCounter: Long? = peerPinnedTeraCounter
    /** Per-peer-ring accepted counters (the legacy device object can audit several rings). */
    private val peerTeraCounters = HashMap<String, Long>()

    private var autoTeraCounter: Long = 0L

    private class PendingExtraState(
        val role: String,
        val tap1: TapMessageV2,
        val tap2: TapMessageV2,
        val sessionId: ByteArray,
        val peerName: String,
        val peerRing: Ring,
        val ephemeral: X25519KeyPair,
        val tap1Low: Boolean,
        val tap2Low: Boolean,
        val verifierFor: String,
        var verifierChallenge: ExtraChallengeV3?,
        val pendingTeraCounter: Long?,
        val extras: MutableList<TapExtraV3> = ArrayList(),
        val passed: MutableMap<String, Boolean> = LinkedHashMap()
    ) {
        fun toPublic(): ExtraPendingV3 = ExtraPendingV3(
            tap1 = tap1,
            tap2 = tap2,
            sessionId = sessionId.copyOf(),
            peerName = peerName,
            peerRing = peerRing.copy(),
            tap1Low = tap1Low,
            tap2Low = tap2Low,
            verifierFor = verifierFor,
            verifierChallenge = verifierChallenge
        )
    }

    private var pendingExtra: PendingExtraState? = null

    /** True while an AOTBC extra round is required and keys have not been derived yet. */
    val requiresExtra: Boolean
        get() = pendingExtra?.let { it.tap1Low || it.tap2Low } == true

    /** Current extra round number (0 when no extra round is pending). */
    val extraRound: Int
        get() = pendingExtra?.verifierChallenge?.round ?: 0

    init {
        if (name.isBlank()) throw LetheException.HandshakeError("device label must not be empty")
        if (issuerPub.size != V2.KEY_BYTES) {
            throw LetheException.HandshakeError("issuer public key must be 32 bytes")
        }
        if (peerLastSeenTeraCounter != null && peerLastSeenTeraCounter < 0) {
            throw LetheException.HandshakeError("peerLastSeenTeraCounter must be non-negative")
        }
        if (peerPinnedTeraCounter != null && peerPinnedTeraCounter < 0) {
            throw LetheException.HandshakeError("peerPinnedTeraCounter must be non-negative")
        }
        if (maxExtraRounds < 1 || maxExtraRounds > V3.MAX_EXTRA_ROUNDS) {
            throw LetheException.HandshakeError("maxExtraRounds must be in [1, ${V3.MAX_EXTRA_ROUNDS}]")
        }
        val now = clock()
        for (raw in replaySnapshot) {
            val (nonce, seenAt) = parseReplayToken(raw, now)
            if (nonce != null) seenNonces.putIfAbsent(nonce, seenAt)
        }
        for (raw in extraReplaySnapshot) {
            val (nonce, seenAt) = parseReplayToken(raw, now)
            if (nonce != null) seenExtraNonces.putIfAbsent(nonce, seenAt)
        }
        pruneReplay(now)
        pruneExtraReplay(now)
    }

    /**
     * Snapshot for persistence/back-compat: entries are encoded as
     * `"<nonceHex>@<firstSeenSeconds>"`. Plain `"<nonceHex>"` entries are also
     * accepted in replaySnapshot with an implicit timestamp of `clock()`.
     */
    val replayMemory: List<String>
        get() {
            pruneReplay(clock())
            return seenNonces.entries.map { "${it.key}@${it.value}" }
        }

    /** Timestamped view for callers that want to persist nonce -> first-seen. */
    val replayEntries: Map<String, Long>
        get() {
            pruneReplay(clock())
            return LinkedHashMap(seenNonces)
        }

    /** Replay memory for TapExtra extra_nonces (same 60 s window / 4096 cap). */
    val extraReplayMemory: List<String>
        get() {
            pruneExtraReplay(clock())
            return seenExtraNonces.entries.map { "${it.key}@${it.value}" }
        }

    private fun pruneReplay(now: Long) {
        val it = seenNonces.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if (now - entry.value > V2.TP_WINDOW) it.remove()
        }
    }

    private fun pruneExtraReplay(now: Long) {
        val it = seenExtraNonces.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if (now - entry.value > V2.TP_WINDOW) it.remove()
        }
    }

    private fun parseReplayToken(raw: String, now: Long): Pair<String?, Long> {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null to now
        val at = trimmed.indexOf('@')
        val nonce: String
        val ts: Long
        if (at >= 0) {
            nonce = trimmed.substring(0, at)
            ts = trimmed.substring(at + 1).toLongOrNull() ?: now
        } else {
            nonce = trimmed
            ts = now
        }
        if (!isLowerHex(nonce, V2.NONCE_BYTES * 2)) return null to now
        return nonce to ts
    }

    /**
     * Resolve the TERA proof for a tap this device is about to sign. Explicit
     * proofs (from the host's TeraStore / owner ring attestation) are verified
     * against the device ring and its counter/ring_hash must match the signed
     * record. When absent (legacy callers/tests) a real device-signed TERA
     * record is created with the next local auto counter so every tap built by
     * this class still carries a verifiable meta.tera.
     */
    private fun ownTeraProof(explicit: TapTeraProof?): TapTeraProof {
        if (explicit == null) {
            val counter = autoTeraCounter
            if (counter == Long.MAX_VALUE) throw LetheException.HandshakeError("TERA counter overflow")
            val proof = try {
                TapTeraProof.create(ring, identity, counter)
            } catch (e: LetheException) {
                throw LetheException.HandshakeError("TERA self-attestation failed: ${e.message}")
            }
            autoTeraCounter = counter + 1
            return proof
        }
        val parsed = try {
            TeraV2.parseAndVerify(explicit.record, ring)
        } catch (e: Exception) {
            throw LetheException.HandshakeError("TERA fail-closed: own tap TERA proof invalid: ${e.message}")
        }
        if (parsed.counter != explicit.counter) {
            throw LetheException.HandshakeError("TERA fail-closed: own tap TERA counter does not match record")
        }
        if (!parsed.ringHash16.contentEquals(explicit.ringHash16)) {
            throw LetheException.HandshakeError("TERA fail-closed: own tap TERA ring_hash16 does not match record")
        }
        if (explicit.counter >= autoTeraCounter) {
            autoTeraCounter = if (explicit.counter == Long.MAX_VALUE) Long.MAX_VALUE else explicit.counter + 1
        }
        return TapTeraProof(parsed.counter, parsed.ringHash16.copyOf(), explicit.record.copyOf())
    }

    private fun peerTeraKey(peerRing: Ring): String = peerRing.pack().toHex()

    private fun commitTera(peerRing: Ring, counter: Long?) {
        if (counter == null) return
        val key = peerTeraKey(peerRing)
        val last = peerTeraCounters[key] ?: initialPeerLastSeenTeraCounter
        if (last != null && counter <= last) return
        peerTeraCounters[key] = counter
        lastSeenPeerTeraCounter = counter
        onPeerTeraCounter(counter)
    }

    fun bootstrapTap(
        field: TapFieldV2,
        receiverId: String,
        sessionId: ByteArray = Crypto.randomBytes(V2.SESSION_ID_BYTES),
        aotbc: AotbcInput,
        tapTera: TapTeraProof? = null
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
        val teraProof = ownTeraProof(tapTera)
        val meta = linkedMapOf<String, Any?>(
            "sender" to name,
            "receiver" to receiverId,
            "session" to sessionId.toHex(),
            "ts" to clock(),
            "trust_score" to effectiveTrust,
            "aotbc" to aotbc.asMap(),
            "tera" to teraProof.toMetaMap()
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
                meta = meta,
                requireTera = true
            )
            field.put(message)
            return BootstrapResult(
                ephemeral,
                message,
                sessionId.copyOf(),
                extraRequired = effectiveTrust < V2.AOTBC_MIN
            )
        } catch (e: Throwable) {
            wipe(ephemeral.privateKey)
            throw e
        }
    }

    /**
     * Receiver accepts Tap1, audits it, answers the full-transcript challenge
     * with its own device key. If both taps score >= 0.70 the v2/v3 keys are
     * derived immediately and a completed result is returned. If either tap
     * scored below 0.70 (with valid hard gates) Tap2 is still emitted but NO
     * keys are derived; an [ReceiveOutcomeV3.ExtraRequired] describes the
     * pending signed extra round.
     */
    fun receiveTapV3(field: TapFieldV2, aotbc: AotbcInput, tapTera: TapTeraProof? = null): ReceiveOutcomeV3 {
        val msg = field.take("tap1")
        if (msg.tag != "tap1") throw LetheException.HandshakeError("expected a tap1 message")
        val info = audit(msg)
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
        val tap1Low = info.trust < V2.AOTBC_MIN

        val replyTrust = try {
            aotbc.score()
        } catch (e: LetheException.TapError) {
            throw LetheException.HandshakeError("AOTBC metadata invalid: ${e.message}")
        }
        val tap2Low = replyTrust < V2.AOTBC_MIN
        val teraProof = ownTeraProof(tapTera)

        val ephemeral = KeysV2.newEphemeral()
        var keepEphemeral = false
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
            val replyMeta = linkedMapOf<String, Any?>(
                "sender" to name,
                "receiver" to msg.senderId,
                "session" to sessionHex,
                "ts" to clock(),
                "trust_score" to replyTrust,
                "aotbc" to aotbc.asMap(),
                "tera" to teraProof.toMetaMap()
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
                response = response,
                requireTera = true
            )
            field.put(reply)
            if (!tap1Low && !tap2Low) {
                commitTera(msg.ring, info.teraCounter)
                val keys = deriveKeys(ephemeral, msg.ephPub, sessionId, null)
                return ReceiveOutcomeV3.Completed(
                    ReceiveResult(
                        reply = reply,
                        keys = keys,
                        sessionId = sessionId,
                        peerName = msg.senderId,
                        peerDevicePub = msg.ring.devicePub.copyOf(),
                        peerRing = msg.ring.copy(),
                        tap1 = msg,
                        extraHash = null,
                        extraUsed = false
                    )
                )
            }
            // Extra round required: no keys yet; keep the reply ephemeral alive
            // inside the pending state until the signed extra exchange verifies.
            val challenge = if (tap1Low) {
                ExtraChallengeV3.make("tap1", sessionId, msg, reply, 1)
            } else {
                null
            }
            val pending = PendingExtraState(
                role = "receiver",
                tap1 = msg,
                tap2 = reply,
                sessionId = sessionId,
                peerName = msg.senderId,
                peerRing = msg.ring.copy(),
                ephemeral = ephemeral,
                tap1Low = tap1Low,
                tap2Low = tap2Low,
                verifierFor = "tap1",
                verifierChallenge = challenge,
                pendingTeraCounter = info.teraCounter
            )
            pendingExtra = pending
            keepEphemeral = true
            return ReceiveOutcomeV3.ExtraRequired(pending.toPublic(), reply)
        } finally {
            if (!keepEphemeral) wipe(ephemeral.privateKey)
        }
    }

    /**
     * Receiver accepts Tap1, audits it, answers the full-transcript challenge
     * with its own device key and derives its copy of the session keys.
     * [aotbc] is the receiver's measured AOTBC input and is always carried in
     * Tap2's metadata. If a valid score < 0.70 requires the signed extra
     * round, this legacy wrapper throws; use [receiveTapV3] and the extra APIs.
     */
    fun receiveTap(field: TapFieldV2, aotbc: AotbcInput, tapTera: TapTeraProof? = null): ReceiveResult {
        return when (val outcome = receiveTapV3(field, aotbc, tapTera)) {
            is ReceiveOutcomeV3.Completed -> outcome.result
            is ReceiveOutcomeV3.ExtraRequired -> throw LetheException.HandshakeError(
                "AOTBC extra verification required: tap score below 0.70 -- complete signed extra round (fail-closed until verified)"
            )
        }
    }

    /**
     * Sender (or any device that owns the weak tap) creates the signed
     * TapExtraV3 answering [challenge]. [aotbc] must be a fresh measured
     * input; hard-gate violations fail closed immediately. A valid score
     * below 0.70 on rounds < max returns a signed message (the verifier will
     * request another fresh round); at the final round it fails closed.
     */
    fun bootstrapExtra(
        challenge: ExtraChallengeV3,
        tap1: TapMessageV2,
        tap2: TapMessageV2,
        aotbc: AotbcInput
    ): TapExtraV3 = createExtra(challenge, tap1, tap2, aotbc)

    fun createExtra(
        challenge: ExtraChallengeV3,
        tap1: TapMessageV2,
        tap2: TapMessageV2,
        aotbc: AotbcInput
    ): TapExtraV3 {
        val sessionHex = tap1.meta["session"] as? String
            ?: throw LetheException.HandshakeError("tap1 is missing a session id")
        val sessionId = parseSessionId(sessionHex)
        if (tap2.meta["session"] != sessionHex) {
            throw LetheException.HandshakeError("session mismatch -- cross-wired transfer")
        }
        if (!constantTimeEquals(challenge.sessionId, sessionId)) {
            throw LetheException.HandshakeError("extra challenge session mismatch")
        }
        val ownerTap = if (challenge.forTap == "tap1") tap1 else tap2
        if (!ring.pack().contentEquals(ownerTap.ring.pack()) || name != ownerTap.senderId) {
            throw LetheException.HandshakeError(
                "extra challenge targets ${challenge.forTap}, which this device did not create"
            )
        }
        if (!constantTimeEquals(challenge.tap1Hash, TapCodecV3Extra.tapHash(tap1)) ||
            !constantTimeEquals(challenge.tap2Hash, TapCodecV3Extra.tapHash(tap2))
        ) {
            throw LetheException.HandshakeError("extra challenge transcript hash mismatch")
        }
        val score = try {
            aotbc.requireAdmissionGates()
            aotbc.score()
        } catch (e: LetheException.TapError) {
            throw LetheException.HandshakeError(e.message ?: "AOTBC fail-closed: extra gates failed")
        }
        if (score < V3.EXTRA_MIN && challenge.round >= maxExtraRounds) {
            throw LetheException.HandshakeError(
                "AOTBC extra fail-closed: score below 0.70 after max extra rounds"
            )
        }
        val receiverLabel = ownerTap.meta["receiver"] as? String
            ?: throw LetheException.HandshakeError("tap is missing a receiver label")
        val meta = linkedMapOf<String, Any?>(
            "sender" to name,
            "receiver" to receiverLabel,
            "session" to sessionHex,
            "ts" to clock(),
            "trust_score" to score,
            "aotbc" to aotbc.asMap(),
            "round" to challenge.round
        )
        val extra = TapCodecV3Extra.signExtra(
            senderId = name,
            identity = identity,
            ring = ring,
            extraNonce = Crypto.randomBytes(V2.NONCE_BYTES),
            extraChallenge = challenge.challenge,
            tap1Hash = challenge.tap1Hash,
            tap2Hash = challenge.tap2Hash,
            meta = meta
        )
        val pending = pendingExtra
        if (pending != null) {
            if (!constantTimeEquals(pending.sessionId, sessionId)) {
                throw LetheException.HandshakeError("extra session mismatch")
            }
            if (challenge.forTap != pending.responderFor()) {
                throw LetheException.HandshakeError("extra challenge direction mismatch")
            }
            if (pending.extras.none { it.canonExtra().contentEquals(extra.canonExtra()) }) {
                pending.extras.add(extra)
            }
            pending.passed[challenge.forTap] = score >= V3.EXTRA_MIN
        }
        return extra
    }

    /**
     * Verify a peer TapExtraV3 for the pending extra round. Caller passes the
     * fresh challenge it issued. Every check is fail-closed: issuer seal, ring
     * pin/ownership, signature, freshness, extra-nonce replay, labels,
     * session/round/challenge, both tap transcript hashes, AOTBC hard gates,
     * score/trust consistency and max-round policy. Returns the verified score
     * and, when the extra score is still < 0.70 with rounds remaining, the
     * next fresh challenge to send to the peer.
     */
    fun receiveExtra(
        extra: TapExtraV3,
        challenge: ExtraChallengeV3,
        tap1: TapMessageV2,
        tap2: TapMessageV2,
        expectedSignerRing: Ring? = null
    ): VerifiedExtraV3 {
        val pending = pendingExtra
            ?: throw LetheException.HandshakeError("no pending extra handshake -- fail-closed")
        if (!pending.tap1.canonV2().contentEquals(tap1.canonV2()) ||
            !pending.tap2.canonV2().contentEquals(tap2.canonV2())
        ) {
            throw LetheException.HandshakeError("extra tap binding does not match the pending handshake")
        }
        if (challenge.forTap != pending.verifierFor) {
            throw LetheException.HandshakeError(
                "extra challenge direction mismatch: this device verifies ${pending.verifierFor}"
            )
        }
        val pendingLow = if (pending.verifierFor == "tap1") pending.tap1Low else pending.tap2Low
        if (!pendingLow) {
            throw LetheException.HandshakeError("no extra round is required for ${pending.verifierFor}")
        }
        val outstanding = pending.verifierChallenge
            ?: throw LetheException.HandshakeError("no outstanding extra challenge -- fail-closed")
        if (challenge.round != outstanding.round ||
            !constantTimeEquals(challenge.challenge, outstanding.challenge) ||
            !constantTimeEquals(challenge.tap1Hash, outstanding.tap1Hash) ||
            !constantTimeEquals(challenge.tap2Hash, outstanding.tap2Hash) ||
            !constantTimeEquals(challenge.sessionId, outstanding.sessionId) ||
            challenge.forTap != outstanding.forTap
        ) {
            throw LetheException.HandshakeError("extra challenge mismatch -- stale or replayed challenge")
        }
        val expectedRing = if (challenge.forTap == "tap1") tap1.ring else tap2.ring
        val expectedOwner = if (challenge.forTap == "tap1") tap1.senderId else tap2.senderId
        if (expectedSignerRing != null && !expectedSignerRing.pack().contentEquals(expectedRing.pack())) {
            throw LetheException.HandshakeError("extra expected ring does not match the tap owner ring")
        }
        if (extra.tag != V3.TAP_EXTRA_TAG || extra.version != V3.EXTRA_VERSION) {
            throw LetheException.HandshakeError("unexpected tap_extra tag/version")
        }
        if (!extra.ring.pack().contentEquals(expectedRing.pack()) || extra.senderId != expectedOwner) {
            throw LetheException.HandshakeError("extra signer is not the ${challenge.forTap} owner")
        }
        if (!extra.ring.verify(issuerPub)) {
            throw LetheException.HandshakeError("extra ring issuer seal invalid -- not made by LETHE")
        }
        if (!extra.verify()) {
            throw LetheException.HandshakeError("extra device signature invalid -- not signed by the ring holder")
        }
        val tsRaw = extra.meta["ts"] as? Number
            ?: throw LetheException.HandshakeError("tap_extra is stale -- timestamp outside window")
        val tsDouble = tsRaw.toDouble()
        if (!tsDouble.isFinite() || tsDouble != floor(tsDouble)) {
            throw LetheException.HandshakeError("tap_extra is stale -- timestamp outside window")
        }
        val ts = tsDouble.toLong()
        val now = clock()
        if (abs(now - ts) > V2.TP_WINDOW) {
            throw LetheException.HandshakeError("tap_extra is stale -- timestamp outside window")
        }
        pruneExtraReplay(now)
        val nonceHex = extra.extraNonce.toHex()
        if (seenExtraNonces.containsKey(nonceHex)) {
            throw LetheException.HandshakeError("tap_extra replay detected -- extra nonce already seen")
        }
        val sessionHex = tap1.meta["session"] as? String
            ?: throw LetheException.HandshakeError("tap1 is missing a session id")
        if (tap2.meta["session"] != sessionHex || extra.meta["session"] != sessionHex ||
            !constantTimeEquals(parseSessionId(sessionHex), pending.sessionId)
        ) {
            throw LetheException.HandshakeError("extra session mismatch")
        }
        if (extra.meta["sender"] != extra.senderId) {
            throw LetheException.HandshakeError("extra sender label mismatch")
        }
        if (extra.meta["receiver"] != name) {
            throw LetheException.HandshakeError("extra receiver label mismatch")
        }
        if (extra.round != challenge.round) {
            throw LetheException.HandshakeError("extra round mismatch")
        }
        if (!constantTimeEquals(extra.extraChallenge, challenge.challenge)) {
            throw LetheException.HandshakeError("extra challenge mismatch -- stale or replayed challenge")
        }
        if (!constantTimeEquals(extra.tap1Hash, TapCodecV3Extra.tapHash(tap1)) ||
            !constantTimeEquals(extra.tap2Hash, TapCodecV3Extra.tapHash(tap2))
        ) {
            throw LetheException.HandshakeError("extra transcript hash does not match tap1/tap2")
        }
        val aotbcMap = extra.meta["aotbc"] as? Map<*, *>
            ?: throw LetheException.HandshakeError("AOTBC fail-closed: extra meta.aotbc is required")
        val converted = LinkedHashMap<String, Any?>()
        for ((k, v) in aotbcMap) {
            val key = k as? String
                ?: throw LetheException.HandshakeError("AOTBC fail-closed: malformed extra aotbc metadata")
            converted[key] = v
        }
        val input = try {
            AotbcInput.fromMap(converted)
        } catch (e: LetheException.TapError) {
            throw LetheException.HandshakeError("AOTBC fail-closed: ${e.message}")
        }
        val score = try {
            input.requireAdmissionGates()
            input.score()
        } catch (e: LetheException.TapError) {
            throw LetheException.HandshakeError(e.message ?: "AOTBC fail-closed: extra admission gates failed")
        }
        val trustRaw = extra.meta["trust_score"]
        if (trustRaw !is Number) {
            throw LetheException.HandshakeError("AOTBC fail-closed: extra trust_score missing")
        }
        val trust = trustRaw.toDouble()
        if (!trust.isFinite() || trust < 0.0 || trust > 1.0) {
            throw LetheException.HandshakeError("AOTBC fail-closed: extra trust_score outside [0, 1]")
        }
        if (abs(score - trust) >= 0.0005) {
            throw LetheException.HandshakeError(
                "AOTBC extra component mismatch: computed $score != trust_score $trust"
            )
        }
        if (score < V3.EXTRA_MIN && challenge.round >= maxExtraRounds) {
            throw LetheException.HandshakeError(
                "AOTBC extra fail-closed: score below 0.70 after max extra rounds"
            )
        }
        pruneExtraReplay(now)
        if (seenExtraNonces.size >= REPLAY_CAPACITY) {
            throw LetheException.HandshakeError(
                "extra replay cache full ($REPLAY_CAPACITY fresh nonces within ${V2.TP_WINDOW}s) -- failing closed"
            )
        }
        seenExtraNonces[nonceHex] = now
        val retry = score < V3.EXTRA_MIN
        val nextChallenge = if (retry) {
            ExtraChallengeV3.make(challenge.forTap, pending.sessionId, tap1, tap2, challenge.round + 1)
        } else {
            null
        }
        pending.verifierChallenge = nextChallenge
        if (pending.extras.none { it.canonExtra().contentEquals(extra.canonExtra()) }) {
            pending.extras.add(extra)
        }
        pending.passed[challenge.forTap] = !retry
        return VerifiedExtraV3(
            extra = extra,
            aotbc = input,
            score = score,
            retryRequired = retry,
            nextChallenge = nextChallenge,
            forTap = challenge.forTap
        )
    }

    /**
     * Sender accepts Tap2, verifies the full-transcript challenge response
     * under the answering ring's device key. Returns completed keys when both
     * taps scored >= 0.70, or an [CompleteOutcomeV3.ExtraRequired] (no keys
     * derived yet) when either valid score was below 0.70.
     */
    fun completeHandshakeV3(
        field: TapFieldV2,
        senderEphemeral: X25519KeyPair,
        original: TapMessageV2
    ): CompleteOutcomeV3 {
        val msg = field.take("tap2")
        var keepEphemeral = false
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
            val info = audit(msg)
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
            val tap1TrustRaw = original.meta["trust_score"]
            if (tap1TrustRaw !is Number) {
                throw LetheException.HandshakeError("original tap is missing trust_score")
            }
            val tap1Trust = tap1TrustRaw.toDouble()
            if (!tap1Trust.isFinite() || tap1Trust < 0.0 || tap1Trust > 1.0) {
                throw LetheException.HandshakeError("original tap trust_score outside [0, 1]")
            }
            val tap1Low = tap1Trust < V2.AOTBC_MIN
            val tap2Low = info.trust < V2.AOTBC_MIN
            if (!tap1Low && !tap2Low) {
                commitTera(msg.ring, info.teraCounter)
                val keys = deriveKeys(senderEphemeral, msg.ephPub, sessionId, null)
                return CompleteOutcomeV3.Completed(
                    CompleteResult(
                        keys = keys,
                        sessionId = sessionId,
                        peerName = msg.senderId,
                        peerDevicePub = msg.ring.devicePub.copyOf(),
                        peerRing = msg.ring.copy(),
                        tap2 = msg,
                        extraHash = null,
                        extraUsed = false
                    )
                )
            }
            val challenge = if (tap2Low) {
                ExtraChallengeV3.make("tap2", sessionId, original, msg, 1)
            } else {
                null
            }
            val pending = PendingExtraState(
                role = "sender",
                tap1 = original,
                tap2 = msg,
                sessionId = sessionId,
                peerName = msg.senderId,
                peerRing = msg.ring.copy(),
                ephemeral = senderEphemeral,
                tap1Low = tap1Low,
                tap2Low = tap2Low,
                verifierFor = "tap2",
                verifierChallenge = challenge,
                pendingTeraCounter = info.teraCounter
            )
            pendingExtra = pending
            keepEphemeral = true
            return CompleteOutcomeV3.ExtraRequired(pending.toPublic())
        } finally {
            if (!keepEphemeral) wipe(senderEphemeral.privateKey)
        }
    }

    /**
     * Sender accepts Tap2, verifies the full-transcript challenge response
     * under the answering ring's device key, and derives the same v2/v3 keys.
     * On the extra-required path this legacy wrapper throws; use
     * [completeHandshakeV3] and the extra APIs instead.
     */
    fun completeHandshake(
        field: TapFieldV2,
        senderEphemeral: X25519KeyPair,
        original: TapMessageV2
    ): CompleteResult {
        return when (val outcome = completeHandshakeV3(field, senderEphemeral, original)) {
            is CompleteOutcomeV3.Completed -> outcome.result
            is CompleteOutcomeV3.ExtraRequired -> throw LetheException.HandshakeError(
                "AOTBC extra verification required: tap score below 0.70 -- complete signed extra round (fail-closed until verified)"
            )
        }
    }

    /**
     * Derive the session keys once every required extra round is verified.
     * Both sides build the same ordered transcript (all tap1-owner extras by
     * round, then all tap2-owner extras by round) and bind it into the
     * master-key HKDF info. Fails closed if a required extra is missing.
     * The peer TERA counter is committed here for pending extra sessions.
     */
    fun completeExtraHandshake(): ExtraCompleteResultV3 {
        val pending = pendingExtra
            ?: throw LetheException.HandshakeError("no pending extra handshake")
        if (pending.tap1Low && pending.passed["tap1"] != true) {
            throw LetheException.HandshakeError("extra verification incomplete for tap1 -- fail-closed")
        }
        if (pending.tap2Low && pending.passed["tap2"] != true) {
            throw LetheException.HandshakeError("extra verification incomplete for tap2 -- fail-closed")
        }
        if (!pending.tap1Low && !pending.tap2Low) {
            throw LetheException.HandshakeError("no extra round required for this handshake")
        }
        val tap1Ring = pending.tap1.ring.pack()
        val tap2Ring = pending.tap2.ring.pack()
        val tap1Extras = pending.extras
            .filter { it.ring.pack().contentEquals(tap1Ring) && it.senderId == pending.tap1.senderId }
            .sortedBy { it.round }
        val tap2Extras = pending.extras
            .filter { it.ring.pack().contentEquals(tap2Ring) && it.senderId == pending.tap2.senderId }
            .sortedBy { it.round }
        val ordered = tap1Extras + tap2Extras
        if (ordered.size != pending.extras.size) {
            throw LetheException.HandshakeError("extra transcript contains unexpected message -- fail-closed")
        }
        if (ordered.isEmpty()) {
            throw LetheException.HandshakeError("extra round required but no TapExtra verified -- fail-closed")
        }
        val extraHash = V3.extraTranscriptHash(ordered.map { it.canonExtra() })
        val peerPublicKey = if (pending.role == "sender") pending.tap2.ephPub else pending.tap1.ephPub
        val keys = deriveKeys(pending.ephemeral, peerPublicKey, pending.sessionId, extraHash)
        commitTera(pending.peerRing, pending.pendingTeraCounter)
        pendingExtra = null
        wipe(pending.ephemeral.privateKey)
        return ExtraCompleteResultV3(
            keys = keys,
            sessionId = pending.sessionId.copyOf(),
            peerName = pending.peerName,
            peerDevicePub = pending.peerRing.devicePub.copyOf(),
            peerRing = pending.peerRing.copy(),
            tap1 = pending.tap1,
            tap2 = pending.tap2,
            extraHash = extraHash,
            extraMessages = ordered.size,
            extraUsed = true
        )
    }

    private fun PendingExtraState.responderFor(): String = if (verifierFor == "tap1") "tap2" else "tap1"

    private fun deriveKeys(
        ephemeral: X25519KeyPair,
        peerPublicKey: ByteArray,
        sessionId: ByteArray,
        extraHash: ByteArray?
    ): SessionKeysV2 {
        val shared = try {
            Crypto.x25519Shared(ephemeral.privateKey, peerPublicKey)
        } catch (e: LetheException.CryptoError) {
            throw LetheException.HandshakeError(e.message ?: "X25519 key agreement failed")
        }
        return try {
            KeysV2.derive(shared, sessionId, extraHash)
        } catch (e: LetheException.CryptoError) {
            throw LetheException.HandshakeError(e.message ?: "HKDF failed")
        } finally {
            wipe(shared)
        }
    }

    private data class AuditInfo(val trust: Double, val teraCounter: Long?)

    /**
     * Normative audit order: issuer seal -> device signature -> freshness ->
     * replay memory -> addressing/sender labels -> AOTBC hard gates / score
     * consistency -> TERA record/counter verification -> replay capacity ->
     * remember nonce. A valid score < 0.70 is returned as trust (caller marks
     * extraRequired); hard-gate failures throw fail-closed. Nonces are
     * remembered only after every base gate passes.
     */
    private fun audit(msg: TapMessageV2): AuditInfo {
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
        pruneReplay(now)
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
        try {
            input.requireAdmissionGates()
        } catch (e: LetheException.TapError) {
            throw LetheException.HandshakeError(e.message ?: "AOTBC fail-closed: admission gates failed")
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
        // Valid gates: score < 0.70 is handled by the caller as extraRequired,
        // NOT as an immediate hard failure.

        // D-TERA: verify signed per-tap TERA proof and peer counter rules.
        var teraCounter: Long? = null
        val teraRaw = msg.meta["tera"]
        if (teraRaw == null) {
            if (requireTera) {
                throw LetheException.HandshakeError("TERA fail-closed: meta.tera is required for v3 taps")
            }
        } else {
            val proof = try {
                TapTeraProof.fromMetaMap(teraRaw)
            } catch (e: LetheException.TapError) {
                throw LetheException.HandshakeError("TERA fail-closed: ${e.message}")
            }
            val record = try {
                TeraV2.parseAndVerify(proof.record, msg.ring)
            } catch (e: Exception) {
                throw LetheException.HandshakeError("TERA fail-closed: ${e.message}")
            }
            if (record.counter != proof.counter) {
                throw LetheException.HandshakeError(
                    "TERA fail-closed: meta.tera.counter does not match record counter"
                )
            }
            if (!record.ringHash16.contentEquals(proof.ringHash16)) {
                throw LetheException.HandshakeError(
                    "TERA fail-closed: meta.tera.ring_hash16 does not match record"
                )
            }
            val lastSeen = peerTeraCounters[peerTeraKey(msg.ring)] ?: initialPeerLastSeenTeraCounter
            if (lastSeen != null && record.counter <= lastSeen) {
                throw LetheException.HandshakeError(
                    "TERA fail-closed: counter replay/rollback rejected (${record.counter} <= last seen $lastSeen)"
                )
            }
            val pinned = pinnedPeerTeraCounter
            if (pinned != null && record.counter < pinned) {
                throw LetheException.HandshakeError(
                    "TERA fail-closed: counter below pinned baseline (${record.counter} < pinned $pinned)"
                )
            }
            teraCounter = record.counter
        }

        // Replay cache is pruned only by age (60 s window), never by evicting
        // a still-fresh nonce. If it is full within the window, fail closed.
        pruneReplay(now)
        if (seenNonces.size >= REPLAY_CAPACITY) {
            throw LetheException.HandshakeError(
                "replay cache full ($REPLAY_CAPACITY fresh nonces within ${V2.TP_WINDOW}s) -- failing closed"
            )
        }
        seenNonces[nonceHex] = now
        return AuditInfo(trust, teraCounter)
    }

    private fun parseSessionId(hex: String): ByteArray {
        if (!isLowerHex(hex, V2.SESSION_ID_BYTES * 2)) {
            throw LetheException.HandshakeError("session id must be 32 lowercase hex characters")
        }
        return hex.hexToBytes()
    }

    companion object {
        /** Maximum fresh nonces retained inside the 60 s window; full => fail closed. */
        const val REPLAY_CAPACITY = 4096

        /** Legacy v2 constant kept only for source compatibility (no longer used for eviction). */
        @Deprecated("Timestamped replay cache covers V2.TP_WINDOW with fail-closed capacity REPLAY_CAPACITY")
        const val REPLAY_MEMORY = 128
    }
}
