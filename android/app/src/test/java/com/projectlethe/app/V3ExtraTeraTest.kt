package com.projectlethe.app

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.CompleteOutcomeV3
import com.projectlethe.app.core.v2.ExtraChallengeV3
import com.projectlethe.app.core.v2.InMemoryTapFieldV2
import com.projectlethe.app.core.v2.IssuerV2
import com.projectlethe.app.core.v2.KeysV2
import com.projectlethe.app.core.v2.KeysV3
import com.projectlethe.app.core.v2.LetheDeviceV2
import com.projectlethe.app.core.v2.ReceiveOutcomeV3
import com.projectlethe.app.core.v2.TapCodecV2
import com.projectlethe.app.core.v2.TapCodecV3Extra
import com.projectlethe.app.core.v2.TapExtraV3
import com.projectlethe.app.core.v2.TapMessageV2
import com.projectlethe.app.core.v2.TapTeraProof
import com.projectlethe.app.core.v2.TransferV3
import com.projectlethe.app.core.v2.V2
import com.projectlethe.app.core.v2.V3
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM tests for D-AOTBC extra verification round core behavior:
 * weak valid scores trigger extra, valid extra succeeds and keys match,
 * tamper/replay/stale/wrong-hash/wrong-ring/signature failures, score>=0.7 no
 * extra, hard gates immediate fail-closed, stripping extra breaks keys/MACs.
 */
class V3ExtraTeraTest {
    companion object {
        const val NOW = 1790000100L
    }

    private val issuerPub: ByteArray = IssuerV2.publicKey
    private val strong = AotbcInput(420.0, 0.02, 0, true)      // 0.985
    private val extraStrong = AotbcInput(300.0, 0.01, 0, true) // 0.992
    private val weak = AotbcInput(3000.0, 0.5, 3, true)        // 0.677 (valid hard gates)
    private val sessionId = ByteArray(16) { (it * 7 + 3).toByte() }

    private fun identity(label: String): SoftwareIdentity {
        val seed = "LETHE-v3-extra-test:$label".toByteArray().sha256()
        return SoftwareIdentity(seed)
    }

    private fun ringFor(id: SoftwareIdentity, label: String): Ring {
        val owner = "owner:$label".toByteArray().sha256().copyOf(16)
        return IssuerV2.provisionRing(id.publicKey, "recovery-$label", owner)
    }

    private class Pair(
        val aliceId: SoftwareIdentity,
        val bobId: SoftwareIdentity,
        val aliceRing: Ring,
        val bobRing: Ring,
        val sender: LetheDeviceV2,
        val receiver: LetheDeviceV2
    )

    private fun pair(aliceClock: () -> Long = { NOW }, bobClock: () -> Long = { NOW }): Pair {
        val aliceId = identity("alice")
        val bobId = identity("bob")
        val aliceRing = ringFor(aliceId, "alice")
        val bobRing = ringFor(bobId, "bob")
        return Pair(
            aliceId, bobId, aliceRing, bobRing,
            LetheDeviceV2("alice", aliceId, aliceRing, issuerPub, clock = aliceClock, requireTera = true),
            LetheDeviceV2("bob", bobId, bobRing, issuerPub, clock = bobClock, requireTera = true)
        )
    }

    private class WeakTap1Fixture(
        val pair: Pair,
        val boot: com.projectlethe.app.core.v2.BootstrapResult,
        val tap1: TapMessageV2,
        val tap2: TapMessageV2,
        val rxPending: com.projectlethe.app.core.v2.ExtraPendingV3,
        val txPending: com.projectlethe.app.core.v2.ExtraPendingV3,
        val challenge: ExtraChallengeV3
    ) {
        val sessionHex: String get() = tap1.meta["session"] as String
    }

    /** Builds a valid weak-Tap1 pair up to the point where receiver issued the challenge. */
    private fun weakTap1Fixture(aliceClock: () -> Long = { NOW }, bobClock: () -> Long = { NOW }): WeakTap1Fixture {
        val p = pair(aliceClock, bobClock)
        val field = InMemoryTapFieldV2()
        val boot = p.sender.bootstrapTap(
            field, "bob", sessionId, weak,
            tapTera = TapTeraProof.create(p.aliceRing, p.aliceId, 5L)
        )
        assertTrue("weak valid Tap1 must mark extraRequired", boot.extraRequired)
        val rxOutcome = p.receiver.receiveTapV3(
            field, strong, tapTera = TapTeraProof.create(p.bobRing, p.bobId, 8L)
        )
        assertTrue(rxOutcome is ReceiveOutcomeV3.ExtraRequired)
        val rxExtra = rxOutcome as ReceiveOutcomeV3.ExtraRequired
        val pending = rxExtra.pending
        val txOutcome = p.sender.completeHandshakeV3(
            InMemoryTapFieldV2().apply { put(pending.tap2) }, boot.ephemeral, pending.tap1
        )
        assertTrue("sender must also require extra", txOutcome is CompleteOutcomeV3.ExtraRequired)
        val txPending = (txOutcome as CompleteOutcomeV3.ExtraRequired).pending
        val challenge = pending.verifierChallenge
            ?: throw AssertionError("receiver must issue a fresh extra challenge for weak Tap1")
        return WeakTap1Fixture(p, boot, pending.tap1, pending.tap2, pending, txPending, challenge)
    }

    private fun extraMeta(
        sender: String,
        receiver: String,
        sessionHex: String,
        ts: Long = NOW,
        aotbc: AotbcInput = extraStrong,
        round: Int = 1
    ): Map<String, Any?> = linkedMapOf(
        "sender" to sender,
        "receiver" to receiver,
        "session" to sessionHex,
        "ts" to ts,
        "trust_score" to aotbc.score(),
        "aotbc" to aotbc.asMap(),
        "round" to round
    )

    private fun signExtraAs(
        id: SoftwareIdentity,
        ring: Ring,
        senderLabel: String,
        receiver: String,
        sessionHex: String,
        tap1: TapMessageV2,
        tap2: TapMessageV2,
        challenge: ExtraChallengeV3,
        ts: Long = NOW,
        aotbc: AotbcInput = extraStrong,
        round: Int = 1,
        tap1Hash: ByteArray = TapCodecV3Extra.tapHash(tap1),
        tap2Hash: ByteArray = TapCodecV3Extra.tapHash(tap2),
        extraChallenge: ByteArray = challenge.challenge,
        nonce: ByteArray = Crypto.randomBytes(16)
    ): TapExtraV3 = TapCodecV3Extra.signExtra(
        senderId = senderLabel,
        identity = id,
        ring = ring,
        extraNonce = nonce,
        extraChallenge = extraChallenge,
        tap1Hash = tap1Hash,
        tap2Hash = tap2Hash,
        meta = extraMeta(senderLabel, receiver, sessionHex, ts, aotbc, round)
    )

    @Test
    fun scoreAtOrAboveThresholdNeedsNoExtraAndKeysMatch() {
        val p = pair()
        val field = InMemoryTapFieldV2()
        val boot = p.sender.bootstrapTap(
            field, "bob", sessionId, strong,
            tapTera = TapTeraProof.create(p.aliceRing, p.aliceId, 1L)
        )
        assertFalse("score 0.985 must not require extra", boot.extraRequired)
        val rxOutcome = p.receiver.receiveTapV3(
            field, strong, tapTera = TapTeraProof.create(p.bobRing, p.bobId, 2L)
        )
        assertTrue(rxOutcome is ReceiveOutcomeV3.Completed)
        val rx = (rxOutcome as ReceiveOutcomeV3.Completed).result
        assertFalse(rx.extraUsed)
        assertNull(rx.extraHash)
        assertFalse(p.receiver.requiresExtra)
        // Capture the shared secret before the sender's ephemeral is wiped on completion.
        val shared = Crypto.x25519Shared(boot.ephemeral.privateKey, rx.reply.ephPub)
        val txOutcome = p.sender.completeHandshakeV3(
            InMemoryTapFieldV2().apply { put(rx.reply) }, boot.ephemeral, boot.message
        )
        assertTrue(txOutcome is CompleteOutcomeV3.Completed)
        val tx = (txOutcome as CompleteOutcomeV3.Completed).result
        try {
            assertFalse(tx.extraUsed)
            assertNull(tx.extraHash)
            assertTrue(rx.keys.masterKey.contentEquals(tx.keys.masterKey))
            assertTrue(rx.keys.manifestKey.contentEquals(tx.keys.manifestKey))
            assertTrue(rx.keys.receiptKey.contentEquals(tx.keys.receiptKey))
            // Non-extra derivation stays the original LETHE:v2:master domain.
            val expected = Crypto.hkdfSha256(shared, sessionId, V2.MASTER_BYTES, 32)
            try {
                assertTrue(rx.keys.masterKey.contentEquals(expected))
            } finally {
                expected.fill(0)
            }
        } finally {
            shared.fill(0)
            rx.keys.wiped()
            tx.keys.wiped()
        }
    }

    @Test
    fun weakTap1RequiresExtraThenSucceedsWithMatchingKeysAndStrippingBreaksKeysAndMacs() {
        val f = weakTap1Fixture()
        val p = f.pair
        assertTrue(p.receiver.requiresExtra)
        assertTrue(f.rxPending.tap1Low && !f.rxPending.tap2Low)
        assertTrue(f.txPending.tap1Low && !f.txPending.tap2Low)
        assertTrue("Tap2 must still be emitted", f.tap2.tag == "tap2")
        // No keys may be derived before the signed extra round verifies.
        val premature = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.completeExtraHandshake()
        }
        assertTrue(premature.message?.contains("incomplete") == true)
        assertThrows(LetheException.HandshakeError::class.java) { p.sender.completeExtraHandshake() }

        val shared = Crypto.x25519Shared(f.boot.ephemeral.privateKey, f.tap2.ephPub)
        val extra = p.sender.bootstrapExtra(f.challenge, f.tap1, f.tap2, extraStrong)
        assertEquals("alice", extra.senderId)
        assertEquals(1, extra.round)
        assertTrue(extra.verify())
        val verified = p.receiver.receiveExtra(
            extra, f.challenge, f.tap1, f.tap2, expectedSignerRing = p.aliceRing
        )
        assertEquals(extraStrong.score(), verified.score, 1e-12)
        assertFalse(verified.retryRequired)
        assertNull(verified.nextChallenge)
        // A second extra after the challenge is consumed has no outstanding challenge.
        val again = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(extra, f.challenge, f.tap1, f.tap2)
        }
        assertTrue(again.message?.contains("no outstanding extra challenge") == true)

        val rxDone = p.receiver.completeExtraHandshake()
        val txDone = p.sender.completeExtraHandshake()
        try {
            assertTrue(rxDone.extraUsed && txDone.extraUsed)
            assertEquals(1, rxDone.extraMessages)
            assertEquals(1, txDone.extraMessages)
            assertNotNull(rxDone.extraHash)
            assertNotNull(txDone.extraHash)
            assertArrayEquals(rxDone.extraHash, txDone.extraHash)
            assertEquals(32, rxDone.extraHash!!.size)
            assertEquals(
                V3.extraTranscriptHash(listOf(extra.canonExtra())).toHex(),
                rxDone.extraHash!!.toHex()
            )
            assertArrayEquals("both sides must derive the same master key", rxDone.keys.masterKey, txDone.keys.masterKey)
            assertArrayEquals(rxDone.keys.manifestKey, txDone.keys.manifestKey)
            assertArrayEquals(rxDone.keys.receiptKey, txDone.keys.receiptKey)

            // Bound master = HKDF(shared, sessionId, "LETHE:v3:master" || extraHash).
            val expectedMaster = Crypto.hkdfSha256(
                shared, sessionId,
                V2.concat(V3.EXTRA_MASTER_BYTES, rxDone.extraHash!!), 32
            )
            val normalMaster = Crypto.hkdfSha256(shared, sessionId, V2.MASTER_BYTES, 32)
            try {
                assertArrayEquals(expectedMaster, rxDone.keys.masterKey)
                assertFalse("extra master must differ from non-extra master", normalMaster.contentEquals(expectedMaster))
            } finally {
                expectedMaster.fill(0)
            }

            // Real v3 flight: extra-derived keys open; keys derived without the
            // extra transcript hash (stripped) fail manifest MAC and GCM tags.
            val total = 1
            val extraV3 = KeysV3.deriveFromMaster(rxDone.keys.masterKey, sessionId, total)
            val strippedV3 = KeysV3.deriveFromMaster(normalMaster, sessionId, total)
            val senderPub = p.aliceId.publicKey
            val receiverPub = p.bobId.publicKey
            val policyDigest = ByteArray(32) { 7 }
            val filename = "extra-round-v3.bin.enc"
            val plaintext = ByteArray(5000) { (it * 11 + 3).toByte() }
            try {
                val sealed = TransferV3.sealBytes(
                    extraV3.chainRoot, extraV3.manifestKey, sessionId, filename,
                    senderPub, receiverPub, policyDigest, plaintext
                )
                assertTrue(
                    "extra-derived MAC must differ from stripped MAC",
                    sealed.stats.manifestMacHex != TransferV3.manifestMacHex(
                        strippedV3.manifestKey, sessionId,
                        sealed.stats.ciphertextBytes, sealed.stats.chunkCount,
                        sealed.stats.ciphertextDigestHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
                    )
                )
                val digest = sealed.stats.ciphertextDigestHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
                val opened = TransferV3.openBytes(
                    extraV3.chainRoot, extraV3.manifestKey, sessionId, filename,
                    senderPub, receiverPub, policyDigest, sealed.ciphertext,
                    sealed.stats.ciphertextBytes, sealed.stats.chunkCount,
                    digest, sealed.stats.manifestMacHex
                )
                assertArrayEquals(plaintext, opened)
                assertThrows(LetheException.TransferError::class.java) {
                    TransferV3.openBytes(
                        strippedV3.chainRoot, strippedV3.manifestKey, sessionId, filename,
                        senderPub, receiverPub, policyDigest, sealed.ciphertext,
                        sealed.stats.ciphertextBytes, sealed.stats.chunkCount,
                        digest, sealed.stats.manifestMacHex
                    )
                }
            } finally {
                extraV3.wiped()
                strippedV3.wiped()
                normalMaster.fill(0)
            }
        } finally {
            shared.fill(0)
            rxDone.keys.wiped()
            txDone.keys.wiped()
        }
    }

    @Test
    fun hardGatesFailClosedImmediatelyWithoutExtraRound() {
        val badInputs = listOf(
            AotbcInput(420.0, 0.02, 0, false),   // attestation false
            AotbcInput(49.0, 0.02, 0, true),     // tap_ms below 50
            AotbcInput(5001.0, 0.02, 0, true),   // tap_ms above 5000
            AotbcInput(420.0, 0.51, 0, true),    // motion_var > 0.5
            AotbcInput(420.0, 0.02, 4, true)     // retries > 3
        )
        for (bad in badInputs) {
            val p = pair()
            val field = InMemoryTapFieldV2()
            p.sender.bootstrapTap(
                field, "bob", sessionId, bad,
                tapTera = TapTeraProof.create(p.aliceRing, p.aliceId, 1L)
            )
            val err = assertThrows(LetheException.HandshakeError::class.java) {
                p.receiver.receiveTapV3(field, strong, tapTera = TapTeraProof.create(p.bobRing, p.bobId, 2L))
            }
            assertTrue("hard gate must fail closed for $bad, got ${err.message}", err.message?.contains("fail-closed") == true)
            assertFalse("hard gate must not enter extra state", p.receiver.requiresExtra)
            assertTrue("hard-gated tap must not consume replay memory", p.receiver.replayEntries.isEmpty())
        }
        // Missing meta.aotbc (legacy signed tap without measured metadata).
        val p = pair()
        val noAotbcMeta = linkedMapOf<String, Any?>(
            "sender" to "alice", "receiver" to "bob", "session" to sessionId.toHex(),
            "ts" to NOW, "trust_score" to 1.0
        )
        val unsigned = TapMessageV2(
            "tap1", "alice", p.aliceRing, KeysV2.newEphemeral().publicKey,
            Crypto.randomBytes(16), Crypto.randomBytes(32), noAotbcMeta, ByteArray(0), null
        )
        val signed = unsigned.copy(signature = p.aliceId.sign(unsigned.canonV2()))
        val err = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveTapV3(InMemoryTapFieldV2().apply { put(signed) }, strong)
        }
        assertTrue(err.message?.contains("aotbc") == true && err.message?.contains("fail-closed") == true)

        // Score vs trust_score mismatch fails closed (no extra round).
        val p2 = pair()
        val mismatchMeta = linkedMapOf<String, Any?>(
            "sender" to "alice", "receiver" to "bob", "session" to sessionId.toHex(),
            "ts" to NOW, "trust_score" to 1.0, "aotbc" to strong.asMap(),
            "tera" to TapTeraProof.create(p2.aliceRing, p2.aliceId, 1L).toMetaMap()
        )
        val mismatched = TapCodecV2.signMessage(
            "tap1", "alice", p2.aliceId, p2.aliceRing, KeysV2.newEphemeral().publicKey,
            Crypto.randomBytes(16), Crypto.randomBytes(32), mismatchMeta, null, requireTera = true
        )
        val err2 = assertThrows(LetheException.HandshakeError::class.java) {
            p2.receiver.receiveTapV3(InMemoryTapFieldV2().apply { put(mismatched) }, strong)
        }
        assertTrue(err2.message?.contains("component mismatch") == true)
        assertFalse(p2.receiver.requiresExtra)

        // Extra-round AOTBC hard gate fails immediately at signing.
        val f = weakTap1Fixture()
        val badExtra = assertThrows(LetheException.HandshakeError::class.java) {
            f.pair.sender.bootstrapExtra(f.challenge, f.tap1, f.tap2, AotbcInput(420.0, 0.02, 0, false))
        }
        assertTrue(badExtra.message?.contains("fail-closed") == true)
    }

    @Test
    fun lowExtraScoreRetriesOnceThenFailsClosedAtMaxRounds() {
        val f = weakTap1Fixture()
        val p = f.pair
        val weakExtra = p.sender.bootstrapExtra(f.challenge, f.tap1, f.tap2, weak)
        assertEquals(weak.score(), (weakExtra.meta["trust_score"] as Number).toDouble(), 1e-12)
        val v1 = p.receiver.receiveExtra(
            weakExtra, f.challenge, f.tap1, f.tap2, expectedSignerRing = p.aliceRing
        )
        assertTrue("weak extra round 1 must request a retry", v1.retryRequired)
        assertEquals(0.677, v1.score, 1e-12)
        val next = v1.nextChallenge ?: throw AssertionError("missing next challenge after retry")
        assertEquals(2, next.round)
        assertFalse(next.challenge.contentEquals(f.challenge.challenge))
        // Sender createExtra refuses to sign a weak final round (max rounds reached).
        val failSign = assertThrows(LetheException.HandshakeError::class.java) {
            p.sender.bootstrapExtra(next, f.tap1, f.tap2, weak)
        }
        assertTrue(failSign.message?.contains("fail-closed") == true)
        // Even a directly signed weak round-2 extra is rejected fail-closed by the verifier.
        val weakRound2 = signExtraAs(
            p.aliceId, p.aliceRing, "alice", "bob", f.sessionHex, f.tap1, f.tap2, next,
            aotbc = weak, round = 2
        )
        val failVerify = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(weakRound2, next, f.tap1, f.tap2, expectedSignerRing = p.aliceRing)
        }
        assertTrue(failVerify.message?.contains("fail-closed") == true)
        assertTrue(failVerify.message?.contains("max extra rounds") == true)
        // No keys can be completed with only a weak round-1 extra.
        assertThrows(LetheException.HandshakeError::class.java) { p.receiver.completeExtraHandshake() }
        assertFalse(p.receiver.requiresExtra.not())
        // A valid round-2 extra (fresh strong measurement) succeeds and both keys match.
        val goodRound2 = p.sender.bootstrapExtra(next, f.tap1, f.tap2, extraStrong)
        val v2 = p.receiver.receiveExtra(goodRound2, next, f.tap1, f.tap2, expectedSignerRing = p.aliceRing)
        assertFalse(v2.retryRequired)
        val rxDone = p.receiver.completeExtraHandshake()
        val txDone = p.sender.completeExtraHandshake()
        try {
            assertArrayEquals(rxDone.keys.masterKey, txDone.keys.masterKey)
            assertEquals(2, rxDone.extraMessages)
            assertEquals(
                V3.extraTranscriptHash(listOf(weakExtra.canonExtra(), goodRound2.canonExtra())).toHex(),
                rxDone.extraHash!!.toHex()
            )
        } finally {
            rxDone.keys.wiped()
            txDone.keys.wiped()
        }
    }

    @Test
    fun tamperedSignatureWrongRingWrongHashStaleWrongChallengeLabelAndRoundRejected() {
        val f = weakTap1Fixture()
        val p = f.pair
        val valid = p.sender.bootstrapExtra(f.challenge, f.tap1, f.tap2, extraStrong)
        assertEquals(f.challenge.challenge.toHex(), valid.extraChallenge.toHex())

        // 1) Tampered signature.
        val badSig = valid.copy(signature = valid.signature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() })
        assertFalse(badSig.verify())
        var err = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(badSig, f.challenge, f.tap1, f.tap2, expectedSignerRing = p.aliceRing)
        }
        assertTrue(err.message?.contains("signature") == true)

        // 2) Wrong ring (signed by another device / wrong ring for Tap1 owner).
        val wrongRingExtra = TapCodecV3Extra.signExtra(
            senderId = "alice",
            identity = p.bobId,
            ring = p.bobRing,
            extraNonce = Crypto.randomBytes(16),
            extraChallenge = f.challenge.challenge,
            tap1Hash = TapCodecV3Extra.tapHash(f.tap1),
            tap2Hash = TapCodecV3Extra.tapHash(f.tap2),
            meta = extraMeta("alice", "bob", f.sessionHex)
        )
        err = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(wrongRingExtra, f.challenge, f.tap1, f.tap2, expectedSignerRing = p.aliceRing)
        }
        assertTrue(err.message?.contains("not the tap1 owner") == true)

        // 3) Wrong tap1 / tap2 transcript hash (signed correctly by alice).
        val wrongTap2Hash = signExtraAs(
            p.aliceId, p.aliceRing, "alice", "bob", f.sessionHex, f.tap1, f.tap2, f.challenge,
            tap2Hash = TapCodecV3Extra.tapHash(f.tap2).copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        )
        err = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(wrongTap2Hash, f.challenge, f.tap1, f.tap2, expectedSignerRing = p.aliceRing)
        }
        assertTrue(err.message?.contains("transcript hash") == true)
        val wrongTap1Hash = signExtraAs(
            p.aliceId, p.aliceRing, "alice", "bob", f.sessionHex, f.tap1, f.tap2, f.challenge,
            tap1Hash = TapCodecV3Extra.tapHash(f.tap1).copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        )
        err = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(wrongTap1Hash, f.challenge, f.tap1, f.tap2, expectedSignerRing = p.aliceRing)
        }
        assertTrue(err.message?.contains("transcript hash") == true)

        // 4) Wrong echoed extra_challenge (fresh challenge binding).
        val wrongEcho = signExtraAs(
            p.aliceId, p.aliceRing, "alice", "bob", f.sessionHex, f.tap1, f.tap2, f.challenge,
            extraChallenge = Crypto.randomBytes(32)
        )
        err = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(wrongEcho, f.challenge, f.tap1, f.tap2, expectedSignerRing = p.aliceRing)
        }
        assertTrue(err.message?.contains("challenge mismatch") == true)

        // 5) Wrong challenge argument (stale/replayed challenge from caller side).
        val forgedChallenge = ExtraChallengeV3(
            "tap1", sessionId, Crypto.randomBytes(32),
            f.challenge.tap1Hash, f.challenge.tap2Hash, 1
        )
        err = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(valid, forgedChallenge, f.tap1, f.tap2, expectedSignerRing = p.aliceRing)
        }
        assertTrue(err.message?.contains("extra challenge mismatch") == true)

        // 6) Wrong round.
        val wrongRound = signExtraAs(
            p.aliceId, p.aliceRing, "alice", "bob", f.sessionHex, f.tap1, f.tap2, f.challenge, round = 2
        )
        err = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(wrongRound, f.challenge, f.tap1, f.tap2, expectedSignerRing = p.aliceRing)
        }
        assertTrue(err.message?.contains("round mismatch") == true)

        // 7) Wrong receiver label.
        val wrongLabel = TapCodecV3Extra.signExtra(
            senderId = "alice", identity = p.aliceId, ring = p.aliceRing,
            extraNonce = Crypto.randomBytes(16), extraChallenge = f.challenge.challenge,
            tap1Hash = TapCodecV3Extra.tapHash(f.tap1), tap2Hash = TapCodecV3Extra.tapHash(f.tap2),
            meta = extraMeta("alice", "mallory", f.sessionHex)
        )
        err = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(wrongLabel, f.challenge, f.tap1, f.tap2, expectedSignerRing = p.aliceRing)
        }
        assertTrue(err.message?.contains("receiver label mismatch") == true)

        // 8) Expected signer ring pin mismatch.
        err = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(valid, f.challenge, f.tap1, f.tap2, expectedSignerRing = p.bobRing)
        }
        assertTrue(err.message?.contains("expected ring") == true)

        // 9) Wrong direction (tap2 challenge sent to receiver which verifies tap1).
        val wrongDirection = ExtraChallengeV3(
            "tap2", sessionId, f.challenge.challenge,
            f.challenge.tap1Hash, f.challenge.tap2Hash, 1
        )
        err = assertThrows(LetheException.HandshakeError::class.java) {
            p.receiver.receiveExtra(valid, wrongDirection, f.tap1, f.tap2, expectedSignerRing = p.aliceRing)
        }
        assertTrue(err.message?.contains("direction mismatch") == true)

        // 10) Stale timestamp (> 60 s outside freshness window).
        var bobNow = NOW
        val staleFixture = weakTap1Fixture(aliceClock = { NOW }, bobClock = { bobNow })
        val staleValid = staleFixture.pair.sender.bootstrapExtra(
            staleFixture.challenge, staleFixture.tap1, staleFixture.tap2, extraStrong
        )
        bobNow = NOW + 61
        err = assertThrows(LetheException.HandshakeError::class.java) {
            staleFixture.pair.receiver.receiveExtra(
                staleValid, staleFixture.challenge, staleFixture.tap1, staleFixture.tap2,
                expectedSignerRing = staleFixture.pair.aliceRing
            )
        }
        assertTrue(err.message?.contains("stale") == true)

        // 11) Replay of an extra_nonce across rounds is rejected.
        val replayFixture = weakTap1Fixture()
        val rp = replayFixture.pair
        val reusedNonce = Crypto.randomBytes(16)
        val weakRound1 = signExtraAs(
            rp.aliceId, rp.aliceRing, "alice", "bob", replayFixture.sessionHex,
            replayFixture.tap1, replayFixture.tap2, replayFixture.challenge,
            aotbc = weak, round = 1, nonce = reusedNonce
        )
        val verdict = rp.receiver.receiveExtra(
            weakRound1, replayFixture.challenge, replayFixture.tap1, replayFixture.tap2,
            expectedSignerRing = rp.aliceRing
        )
        assertTrue(verdict.retryRequired)
        val next = verdict.nextChallenge!!
        val replayRound2 = signExtraAs(
            rp.aliceId, rp.aliceRing, "alice", "bob", replayFixture.sessionHex,
            replayFixture.tap1, replayFixture.tap2, next,
            aotbc = extraStrong, round = 2, nonce = reusedNonce
        )
        err = assertThrows(LetheException.HandshakeError::class.java) {
            rp.receiver.receiveExtra(
                replayRound2, next, replayFixture.tap1, replayFixture.tap2,
                expectedSignerRing = rp.aliceRing
            )
        }
        assertTrue(err.message?.contains("replay") == true)

        // 12) Malformed TapExtra decode / meta: wrong tag, round out of range, unknown meta field.
        val goodMap = java.util.LinkedHashMap(valid.toTransportMap())
        assertThrows(LetheException.TapError::class.java) { TapExtraV3.fromJson(
            com.projectlethe.app.core.v2.CanonicalJsonV2.encode(
                goodMap.toMutableMap().also { it["tag"] = "tap1" }
            )
        ) }
        val badRoundMap = LinkedHashMap(valid.toTransportMap())
        val badMeta = LinkedHashMap(valid.meta).also { it["round"] = 3 }
        badRoundMap["meta"] = badMeta
        assertThrows(LetheException.TapError::class.java) {
            TapExtraV3.fromJson(com.projectlethe.app.core.v2.CanonicalJsonV2.encode(badRoundMap))
        }
        val badMetaField = LinkedHashMap(valid.toTransportMap())
        badMetaField["meta"] = LinkedHashMap(valid.meta).also { it["extra"] = "?" }
        assertThrows(LetheException.TapError::class.java) {
            TapExtraV3.fromJson(com.projectlethe.app.core.v2.CanonicalJsonV2.encode(badMetaField))
        }
        // Signing with score/trust mismatch or unknown aotbc fields rejected at codec.
        assertThrows(LetheException.TapError::class.java) {
            TapCodecV3Extra.signExtra(
                "alice", p.aliceId, p.aliceRing, Crypto.randomBytes(16), f.challenge.challenge,
                TapCodecV3Extra.tapHash(f.tap1), TapCodecV3Extra.tapHash(f.tap2),
                extraMeta("alice", "bob", f.sessionHex).toMutableMap().also { it["trust_score"] = 1.0 }
            )
        }
        assertThrows(LetheException.TapError::class.java) {
            TapCodecV3Extra.signExtra(
                "alice", p.aliceId, p.aliceRing, Crypto.randomBytes(16), f.challenge.challenge,
                TapCodecV3Extra.tapHash(f.tap1), TapCodecV3Extra.tapHash(f.tap2),
                extraMeta("alice", "bob", f.sessionHex).toMutableMap().also { it["aotbc"] = mapOf("tap_ms" to 420.0) }
            )
        }
        // No pending handshake -> receiveExtra fails closed.
        val p3 = pair()
        err = assertThrows(LetheException.HandshakeError::class.java) {
            p3.receiver.receiveExtra(valid, f.challenge, f.tap1, f.tap2)
        }
        assertTrue(err.message?.contains("no pending extra handshake") == true)
    }

    @Test
    fun symmetricWeakTap2AndBothWeakRequireExtraAndKeysMatch() {
        // Case A: weak Tap2 only (receiver's own measurement low).
        val p = pair()
        val field = InMemoryTapFieldV2()
        val boot = p.sender.bootstrapTap(
            field, "bob", sessionId, strong,
            tapTera = TapTeraProof.create(p.aliceRing, p.aliceId, 1L)
        )
        assertFalse(boot.extraRequired)
        val rxOutcome = p.receiver.receiveTapV3(
            field, weak, tapTera = TapTeraProof.create(p.bobRing, p.bobId, 2L)
        )
        assertTrue(rxOutcome is ReceiveOutcomeV3.ExtraRequired)
        val rxExtra = rxOutcome as ReceiveOutcomeV3.ExtraRequired
        val rxPending = rxExtra.pending
        assertFalse(rxPending.tap1Low)
        assertTrue(rxPending.tap2Low)
        assertEquals("tap1", rxPending.verifierFor)
        assertNull("receiver is responder for weak Tap2", rxPending.verifierChallenge)
        assertEquals("tap2", rxPending.responderFor)
        assertEquals(weak.score(), (rxExtra.reply.meta["trust_score"] as Number).toDouble(), 1e-12)

        val txOutcome = p.sender.completeHandshakeV3(
            InMemoryTapFieldV2().apply { put(rxExtra.reply) }, boot.ephemeral, boot.message
        )
        assertTrue(txOutcome is CompleteOutcomeV3.ExtraRequired)
        val txPending = (txOutcome as CompleteOutcomeV3.ExtraRequired).pending
        assertTrue(txPending.tap2Low && !txPending.tap1Low)
        assertEquals("tap2", txPending.verifierFor)
        val challenge = txPending.verifierChallenge ?: throw AssertionError("sender must issue tap2 challenge")
        assertEquals("tap2", challenge.forTap)
        // Sender drives the challenge, receiver signs TapExtra with fresh strong input.
        val extra = p.receiver.createExtra(challenge, rxPending.tap1, rxPending.tap2, extraStrong)
        assertEquals("bob", extra.senderId)
        val verified = p.sender.receiveExtra(
            extra, challenge, txPending.tap1, txPending.tap2, expectedSignerRing = p.bobRing
        )
        assertFalse(verified.retryRequired)
        assertEquals("tap2", verified.forTap)
        val rxDone = p.receiver.completeExtraHandshake()
        val txDone = p.sender.completeExtraHandshake()
        try {
            assertArrayEquals(rxDone.keys.masterKey, txDone.keys.masterKey)
            assertArrayEquals(rxDone.keys.manifestKey, txDone.keys.manifestKey)
            assertArrayEquals(rxDone.keys.receiptKey, txDone.keys.receiptKey)
            assertArrayEquals(rxDone.extraHash, txDone.extraHash)
            assertEquals(1, txDone.extraMessages)
            assertTrue(rxDone.extraUsed && txDone.extraUsed)
        } finally {
            rxDone.keys.wiped()
            txDone.keys.wiped()
        }

        // Case B: both taps weak -> two signed extras, transcript order tap1 then tap2.
        val p2 = pair()
        val field2 = InMemoryTapFieldV2()
        val boot2 = p2.sender.bootstrapTap(
            field2, "bob", sessionId, weak,
            tapTera = TapTeraProof.create(p2.aliceRing, p2.aliceId, 3L)
        )
        assertTrue(boot2.extraRequired)
        val rxOutcome2 = p2.receiver.receiveTapV3(
            field2, weak, tapTera = TapTeraProof.create(p2.bobRing, p2.bobId, 4L)
        )
        assertTrue(rxOutcome2 is ReceiveOutcomeV3.ExtraRequired)
        val rxExtra2 = rxOutcome2 as ReceiveOutcomeV3.ExtraRequired
        val rxP2 = rxExtra2.pending
        assertTrue(rxP2.tap1Low && rxP2.tap2Low)
        val txOutcome2 = p2.sender.completeHandshakeV3(
            InMemoryTapFieldV2().apply { put(rxExtra2.reply) }, boot2.ephemeral, boot2.message
        )
        assertTrue(txOutcome2 is CompleteOutcomeV3.ExtraRequired)
        val txP2 = (txOutcome2 as CompleteOutcomeV3.ExtraRequired).pending
        assertTrue(txP2.tap1Low && txP2.tap2Low)
        val tap1Challenge = rxP2.verifierChallenge ?: throw AssertionError("missing tap1 challenge")
        val tap2Challenge = txP2.verifierChallenge ?: throw AssertionError("missing tap2 challenge")
        assertEquals("tap1", tap1Challenge.forTap)
        assertEquals("tap2", tap2Challenge.forTap)
        // Process tap2 extra first on sender side and tap1 extra on receiver side
        // (transcript ordering must be deterministic independent of arrival order).
        val extra2 = p2.receiver.createExtra(tap2Challenge, rxP2.tap1, rxP2.tap2, extraStrong)
        val extra1 = p2.sender.bootstrapExtra(tap1Challenge, txP2.tap1, txP2.tap2, extraStrong)
        val v2 = p2.sender.receiveExtra(extra2, tap2Challenge, txP2.tap1, txP2.tap2, expectedSignerRing = p2.bobRing)
        val v1 = p2.receiver.receiveExtra(extra1, tap1Challenge, rxP2.tap1, rxP2.tap2, expectedSignerRing = p2.aliceRing)
        assertFalse(v1.retryRequired || v2.retryRequired)
        val rxDone2 = p2.receiver.completeExtraHandshake()
        val txDone2 = p2.sender.completeExtraHandshake()
        try {
            assertArrayEquals(rxDone2.keys.masterKey, txDone2.keys.masterKey)
            assertArrayEquals(rxDone2.keys.manifestKey, txDone2.keys.manifestKey)
            assertArrayEquals(rxDone2.keys.receiptKey, txDone2.keys.receiptKey)
            assertArrayEquals(rxDone2.extraHash, txDone2.extraHash)
            assertEquals(2, rxDone2.extraMessages)
            assertEquals(2, txDone2.extraMessages)
            val expectedHash = V3.extraTranscriptHash(listOf(extra1.canonExtra(), extra2.canonExtra()))
            assertArrayEquals(expectedHash, rxDone2.extraHash)
            assertEquals(
                "tap1 extra must be first in the transcript",
                extra1.senderId,
                "alice"
            )
            val reversed = V3.extraTranscriptHash(listOf(extra2.canonExtra(), extra1.canonExtra()))
            assertFalse(reversed.contentEquals(expectedHash))
        } finally {
            rxDone2.keys.wiped()
            txDone2.keys.wiped()
        }
    }
}
