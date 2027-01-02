package com.projectlethe.app

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.base64ToBytes
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toBase64
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.CompleteOutcomeV3
import com.projectlethe.app.core.v2.InMemoryTapFieldV2
import com.projectlethe.app.core.v2.IssuerV2
import com.projectlethe.app.core.v2.KeysV2
import com.projectlethe.app.core.v2.LetheDeviceV2
import com.projectlethe.app.core.v2.ReceiveOutcomeV3
import com.projectlethe.app.core.v2.TapCodecV2
import com.projectlethe.app.core.v2.TapCodecV3Extra
import com.projectlethe.app.core.v2.TapMessageV2
import com.projectlethe.app.core.v2.TapTeraProof
import com.projectlethe.app.core.v2.TeraV2
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** JVM tests for D-TERA per-tap TERA binding in v3 taps. */
class TeraTapBindingTest {
    companion object {
        const val NOW = 1790000100L
    }

    private val issuerPub: ByteArray = IssuerV2.publicKey
    private val strong = AotbcInput(420.0, 0.02, 0, true)
    private val extraStrong = AotbcInput(300.0, 0.01, 0, true)
    private val weak = AotbcInput(3000.0, 0.5, 3, true)
    private val sessionId = ByteArray(16) { (it * 5 + 9).toByte() }

    private fun identity(label: String): SoftwareIdentity =
        SoftwareIdentity("LETHE-tera-test:$label".toByteArray().sha256())

    private fun ringFor(id: SoftwareIdentity, label: String): Ring =
        IssuerV2.provisionRing(id.publicKey, "recovery-$label", "owner:$label".toByteArray().sha256().copyOf(16))

    private class Env(
        val aliceId: SoftwareIdentity,
        val bobId: SoftwareIdentity,
        val aliceRing: Ring,
        val bobRing: Ring
    )

    private fun env(): Env {
        val a = identity("alice")
        val b = identity("bob")
        return Env(a, b, ringFor(a, "alice"), ringFor(b, "bob"))
    }

    private fun sender(
        e: Env,
        clock: () -> Long = { NOW },
        peerLastSeen: Long? = null,
        pinned: Long? = null,
        onCounter: (Long) -> Unit = {}
    ) = LetheDeviceV2(
        "alice", e.aliceId, e.aliceRing, issuerPub, clock = clock, requireTera = true,
        peerLastSeenTeraCounter = peerLastSeen, peerPinnedTeraCounter = pinned,
        onPeerTeraCounter = onCounter
    )

    private fun receiver(
        e: Env,
        clock: () -> Long = { NOW },
        peerLastSeen: Long? = null,
        pinned: Long? = null,
        onCounter: (Long) -> Unit = {}
    ) = LetheDeviceV2(
        "bob", e.bobId, e.bobRing, issuerPub, clock = clock, requireTera = true,
        peerLastSeenTeraCounter = peerLastSeen, peerPinnedTeraCounter = pinned,
        onPeerTeraCounter = onCounter
    )

    private fun buildTap1(
        e: Env,
        counter: Long,
        session: ByteArray = sessionId,
        nonce: ByteArray = Crypto.randomBytes(16),
        ts: Long = NOW,
        aotbc: AotbcInput = strong,
        ctrOverride: Long? = null,
        ringHashOverride: String? = null,
        recordBase64Override: String? = null,
        includeTera: Boolean = true
    ): TapMessageV2 {
        val proof = TapTeraProof.create(e.aliceRing, e.aliceId, counter)
        val teraMap = linkedMapOf<String, Any?>(
            "counter" to (ctrOverride ?: proof.counter),
            "ring_hash16" to (ringHashOverride ?: proof.ringHash16.toHex()),
            "record" to (recordBase64Override ?: proof.record.toBase64())
        )
        val meta = linkedMapOf<String, Any?>(
            "sender" to "alice",
            "receiver" to "bob",
            "session" to session.toHex(),
            "ts" to ts,
            "trust_score" to aotbc.score(),
            "aotbc" to aotbc.asMap()
        )
        if (includeTera) meta["tera"] = teraMap
        return TapCodecV2.signMessage(
            "tap1", "alice", e.aliceId, e.aliceRing, KeysV2.newEphemeral().publicKey,
            nonce, Crypto.randomBytes(32), meta, null, requireTera = false
        )
    }

    @Test
    fun v3BuildersEmitMetaTeraAndAuditRequiresItForV3Devices() {
        val e = env()
        val s = sender(e)
        val field = InMemoryTapFieldV2()
        val boot = s.bootstrapTap(field, "bob", sessionId, strong)
        val meta = boot.message.meta
        assertTrue("LetheDevice-built taps must carry meta.tera", meta.containsKey("tera"))
        val proof = TapTeraProof.fromMetaMap(meta["tera"])
        val record = TeraV2.parseAndVerify(proof.record, e.aliceRing)
        assertEquals(proof.counter, record.counter)
        assertArrayEquals(proof.ringHash16, record.ringHash16)
        assertTrue(TeraV2.verify(proof.record, e.aliceRing))
        // Auto counter increments per tap on the same device.
        val field2 = InMemoryTapFieldV2()
        val boot2 = s.bootstrapTap(field2, "bob", sessionId, strong)
        assertEquals(proof.counter + 1, TapTeraProof.fromMetaMap(boot2.message.meta["tera"]).counter)
        // A tap without meta.tera fails closed for a requireTera receiver.
        val noTera = buildTap1(e, 5L, includeTera = false)
        val rx = receiver(e)
        val err = assertThrows(LetheException.HandshakeError::class.java) {
            rx.receiveTapV3(InMemoryTapFieldV2().apply { put(noTera) }, strong)
        }
        assertTrue(err.message?.contains("TERA fail-closed") == true && err.message?.contains("required") == true)
        assertTrue("failed audit must not remember the nonce", rx.replayEntries.isEmpty())
        assertNull(rx.lastSeenPeerTeraCounter)
        // TapCodec requireTera rejects missing tera at signing/re-signing.
        val okMeta = LinkedHashMap(meta).also { it.remove("tera") }
        assertThrows(LetheException.TapError::class.java) {
            TapCodecV2.signMessage(
                "tap1", "alice", e.aliceId, e.aliceRing, boot.message.ephPub,
                boot.message.nonce, boot.message.challenge, okMeta, null, requireTera = true
            )
        }
        // Structural meta.tera validation at codec level.
        fun metaWithTera(tera: Any?): Map<String, Any?> =
            LinkedHashMap(meta).also { it["tera"] = tera }
        val goodTera = meta["tera"] as Map<*, *>
        for (bad in listOf(
            null,
            "nope",
            mapOf("counter" to -1L, "ring_hash16" to proof.ringHash16.toHex(), "record" to proof.record.toBase64()),
            mapOf("counter" to 1.0, "ring_hash16" to proof.ringHash16.toHex(), "record" to proof.record.toBase64()),
            mapOf("counter" to proof.counter, "ring_hash16" to proof.ringHash16.toHex().uppercase(), "record" to proof.record.toBase64()),
            mapOf("counter" to proof.counter, "ring_hash16" to "00".repeat(15), "record" to proof.record.toBase64()),
            mapOf("counter" to proof.counter, "ring_hash16" to proof.ringHash16.toHex(), "record" to "AAAA"),
            mapOf("counter" to proof.counter, "ring_hash16" to proof.ringHash16.toHex(), "record" to proof.record.toBase64(), "extra" to 1),
            mapOf("counter" to proof.counter, "ring_hash16" to proof.ringHash16.toHex())
        )) {
            assertThrows(LetheException.TapError::class.java) {
                TapCodecV2.signMessage(
                    "tap1", "alice", e.aliceId, e.aliceRing, boot.message.ephPub,
                    Crypto.randomBytes(16), boot.message.challenge, metaWithTera(bad), null, requireTera = true
                )
            }
        }
        // Sanity: the good tera meta is accepted by the codec.
        val resigned = TapCodecV2.signMessage(
            "tap1", "alice", e.aliceId, e.aliceRing, boot.message.ephPub,
            Crypto.randomBytes(16), boot.message.challenge, metaWithTera(goodTera), null, requireTera = true
        )
        assertTrue(resigned.verify())
    }

    @Test
    fun explicitOwnTeraProofVerifiedAndSyncedWithAutoCounter() {
        val e = env()
        val s = sender(e)
        // Own proof for a different ring is rejected.
        val wrongRingProof = TapTeraProof.create(e.bobRing, e.bobId, 3L)
        var err = assertThrows(LetheException.HandshakeError::class.java) {
            s.bootstrapTap(InMemoryTapFieldV2(), "bob", sessionId, strong, tapTera = wrongRingProof)
        }
        assertTrue(err.message?.contains("own tap TERA proof invalid") == true)
        // Counter or ring_hash16 not matching the signed record is rejected.
        val good = TapTeraProof.create(e.aliceRing, e.aliceId, 9L)
        val badCounter = TapTeraProof(good.counter + 1, good.ringHash16.copyOf(), good.record.copyOf())
        err = assertThrows(LetheException.HandshakeError::class.java) {
            s.bootstrapTap(InMemoryTapFieldV2(), "bob", sessionId, strong, tapTera = badCounter)
        }
        assertTrue(err.message?.contains("counter does not match record") == true)
        val badHash = TapTeraProof(good.counter, good.ringHash16.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }, good.record.copyOf())
        err = assertThrows(LetheException.HandshakeError::class.java) {
            s.bootstrapTap(InMemoryTapFieldV2(), "bob", sessionId, strong, tapTera = badHash)
        }
        assertTrue(err.message?.contains("ring_hash16 does not match record") == true)
        // Explicit proof accepted, used verbatim, and auto counter continues at C+1.
        val field = InMemoryTapFieldV2()
        val boot = s.bootstrapTap(field, "bob", sessionId, strong, tapTera = good)
        val usedProof = TapTeraProof.fromMetaMap(boot.message.meta["tera"])
        assertEquals(9L, usedProof.counter)
        assertArrayEquals(good.record, usedProof.record)
        val field2 = InMemoryTapFieldV2()
        val boot2 = s.bootstrapTap(field2, "bob", sessionId, strong)
        assertEquals(10L, TapTeraProof.fromMetaMap(boot2.message.meta["tera"]).counter)
    }

    @Test
    fun peerCounterMonotonicPinnedAndCallbackRules() {
        val e = env()
        // Strict monotonic: counter == last seen rejected, lower rejected, higher accepted.
        var committed: Long? = null
        val rx = receiver(e, peerLastSeen = 5L, pinned = 5L, onCounter = { committed = it })
        val equal = assertThrows(LetheException.HandshakeError::class.java) {
            rx.receiveTapV3(InMemoryTapFieldV2().apply { put(buildTap1(e, 5L)) }, strong)
        }
        assertTrue(equal.message?.contains("rollback") == true)
        val lower = assertThrows(LetheException.HandshakeError::class.java) {
            rx.receiveTapV3(InMemoryTapFieldV2().apply { put(buildTap1(e, 4L)) }, strong)
        }
        assertTrue(lower.message?.contains("rollback") == true)
        assertNull("rejected taps must not commit", committed)
        assertEquals("rejected taps must not advance the stored baseline", 5L, rx.lastSeenPeerTeraCounter)
        val accepted = rx.receiveTapV3(
            InMemoryTapFieldV2().apply { put(buildTap1(e, 6L)) }, strong,
            tapTera = TapTeraProof.create(e.bobRing, e.bobId, 20L)
        )
        assertTrue(accepted is ReceiveOutcomeV3.Completed)
        (accepted as ReceiveOutcomeV3.Completed).result.keys.wiped()
        assertEquals(6L, rx.lastSeenPeerTeraCounter)
        assertEquals(6L, committed)
        // Now a fresh valid tap with the old counter 6 (new nonce) is rejected as stale/rollback.
        val stale = assertThrows(LetheException.HandshakeError::class.java) {
            rx.receiveTapV3(
                InMemoryTapFieldV2().apply { put(buildTap1(e, 6L)) }, strong,
                tapTera = TapTeraProof.create(e.bobRing, e.bobId, 21L)
            )
        }
        assertTrue(stale.message?.contains("rollback") == true)

        // Pinned baseline: counter < pinned rejected even when > lastSeen.
        val pinnedRx = receiver(e, peerLastSeen = 5L, pinned = 7L)
        val belowPin = assertThrows(LetheException.HandshakeError::class.java) {
            pinnedRx.receiveTapV3(InMemoryTapFieldV2().apply { put(buildTap1(e, 6L)) }, strong)
        }
        assertTrue(belowPin.message?.contains("pinned") == true)
        // Counter == pinned accepted when > lastSeen.
        val atPin = pinnedRx.receiveTapV3(
            InMemoryTapFieldV2().apply { put(buildTap1(e, 7L)) }, strong,
            tapTera = TapTeraProof.create(e.bobRing, e.bobId, 22L)
        )
        assertTrue(atPin is ReceiveOutcomeV3.Completed)
        (atPin as ReceiveOutcomeV3.Completed).result.keys.wiped()
        assertEquals(7L, pinnedRx.lastSeenPeerTeraCounter)

        // Legacy (requireTera=false) devices still audit a present meta.tera.
        val legacy = LetheDeviceV2("bob", e.bobId, e.bobRing, issuerPub, clock = { NOW }, requireTera = false)
        val legacyOutcome = legacy.receiveTapV3(
            InMemoryTapFieldV2().apply { put(buildTap1(e, 1L)) }, strong,
            tapTera = TapTeraProof.create(e.bobRing, e.bobId, 1L)
        )
        assertTrue(legacyOutcome is ReceiveOutcomeV3.Completed)
        (legacyOutcome as ReceiveOutcomeV3.Completed).result.keys.wiped()
        assertEquals(1L, legacy.lastSeenPeerTeraCounter)
    }

    @Test
    fun mismatchedOrTamperedTeraRecordRejected() {
        val e = env()
        fun expectTeraFailure(tap: TapMessageV2): String {
            val rx = receiver(e)
            val err = assertThrows(LetheException.HandshakeError::class.java) {
                rx.receiveTapV3(InMemoryTapFieldV2().apply { put(tap) }, strong)
            }
            assertTrue("expected TERA failure, got ${err.message}", err.message?.contains("TERA fail-closed") == true)
            assertNull(rx.lastSeenPeerTeraCounter)
            return err.message ?: ""
        }
        // meta.tera.counter differs from record counter.
        assertTrue(expectTeraFailure(buildTap1(e, 4L, ctrOverride = 5L)).contains("counter does not match record"))
        // meta.tera.ring_hash16 differs from record ring hash.
        assertTrue(
            expectTeraFailure(
                buildTap1(e, 4L, ringHashOverride = "00".repeat(16))
            ).contains("ring_hash16 does not match record")
        )
        // Record signed for another ring/device under the sender's tap meta.
        val bobRecord = TeraV2.createRecord(e.bobRing, e.bobId, 4L)
        expectTeraFailure(
            buildTap1(e, 4L, recordBase64Override = bobRecord.toBase64())
        )
        // Tampered record signature byte.
        val goodRecord = TeraV2.createRecord(e.aliceRing, e.aliceId, 4L)
        val tamperedRecord = goodRecord.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte() }
        expectTeraFailure(
            buildTap1(e, 4L, recordBase64Override = tamperedRecord.toBase64())
        )
        // Record signed for counter 5 but meta claims 4 (even though both are
        // internally valid) -> counter mismatch between meta and record.
        val rec5 = TeraV2.createRecord(e.aliceRing, e.aliceId, 5L)
        assertTrue(
            expectTeraFailure(
                buildTap1(e, 4L, recordBase64Override = rec5.toBase64())
            ).contains("counter does not match record")
        )
    }

    @Test
    fun peerCounterCommittedOnlyAfterAllAuditAndExtraGatesPass() {
        val e = env()
        // Hard-gate failure on a tap carrying a valid TERA counter must not commit.
        var committed: Long? = null
        val rx = receiver(e, onCounter = { committed = it })
        val badAotbc = buildTap1(e, 9L, aotbc = AotbcInput(420.0, 0.02, 0, false))
        assertThrows(LetheException.HandshakeError::class.java) {
            rx.receiveTapV3(InMemoryTapFieldV2().apply { put(badAotbc) }, strong)
        }
        assertNull(rx.lastSeenPeerTeraCounter)
        assertNull(committed)

        // Extra-required path: valid weak tap counter 9 is audited, but the
        // peer counter stays uncommitted until the signed extra round passes
        // and completeExtraHandshake derives keys.
        val weakTap1 = buildTap1(e, 9L, aotbc = weak)
        val rxOutcome = rx.receiveTapV3(
            InMemoryTapFieldV2().apply { put(weakTap1) }, strong,
            tapTera = TapTeraProof.create(e.bobRing, e.bobId, 30L)
        )
        assertTrue(rxOutcome is ReceiveOutcomeV3.ExtraRequired)
        assertNull("TERA counter must not commit before extra round completes", rx.lastSeenPeerTeraCounter)
        assertNull(committed)
        val pending = (rxOutcome as ReceiveOutcomeV3.ExtraRequired).pending

        // Sender side: bootstrap the same weak tap deterministically? Reuse the
        // tap meta to reconstruct sender state via completeHandshakeV3 is not
        // possible without matching ephemeral; instead sign a TapExtra directly
        // with alice's device key bound to the pending hashes/challenge.
        val challenge = pending.verifierChallenge!!
        val meta = linkedMapOf<String, Any?>(
            "sender" to "alice", "receiver" to "bob",
            "session" to pending.sessionId.toHex(), "ts" to NOW,
            "trust_score" to extraStrong.score(), "aotbc" to extraStrong.asMap(), "round" to 1
        )
        val extra = TapCodecV3Extra.signExtra(
            "alice", e.aliceId, e.aliceRing, Crypto.randomBytes(16),
            challenge.challenge, TapCodecV3Extra.tapHash(pending.tap1),
            TapCodecV3Extra.tapHash(pending.tap2), meta
        )
        val verified = rx.receiveExtra(extra, challenge, pending.tap1, pending.tap2, expectedSignerRing = e.aliceRing)
        assertFalse(verified.retryRequired)
        assertNull("still uncommitted until completeExtraHandshake", rx.lastSeenPeerTeraCounter)
        val done = rx.completeExtraHandshake()
        try {
            assertEquals(9L, rx.lastSeenPeerTeraCounter)
            assertEquals(9L, committed)
            assertTrue(done.extraUsed)
        } finally {
            done.keys.wiped()
        }
    }

    @Test
    fun normalAuditStoresLastSeenOnlyAfterAllGatesPass() {
        val e = env()
        var committed: Long? = null
        val rx = receiver(e, peerLastSeen = 3L, pinned = 4L, onCounter = { committed = it })
        // Stale tap (outside 60 s window) with valid counter 5 must not commit.
        val stale = buildTap1(e, 5L, ts = NOW - 61)
        assertThrows(LetheException.HandshakeError::class.java) {
            rx.receiveTapV3(InMemoryTapFieldV2().apply { put(stale) }, strong)
        }
        assertEquals("rejected stale tap must not advance lastSeen", 3L, rx.lastSeenPeerTeraCounter)
        assertNull(committed)
        // Tampered signature fails before TERA/commit.
        val badSigTap = buildTap1(e, 5L).let {
            it.copy(signature = it.signature.copyOf().also { s -> s[0] = (s[0].toInt() xor 1).toByte() })
        }
        assertThrows(LetheException.HandshakeError::class.java) {
            rx.receiveTapV3(InMemoryTapFieldV2().apply { put(badSigTap) }, strong, tapTera = TapTeraProof.create(e.bobRing, e.bobId, 6L))
        }
        assertEquals(3L, rx.lastSeenPeerTeraCounter)
        // Valid tap counter 5 commits 5 and callback receives it.
        val good = buildTap1(e, 5L)
        val outcome = rx.receiveTapV3(
            InMemoryTapFieldV2().apply { put(good) }, strong,
            tapTera = TapTeraProof.create(e.bobRing, e.bobId, 7L)
        )
        assertTrue(outcome is ReceiveOutcomeV3.Completed)
        (outcome as ReceiveOutcomeV3.Completed).result.keys.wiped()
        assertEquals(5L, rx.lastSeenPeerTeraCounter)
        assertEquals(5L, committed)
        // Replaying the exact same tap fails on nonce replay before any new commit.
        val replay = assertThrows(LetheException.HandshakeError::class.java) {
            rx.receiveTapV3(InMemoryTapFieldV2().apply { put(good) }, strong, tapTera = TapTeraProof.create(e.bobRing, e.bobId, 8L))
        }
        assertTrue(replay.message?.contains("replay") == true)
        assertEquals(5L, rx.lastSeenPeerTeraCounter)
    }
}
