package com.projectlethe.app

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.InMemoryTapFieldV2
import com.projectlethe.app.core.v2.IssuerV2
import com.projectlethe.app.core.v2.LetheDeviceV2
import com.projectlethe.app.core.v2.TapCodecV2
import com.projectlethe.app.core.v2.TapMessageV2
import com.projectlethe.app.core.v2.V2
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** Replay hardening (D-REPLAY): timestamped 60 s window cache with fail-closed cap. */
class ReplayHardeningTest {
    private val aotbc = AotbcInput(420.0, 0.02, 0, true)
    private val score = aotbc.score()

    private data class Device(
        val identity: SoftwareIdentity,
        val ring: com.projectlethe.app.core.Ring,
        val name: String
    )

    private fun device(name: String): Device {
        val identity = SoftwareIdentity.generate()
        val ring = IssuerV2.provisionRing(identity.publicKey, "replay-$name")
        return Device(identity, ring, name)
    }

    private fun signTap1(
        sender: Device,
        receiverName: String,
        nonce: ByteArray,
        ts: Long,
        sessionId: ByteArray
    ): TapMessageV2 {
        val meta = linkedMapOf<String, Any?>(
            "sender" to sender.name,
            "receiver" to receiverName,
            "session" to sessionId.toHex(),
            "ts" to ts,
            "trust_score" to score,
            "aotbc" to aotbc.asMap()
        )
        val ephemeral = Crypto.generateX25519KeyPair()
        try {
            return TapCodecV2.signMessage(
                tag = "tap1",
                senderId = sender.name,
                identity = sender.identity,
                ring = sender.ring,
                ephPub = ephemeral.publicKey,
                nonce = nonce,
                challenge = Crypto.randomBytes(V2.CHALLENGE_BYTES),
                meta = meta
            )
        } finally {
            ephemeral.privateKey.fill(0)
        }
    }

    private fun receiver(
        bravo: Device,
        clock: () -> Long,
        snapshot: List<String> = emptyList()
    ): LetheDeviceV2 = LetheDeviceV2(
        name = bravo.name,
        identity = bravo.identity,
        ring = bravo.ring,
        issuerPub = IssuerV2.publicKey,
        clock = clock,
        replaySnapshot = snapshot
    )

    @Test
    fun moreThan128FreshNoncesDoNotEvictTheFirstNonceWithinWindow() {
        val fixedNow = 1790000000L
        val alpha = device("alpha")
        val bravo = device("bravo")
        val clock = { fixedNow }
        val sender = LetheDeviceV2(
            name = alpha.name,
            identity = alpha.identity,
            ring = alpha.ring,
            issuerPub = IssuerV2.publicKey,
            clock = clock
        )
        val rx = receiver(bravo, clock)
        var firstTap: TapMessageV2? = null
        var firstNonceHex = ""
        for (i in 0 until 140) {
            val field = InMemoryTapFieldV2()
            val boot = sender.bootstrapTap(
                field,
                receiverId = bravo.name,
                sessionId = Crypto.randomBytes(V2.SESSION_ID_BYTES),
                aotbc = aotbc
            )
            if (i == 0) {
                firstTap = boot.message
                firstNonceHex = boot.message.nonce.toHex()
            }
            val received = rx.receiveTap(field, aotbc = aotbc)
            assertNotNull(received.reply)
            received.keys.wiped()
        }
        assertEquals(140, rx.replayEntries.size)
        assertTrue("first nonce must still be present after 139 later nonces", rx.replayEntries.containsKey(firstNonceHex))
        assertEquals(fixedNow, rx.replayEntries[firstNonceHex])
        // Replaying the very first tap (more than 128 later taps) must still be rejected.
        val replayField = InMemoryTapFieldV2()
        replayField.put(firstTap!!)
        val failure = assertThrows(LetheException.HandshakeError::class.java) {
            rx.receiveTap(replayField, aotbc = aotbc)
        }
        assertTrue("expected replay rejection, got: ${failure.message}", failure.message?.contains("replay") == true)
        // Snapshot tokens carry timestamps and roundtrip into a new device.
        val memory = rx.replayMemory
        assertEquals(140, memory.size)
        assertTrue(memory.all { it.contains('@') })
        val restored = receiver(bravo, clock, memory)
        assertTrue(restored.replayEntries.containsKey(firstNonceHex))
        assertEquals(fixedNow, restored.replayEntries[firstNonceHex])
    }

    @Test
    fun timestampedWindowPrunesOnlyAfter60Seconds() {
        var now = 1000L
        val alpha = device("alpha")
        val bravo = device("bravo")
        val clock = { now }
        val rx = receiver(bravo, clock, emptyList())
        val sessionId = Crypto.randomBytes(V2.SESSION_ID_BYTES)
        val nonce = ByteArray(16) { (it * 3 + 7).toByte() }

        val firstField = InMemoryTapFieldV2()
        firstField.put(signTap1(alpha, bravo.name, nonce, now, sessionId))
        val first = rx.receiveTap(firstField, aotbc = aotbc)
        first.keys.wiped()
        assertEquals(1000L, rx.replayEntries[nonce.toHex()])

        // 59 s later: still fresh -> duplicate rejected.
        now = 1059L
        val dup59 = InMemoryTapFieldV2()
        dup59.put(signTap1(alpha, bravo.name, nonce, now, sessionId))
        assertThrows(LetheException.HandshakeError::class.java) {
            rx.receiveTap(dup59, aotbc = aotbc)
        }

        // Exactly 60 s later: boundary is inclusive (now - seen > 60 prunes).
        now = 1060L
        val dup60 = InMemoryTapFieldV2()
        dup60.put(signTap1(alpha, bravo.name, nonce, now, sessionId))
        assertThrows(LetheException.HandshakeError::class.java) {
            rx.receiveTap(dup60, aotbc = aotbc)
        }

        // 61 s later: entry is older than the freshness window and is pruned;
        // the same nonce in a new, fresh tap is accepted again.
        now = 1061L
        val fresh = InMemoryTapFieldV2()
        fresh.put(signTap1(alpha, bravo.name, nonce, now, sessionId))
        val accepted = rx.receiveTap(fresh, aotbc = aotbc)
        accepted.keys.wiped()
        assertEquals(1061L, rx.replayEntries[nonce.toHex()])
    }

    @Test
    fun replayCacheFullFailsClosedWithoutEvictingFreshNonces() {
        val now = 2000L
        val alpha = device("alpha")
        val bravo = device("bravo")
        val clock = { now }
        // Build exactly REPLAY_CAPACITY fresh timestamped entries.
        val snapshot = ArrayList<String>(LetheDeviceV2.REPLAY_CAPACITY)
        for (i in 0 until LetheDeviceV2.REPLAY_CAPACITY) {
            val nonceHex = V2.concat(V2.be32(i), ByteArray(12)).toHex()
            snapshot += "$nonceHex@$now"
        }
        val full = receiver(bravo, clock, snapshot)
        assertEquals(LetheDeviceV2.REPLAY_CAPACITY, full.replayEntries.size)
        val firstNonceHex = V2.concat(V2.be32(0), ByteArray(12)).toHex()
        val sessionId = Crypto.randomBytes(V2.SESSION_ID_BYTES)
        val freshTap = signTap1(alpha, bravo.name, ByteArray(16) { 0x5A }, now, sessionId)
        val field = InMemoryTapFieldV2()
        field.put(freshTap)
        val failure = assertThrows(LetheException.HandshakeError::class.java) {
            full.receiveTap(field, aotbc = aotbc)
        }
        assertTrue(
            "expected fail-closed replay cache error, got: ${failure.message}",
            failure.message?.contains("replay cache full") == true
        )
        // Nothing was evicted: the oldest fresh nonce is still retained and
        // the rejected nonce was not stored.
        assertEquals(LetheDeviceV2.REPLAY_CAPACITY, full.replayEntries.size)
        assertTrue(full.replayEntries.containsKey(firstNonceHex))
        assertFalse(full.replayEntries.containsKey(freshTap.nonce.toHex()))

        // Once the entries age past 60 s they are pruned and new taps are accepted.
        val expiredSnapshot = snapshot.map { (it.substringBefore('@')) + "@${now - 61}" }
        val expired = receiver(bravo, clock, expiredSnapshot)
        assertTrue("expired snapshot entries must be pruned on load", expired.replayEntries.isEmpty())
        val field2 = InMemoryTapFieldV2()
        field2.put(freshTap)
        val accepted = expired.receiveTap(field2, aotbc = aotbc)
        accepted.keys.wiped()
        assertTrue(expired.replayEntries.containsKey(freshTap.nonce.toHex()))
    }

    @Test
    fun legacyPlainSnapshotIsAcceptedWithImplicitNowTimestamp() {
        val now = 3000L
        val alpha = device("alpha")
        val bravo = device("bravo")
        val clock = { now }
        val nonce = ByteArray(16) { (it * 5 + 1).toByte() }
        val sessionId = Crypto.randomBytes(V2.SESSION_ID_BYTES)
        val tap = signTap1(alpha, bravo.name, nonce, now, sessionId)

        // Old ReplayStore persisted a plain comma-separated nonce list; those
        // entries load with an implicit timestamp of clock() (retained 60 s).
        val legacy = receiver(bravo, clock, listOf(nonce.toHex()))
        val field = InMemoryTapFieldV2()
        field.put(tap)
        val failure = assertThrows(LetheException.HandshakeError::class.java) {
            legacy.receiveTap(field, aotbc = aotbc)
        }
        assertTrue(failure.message?.contains("replay") == true)
        assertEquals(now, legacy.replayEntries[nonce.toHex()])

        // An explicitly expired token is pruned and does not block the tap.
        val expired = receiver(bravo, clock, listOf("${nonce.toHex()}@${now - 61}"))
        assertTrue(expired.replayEntries.isEmpty())
        val field2 = InMemoryTapFieldV2()
        field2.put(tap)
        val accepted = expired.receiveTap(field2, aotbc = aotbc)
        accepted.keys.wiped()
        assertTrue(expired.replayEntries.containsKey(nonce.toHex()))
    }
}
