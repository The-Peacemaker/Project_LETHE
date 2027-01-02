package com.projectlethe.app

import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.wipe
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.IssuerV2
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.TeraV2
import com.projectlethe.app.core.v2.TransferV3
import com.projectlethe.app.core.v2.V3
import com.projectlethe.app.link.Frame
import com.projectlethe.app.link.FrameChannel
import com.projectlethe.app.link.FrameType
import com.projectlethe.app.link.RealSessionV2
import com.projectlethe.app.link.ReceivedPackageV2
import com.projectlethe.app.link.SenderConfigV2
import com.projectlethe.app.link.SessionIdentityV2
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * JVM loopback tests for RealSessionV2 v3 extra round (D-AOTBC) and per-tap
 * TERA binding (D-TERA). Uses the same in-memory framed channel as
 * RealSessionV2Test plus an extra FrameType (RealSessionV2.FRAME_EXTRA = 9).
 */
class RealSessionV3ExtraTeraTest {
    private val work = File(System.getProperty("java.io.tmpdir") ?: ".", "lethe-real-session-v3-extra-tests")
    private val strong = AotbcInput(420.0, 0.02, 0, true)
    private val extraStrong = AotbcInput(300.0, 0.01, 0, true)
    private val weak = AotbcInput(3000.0, 0.5, 3, true)

    private class MemoryChannel : FrameChannel {
        val inbound = LinkedBlockingQueue<Frame>()
        var peer: MemoryChannel? = null
        @Volatile
        private var closed = false
        override fun send(type: Int, payload: ByteArray) {
            if (closed) throw java.io.IOException("channel closed")
            peer?.inbound?.put(Frame(type, payload.copyOf()))
        }
        override fun receive(): Frame {
            val frame = inbound.poll(30, TimeUnit.SECONDS) ?: throw java.io.IOException("receive timeout")
            if (frame.type == FrameType.ERROR) throw java.io.IOException("peer closed the link")
            return frame
        }
        override fun close() {
            if (closed) return
            closed = true
            peer?.inbound?.offer(Frame(FrameType.ERROR, "closed".toByteArray(StandardCharsets.UTF_8)))
        }
    }

    private class InterceptingChannel(
        private val delegate: FrameChannel,
        private val onSend: (Int, ByteArray) -> ByteArray
    ) : FrameChannel {
        override fun send(type: Int, payload: ByteArray) = delegate.send(type, onSend(type, payload))
        override fun receive(): Frame = delegate.receive()
        override fun close() = delegate.close()
    }

    private data class RunOutcome(
        val sender: ReceivedPackageV2?,
        val receiver: ReceivedPackageV2?,
        val senderError: Throwable?,
        val receiverError: Throwable?
    )

    private fun pair(): Pair<MemoryChannel, MemoryChannel> {
        val a = MemoryChannel()
        val b = MemoryChannel()
        a.peer = b
        b.peer = a
        return a to b
    }

    private fun identity(name: String, teraCounter: Long? = null): SessionIdentityV2 {
        val signer = SoftwareIdentity.generate()
        val ring = IssuerV2.provisionRing(signer.publicKey, "recovery-$name")
        return if (teraCounter == null) {
            SessionIdentityV2(name, signer, ring, IssuerV2.publicKey)
        } else {
            val record = TeraV2.createRecord(ring, signer, teraCounter)
            SessionIdentityV2(name, signer, ring, IssuerV2.publicKey, teraCounter, record)
        }
    }

    private fun sourceFile(name: String, text: String): File {
        work.mkdirs()
        val dir = File(work, "src-${System.nanoTime()}").apply { mkdirs() }
        return File(dir, name).apply { writeText(text, StandardCharsets.UTF_8) }
    }

    private fun <T> await(future: Future<T>): Pair<T?, Throwable?> = try {
        future.get(45, TimeUnit.SECONDS) to null
    } catch (e: ExecutionException) {
        null to (e.cause ?: e)
    } catch (e: Throwable) {
        null to e
    }

    private fun runSession(
        alpha: SessionIdentityV2,
        bravo: SessionIdentityV2,
        source: File,
        senderAotbc: AotbcInput = strong,
        receiverAotbc: AotbcInput = strong,
        extraAotbc: AotbcInput? = null,
        receiverExtraAotbc: AotbcInput? = null,
        senderPeerLastSeen: Long? = null,
        senderPeerPinned: Long? = null,
        receiverPeerLastSeen: Long? = null,
        receiverPeerPinned: Long? = null,
        onSenderPeerTera: (Long) -> Unit = {},
        onReceiverPeerTera: (Long) -> Unit = {},
        senderWrap: ((FrameChannel) -> FrameChannel)? = null,
        receiverWrap: ((FrameChannel) -> FrameChannel)? = null,
        receiverWork: File = File(work, "rx-${System.nanoTime()}").apply { mkdirs() }
    ): RunOutcome {
        val (sendRaw, receiveRaw) = pair()
        val sendCh = senderWrap?.invoke(sendRaw) ?: sendRaw
        val recvCh = receiverWrap?.invoke(receiveRaw) ?: receiveRaw
        val executor = Executors.newFixedThreadPool(2)
        try {
            val senderTask = executor.submit<ReceivedPackageV2> {
                try {
                    RealSessionV2(
                        alpha,
                        onPeerTeraCounter = onSenderPeerTera,
                        peerLastSeenTeraCounter = senderPeerLastSeen,
                        peerPinnedTeraCounter = senderPeerPinned
                    ).runSender(
                        sendCh,
                        SenderConfigV2(
                            sourceFile = source,
                            displayName = source.name,
                            mimeType = "text/plain",
                            originalSize = source.length(),
                            policy = PolicyV2(maxViews = 1, recipient = "@peer", recipientPub = "*"),
                            expectedPeerRing = bravo.ring,
                            expectedPeerName = "bravo",
                            aotbc = senderAotbc,
                            extraAotbc = extraAotbc
                        )
                    )
                } finally {
                    runCatching { sendRaw.close() }
                    runCatching { receiveRaw.close() }
                }
            }
            val receiverTask = executor.submit<ReceivedPackageV2> {
                try {
                    RealSessionV2(
                        bravo,
                        onPeerTeraCounter = onReceiverPeerTera,
                        peerLastSeenTeraCounter = receiverPeerLastSeen,
                        peerPinnedTeraCounter = receiverPeerPinned
                    ).runReceiver(
                        recvCh, alpha.ring, null, receiverAotbc, receiverWork,
                        receiverExtraAotbc = receiverExtraAotbc
                    )
                } finally {
                    runCatching { sendRaw.close() }
                    runCatching { receiveRaw.close() }
                }
            }
            val (sender, senderError) = await(senderTask)
            val (receiver, receiverError) = await(receiverTask)
            return RunOutcome(sender, receiver, senderError, receiverError)
        } finally {
            executor.shutdownNow()
        }
    }

    private fun assertDecrypts(
        outcome: RunOutcome,
        bravo: SessionIdentityV2,
        source: File,
        label: String
    ) {
        assertNull("$label: sender must not fail: ${outcome.senderError?.message}", outcome.senderError)
        assertNull("$label: receiver must not fail: ${outcome.receiverError?.message}", outcome.receiverError)
        val rx = outcome.receiver ?: throw AssertionError("$label: receiver result missing")
        val opened = File(work, "opened-${System.nanoTime()}.bin")
        try {
            TransferV3.openFile(
                chainRoot = rx.masterKey,
                manifestKey = rx.manifestKey,
                sessionId = rx.sessionId,
                filename = rx.envelope.filename,
                senderPub = rx.envelope.senderPub,
                receiverPub = bravo.signer.publicKey,
                policyDigest = rx.envelope.policyDigest,
                ciphertext = rx.ciphertextFile!!,
                destination = opened,
                expectedCiphertextSize = rx.envelope.ciphertextSize,
                expectedChunkCount = rx.envelope.chunkCount,
                expectedCiphertextDigest = rx.manifestDigestHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray(),
                expectedManifestMacHex = rx.envelope.manifestMac
            )
            assertArrayEquals("$label: decrypted payload mismatch", source.readBytes(), opened.readBytes())
        } finally {
            opened.delete()
        }
    }

    private fun cleanup(outcome: RunOutcome?) {
        outcome?.receiver?.let {
            wipe(it.masterKey, it.manifestKey)
            it.ciphertextFile?.delete()
            it.ciphertextFile?.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun strongScoresUseNoExtraRoundAndReportTeraCounters() {
        val source = sourceFile("strong.txt", "strong v3 loopback payload\n".repeat(2000))
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        var senderSaw: Long? = null
        var receiverSaw: Long? = null
        val outcome = runSession(
            alpha, bravo, source,
            onSenderPeerTera = { senderSaw = it },
            onReceiverPeerTera = { receiverSaw = it }
        )
        try {
            assertDecrypts(outcome, bravo, source, "strong")
            val sent = outcome.sender!!
            val rx = outcome.receiver!!
            assertFalse(sent.extraUsed)
            assertFalse(rx.extraUsed)
            assertEquals(0, sent.extraMessages)
            assertEquals(0, rx.extraMessages)
            assertEquals(0L, sent.peerTeraCounter)
            assertEquals(0L, rx.peerTeraCounter)
            assertEquals(0L, senderSaw)
            assertEquals(0L, receiverSaw)
        } finally {
            cleanup(outcome)
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun weakSenderTapTriggersSignedExtraRoundAndSucceeds() {
        val source = sourceFile("weak-sender.txt", "weak sender extra round payload\n".repeat(2500))
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(
            alpha, bravo, source,
            senderAotbc = weak,
            receiverAotbc = strong,
            extraAotbc = extraStrong
        )
        try {
            assertDecrypts(outcome, bravo, source, "weak sender extra")
            val sent = outcome.sender!!
            val rx = outcome.receiver!!
            assertTrue("sender result must record extra round", sent.extraUsed)
            assertTrue("receiver result must record extra round", rx.extraUsed)
            assertEquals(1, sent.extraMessages)
            assertEquals(1, rx.extraMessages)
        } finally {
            cleanup(outcome)
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun weakSenderWithoutExtraAotbcFailsClosed() {
        val source = sourceFile("weak-noextra.txt", "weak sender without extra aotbc")
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(
            alpha, bravo, source,
            senderAotbc = weak,
            receiverAotbc = strong,
            extraAotbc = null
        )
        try {
            assertNull(outcome.sender)
            assertNull(outcome.receiver)
            assertNotNull("sender must fail closed without extraAotbc", outcome.senderError)
            assertTrue(outcome.senderError is LetheException.HandshakeError)
            val msg = outcome.senderError!!.message ?: ""
            assertTrue("unexpected sender error: $msg", msg.contains("extraAotbc") || msg.contains("fail-closed"))
            assertNotNull("receiver must not complete without the extra message", outcome.receiverError)
        } finally {
            cleanup(outcome)
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun weakReceiverTapTriggersSymmetricSignedExtraRound() {
        val source = sourceFile("weak-receiver.txt", "weak receiver symmetric extra payload\n".repeat(2500))
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(
            alpha, bravo, source,
            senderAotbc = strong,
            receiverAotbc = weak,
            receiverExtraAotbc = extraStrong
        )
        try {
            assertDecrypts(outcome, bravo, source, "weak receiver extra")
            assertTrue(outcome.sender!!.extraUsed)
            assertTrue(outcome.receiver!!.extraUsed)
            assertEquals(1, outcome.sender!!.extraMessages)
            assertEquals(1, outcome.receiver!!.extraMessages)
        } finally {
            cleanup(outcome)
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun weakReceiverWithoutExtraAotbcFailsClosed() {
        val source = sourceFile("weak-rx-noextra.txt", "weak receiver without extra")
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(
            alpha, bravo, source,
            senderAotbc = strong,
            receiverAotbc = weak,
            receiverExtraAotbc = null
        )
        try {
            assertNull(outcome.sender)
            assertNull(outcome.receiver)
            assertNotNull("receiver must fail closed without receiverExtraAotbc", outcome.receiverError)
            val msg = outcome.receiverError!!.message ?: ""
            assertTrue("unexpected receiver error: $msg", msg.contains("receiverExtraAotbc") || msg.contains("fail-closed"))
            assertNotNull(outcome.senderError)
        } finally {
            cleanup(outcome)
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun bothTapsWeakRequireTwoSignedExtrasAndSucceed() {
        val source = sourceFile("both-weak.txt", "both weak taps payload\n".repeat(2500))
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(
            alpha, bravo, source,
            senderAotbc = weak,
            receiverAotbc = weak,
            extraAotbc = extraStrong,
            receiverExtraAotbc = extraStrong
        )
        try {
            assertDecrypts(outcome, bravo, source, "both weak")
            assertTrue(outcome.sender!!.extraUsed)
            assertTrue(outcome.receiver!!.extraUsed)
            assertEquals(2, outcome.sender!!.extraMessages)
            assertEquals(2, outcome.receiver!!.extraMessages)
        } finally {
            cleanup(outcome)
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun hardGateAttestationFalseFailsImmediatelyWithoutExtraFrames() {
        val source = sourceFile("hardgate.txt", "hard gate fail closed")
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        var extraFrames = 0
        val outcome = runSession(
            alpha, bravo, source,
            senderAotbc = AotbcInput(420.0, 0.02, 0, false),
            receiverAotbc = strong,
            extraAotbc = extraStrong,
            senderWrap = { raw ->
                InterceptingChannel(raw) { type, payload ->
                    if (type == RealSessionV2.FRAME_EXTRA) extraFrames++
                    payload
                }
            }
        )
        try {
            assertNull(outcome.receiver)
            assertNotNull(outcome.receiverError)
            assertTrue(outcome.receiverError is LetheException.HandshakeError)
            assertTrue(outcome.receiverError!!.message?.contains("fail-closed") == true)
            assertEquals("hard gate must not open an extra round", 0, extraFrames)
        } finally {
            cleanup(outcome)
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun tamperedExtraSignatureFailsClosed() {
        val source = sourceFile("tamper-extra-sig.txt", "tamper extra signature payload\n".repeat(500))
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(
            alpha, bravo, source,
            senderAotbc = weak,
            receiverAotbc = strong,
            extraAotbc = extraStrong,
            senderWrap = { raw ->
                InterceptingChannel(raw) { type, payload ->
                    if (type == RealSessionV2.FRAME_EXTRA) {
                        val obj = JSONObject(String(payload, StandardCharsets.UTF_8))
                        if (obj.optString("tag") == "tap_extra") {
                            obj.put("signature", Base64.getEncoder().encodeToString(ByteArray(64)))
                            obj.toString().toByteArray(StandardCharsets.UTF_8)
                        } else payload
                    } else payload
                }
            }
        )
        try {
            assertNull(outcome.receiver)
            assertNotNull(outcome.receiverError)
            assertTrue(outcome.receiverError is LetheException.HandshakeError)
            val msg = outcome.receiverError!!.message ?: ""
            assertTrue("unexpected receiver error: $msg", msg.contains("signature") || msg.contains("extra"))
            assertNotNull(outcome.senderError)
        } finally {
            cleanup(outcome)
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun tamperedExtraChallengeRequestFailsFreshnessBinding() {
        val source = sourceFile("tamper-extra-challenge.txt", "tamper extra challenge payload\n".repeat(500))
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(
            alpha, bravo, source,
            senderAotbc = weak,
            receiverAotbc = strong,
            extraAotbc = extraStrong,
            receiverWrap = { raw ->
                InterceptingChannel(raw) { type, payload ->
                    if (type == RealSessionV2.FRAME_EXTRA) {
                        val obj = JSONObject(String(payload, StandardCharsets.UTF_8))
                        if (obj.optString("kind") == "extra_request") {
                            obj.put("challenge", Base64.getEncoder().encodeToString(ByteArray(32) { 0x55 }))
                            obj.toString().toByteArray(StandardCharsets.UTF_8)
                        } else payload
                    } else payload
                }
            }
        )
        try {
            assertNull(outcome.receiver)
            assertNotNull(outcome.receiverError)
            assertTrue(outcome.receiverError is LetheException.HandshakeError)
            assertTrue(
                "receiver must reject a modified challenge: ${outcome.receiverError?.message}",
                outcome.receiverError!!.message?.contains("challenge") == true
            )
        } finally {
            cleanup(outcome)
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun teraPinnedAndMonotonicCountersEnforcedInRealSession() {
        val alpha = identity("alpha", teraCounter = 5L)
        val bravo = identity("bravo", teraCounter = 8L)
        val source = sourceFile("tera.txt", "tera per-tap loopback payload\n".repeat(1500))
        var senderSaw: Long? = null
        var receiverSaw: Long? = null
        val ok = runSession(
            alpha, bravo, source,
            senderPeerLastSeen = 7L, senderPeerPinned = 8L,
            receiverPeerLastSeen = 4L, receiverPeerPinned = 5L,
            onSenderPeerTera = { senderSaw = it },
            onReceiverPeerTera = { receiverSaw = it }
        )
        try {
            assertDecrypts(ok, bravo, source, "tera pinned ok")
            assertEquals(5L, ok.receiver!!.peerTeraCounter)
            assertEquals(8L, ok.sender!!.peerTeraCounter)
            assertEquals(5L, receiverSaw)
            assertEquals(8L, senderSaw)
        } finally {
            cleanup(ok)
        }

        // Sender tap counter 4 is below the receiver's pinned baseline 5 -> reject.
        val oldAlpha = identity("alpha-old", teraCounter = 4L)
        val belowPin = runSession(
            oldAlpha, bravo, source,
            receiverPeerLastSeen = 3L, receiverPeerPinned = 5L
        )
        try {
            assertNull(belowPin.receiver)
            assertNotNull(belowPin.receiverError)
            assertTrue(belowPin.receiverError is LetheException.HandshakeError)
            val msg = belowPin.receiverError!!.message ?: ""
            assertTrue("unexpected TERA pin error: $msg", msg.contains("TERA") && msg.contains("pinned"))
        } finally {
            cleanup(belowPin)
        }

        // Equal counter (5 <= last seen 5) is a replay/rollback -> reject.
        val equalAlpha = identity("alpha-equal", teraCounter = 5L)
        val equal = runSession(
            equalAlpha, bravo, source,
            receiverPeerLastSeen = 5L
        )
        try {
            assertNull(equal.receiver)
            assertNotNull(equal.receiverError)
            val msg = equal.receiverError!!.message ?: ""
            assertTrue("unexpected TERA rollback error: $msg", msg.contains("TERA") && msg.contains("rollback"))
        } finally {
            cleanup(equal)
        }

        // Sender audits Tap2: receiver counter 8 <= sender's last seen 8 -> reject.
        val senderSide = runSession(
            alpha, bravo, source,
            senderPeerLastSeen = 8L
        )
        try {
            assertNull(senderSide.sender)
            assertNotNull(senderSide.senderError)
            assertTrue(senderSide.senderError is LetheException.HandshakeError)
            val msg = senderSide.senderError!!.message ?: ""
            assertTrue("unexpected sender TERA rollback error: $msg", msg.contains("TERA") && msg.contains("rollback"))
        } finally {
            cleanup(senderSide)
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun incompleteTeraIdentityFailsClosed() {
        val signer = SoftwareIdentity.generate()
        val ring = IssuerV2.provisionRing(signer.publicKey, "recovery-incomplete")
        val badIdentity = SessionIdentityV2(
            "bad", signer, ring, IssuerV2.publicKey, teraCounter = 1L, teraRecord = null
        )
        val err = try {
            badIdentity.resolveTeraProof()
            null
        } catch (e: LetheException.HandshakeError) {
            e
        }
        assertNotNull(err)
        assertTrue(err!!.message?.contains("TERA fail-closed") == true)
        // Supplying a record whose counter does not match teraCounter also fails.
        val record = TeraV2.createRecord(ring, signer, 1L)
        val mismatch = SessionIdentityV2(
            "bad2", signer, ring, IssuerV2.publicKey, teraCounter = 2L, teraRecord = record
        )
        val err2 = try {
            mismatch.resolveTeraProof()
            null
        } catch (e: LetheException.HandshakeError) {
            e
        }
        assertNotNull(err2)
        assertTrue(err2!!.message?.contains("counter does not match record") == true)
    }
}
