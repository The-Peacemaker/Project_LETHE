package com.projectlethe.app

import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.wipe
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.IssuerV2
import com.projectlethe.app.core.v2.KeysV2
import com.projectlethe.app.core.v2.PccpV2
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.TransferV2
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
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * JVM tests for the LETHE v2 real session engine over an in-memory framed
 * channel (same framing as the TCP socket channel). The production socket path
 * is exercised by TwoPhoneLoopbackV2Test on device.
 */
class RealSessionV2Test {
    private val work = File(System.getProperty("java.io.tmpdir") ?: ".", "lethe-real-session-v2-tests")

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
        override fun send(type: Int, payload: ByteArray) {
            delegate.send(type, onSend(type, payload))
        }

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

    private fun identity(name: String): SessionIdentityV2 {
        val signer = SoftwareIdentity.generate()
        val ring = IssuerV2.provisionRing(signer.publicKey, "recovery-$name")
        return SessionIdentityV2(name, signer, ring, IssuerV2.publicKey)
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
        policy: PolicyV2 = PolicyV2(maxViews = 1, recipient = "@peer", recipientPub = "*"),
        policies: List<PolicyV2> = emptyList(),
        senderAotbc: AotbcInput = AotbcInput(420.0, 0.02, 0, true),
        receiverAotbc: AotbcInput = AotbcInput(420.0, 0.02, 0, true),
        senderPin: Ring = bravo.ring,
        receiverPin: Ring = alpha.ring,
        senderClock: () -> Long = { System.currentTimeMillis() / 1000L },
        receiverClock: () -> Long = senderClock,
        senderReplaySnapshot: List<String> = emptyList(),
        receiverReplaySnapshot: List<String> = emptyList(),
        receiverWork: File = File(work, "rx-${System.nanoTime()}").apply { mkdirs() },
        senderWrap: ((FrameChannel) -> FrameChannel)? = null,
        receiverWrap: ((FrameChannel) -> FrameChannel)? = null,
        receiverOnReplayMemory: (List<String>) -> Unit = {},
        senderSchedule: String? = V3.SCHEDULE_RATCHET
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
                        clock = senderClock,
                        replaySnapshot = senderReplaySnapshot
                    ).runSender(
                        sendCh,
                        SenderConfigV2(
                            sourceFile = source,
                            displayName = source.name,
                            mimeType = "text/plain",
                            originalSize = source.length(),
                            policy = policy,
                            policies = policies,
                            expectedPeerRing = senderPin,
                            expectedPeerName = "bravo",
                            aotbc = senderAotbc,
                            schedule = senderSchedule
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
                        clock = receiverClock,
                        replaySnapshot = receiverReplaySnapshot,
                        onReplayMemory = receiverOnReplayMemory
                    ).runReceiver(recvCh, receiverPin, null, receiverAotbc, receiverWork)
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

    @Test
    fun fullSendReceiveDerivesMatchingKeysAndVerifiesFlight() {
        val source = sourceFile("payload.txt", "LETHE v2 real session test payload.\n".repeat(4000))
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(
            alpha, bravo, source,
            policy = PolicyV2(maxViews = 1, recipient = "@peer", recipientPub = "*", note = "unit test v2 flight")
        )
        try {
            assertNull("sender must not fail: ${outcome.senderError?.message}", outcome.senderError)
            assertNull("receiver must not fail: ${outcome.receiverError?.message}", outcome.receiverError)
            val sent = outcome.sender!!
            val rx = outcome.receiver!!
            assertEquals("bravo", sent.peerName)
            assertEquals("alpha", rx.peerName)
            assertArrayEquals("sender must pin the receiver ring", bravo.ring.pack(), sent.peerRing.pack())
            assertArrayEquals("receiver must pin the sender ring", alpha.ring.pack(), rx.peerRing.pack())
            assertTrue("sender result must not retain the master key", sent.masterKey.isEmpty())
            assertTrue("sender result must not retain the manifest key", sent.manifestKey.isEmpty())
            assertNull("sender result must not retain ciphertext", sent.ciphertextFile)
            assertEquals(32, rx.masterKey.size)
            assertEquals(32, rx.manifestKey.size)
            assertEquals("new v3 sessions use the FSKE ratchet by default", V3.SCHEDULE_RATCHET, rx.schedule)
            assertEquals(V3.SCHEDULE_RATCHET, rx.envelope.schedule)
            assertNotNull("receiver staged ciphertext", rx.ciphertextFile)
            assertEquals(rx.ciphertextSize, rx.ciphertextFile!!.length())
            assertEquals("bravo", rx.selectedPolicy.recipient)
            assertEquals("bravo", rx.envelope.policy.recipient)
            assertEquals("payload.txt.enc", rx.envelope.filename)
            assertEquals("payload.txt", rx.displayName)
            assertTrue(rx.envelope.verifySignature())
            assertArrayEquals(alpha.signer.publicKey, rx.envelope.senderPub)
            assertTrue(rx.envelope.checkIntegrityHash(rx.manifestDigestHex))
            assertEquals(rx.envelope.manifestMac, rx.manifestMacHex)
            assertEquals(rx.selectedPolicy, rx.envelope.policy)

            val opened = File(work, "opened-${System.nanoTime()}.txt")
            val digest = rx.manifestDigestHex.hexToBytes()
            if (rx.schedule == V3.SCHEDULE_RATCHET) {
                // v3: rx.masterKey carries chainRoot (the KeySlot key), not master.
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
                    expectedCiphertextDigest = digest,
                    expectedManifestMacHex = rx.envelope.manifestMac
                )
            } else {
                TransferV2.openFile(
                    masterKey = rx.masterKey,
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
                    expectedCiphertextDigest = digest,
                    expectedManifestMacHex = rx.envelope.manifestMac
                )
            }
            assertArrayEquals(source.readBytes(), opened.readBytes())
            assertTrue(rx.ciphertextSize > source.length())
            opened.delete()
        } finally {
            outcome.receiver?.let {
                wipe(it.masterKey, it.manifestKey)
                it.ciphertextFile?.delete()
                it.ciphertextFile?.parentFile?.deleteRecursively()
            }
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun legacyV2ScheduleStillRoundtripsWhenExplicitlyRequested() {
        val source = sourceFile("legacy-v2.txt", "legacy v2 schedule payload\n".repeat(500))
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(alpha, bravo, source, senderSchedule = null)
        try {
            assertNull("sender must not fail: ${outcome.senderError?.message}", outcome.senderError)
            assertNull("receiver must not fail: ${outcome.receiverError?.message}", outcome.receiverError)
            val sent = outcome.sender!!
            val rx = outcome.receiver!!
            assertNull(sent.schedule)
            assertNull(rx.schedule)
            assertNull(rx.envelope.schedule)
            assertEquals(32, rx.masterKey.size)
            assertEquals(32, rx.manifestKey.size)
            val opened = File(work, "opened-legacy-${System.nanoTime()}.txt")
            val digest = rx.manifestDigestHex.hexToBytes()
            TransferV2.openFile(
                masterKey = rx.masterKey,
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
                expectedCiphertextDigest = digest,
                expectedManifestMacHex = rx.envelope.manifestMac
            )
            assertArrayEquals(source.readBytes(), opened.readBytes())
            opened.delete()
        } finally {
            outcome.receiver?.let {
                wipe(it.masterKey, it.manifestKey)
                it.ciphertextFile?.delete()
                it.ciphertextFile?.parentFile?.deleteRecursively()
            }
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun senderRejectsTap2FromRingOtherThanTheNfcPinnedPeer() {
        val source = sourceFile("negative.txt", "negative")
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val attacker = identity("attacker")
        val outcome = runSession(alpha, bravo, source, senderPin = attacker.ring)
        try {
            assertNull(outcome.sender)
            assertNotNull("sender must reject a Tap2 ring that differs from the NFC pin", outcome.senderError)
            assertTrue(outcome.senderError is LetheException.HandshakeError)
            assertTrue(
                "rejection should name the ring pin, got: ${outcome.senderError?.message}",
                outcome.senderError?.message?.contains("ring") == true
            )
        } finally {
            outcome.receiver?.let {
                wipe(it.masterKey, it.manifestKey)
                it.ciphertextFile?.delete()
                it.ciphertextFile?.parentFile?.deleteRecursively()
            }
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun receiverRejectsTap1FromRingOtherThanTheNfcPinnedPeer() {
        val source = sourceFile("negative-rx.txt", "negative rx")
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val attacker = identity("attacker")
        val outcome = runSession(alpha, bravo, source, receiverPin = attacker.ring)
        try {
            assertNull(outcome.receiver)
            assertNotNull("receiver must reject a Tap1 ring that differs from the NFC pin", outcome.receiverError)
            assertTrue(outcome.receiverError is LetheException.HandshakeError)
            assertTrue(
                "rejection should name the ring pin, got: ${outcome.receiverError?.message}",
                outcome.receiverError?.message?.contains("ring") == true
            )
        } finally {
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun replayedTap1AcrossSessionsRejectedByReplayMemorySnapshot() {
        val fixedNow = 1790000000L
        val source = sourceFile("replay.txt", "replay memory test")
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        var capturedTap1: ByteArray? = null
        var replayMemory: List<String> = emptyList()
        val first = runSession(
            alpha, bravo, source,
            senderClock = { fixedNow },
            receiverClock = { fixedNow },
            senderWrap = { raw ->
                InterceptingChannel(raw) { type, payload ->
                    if (type == FrameType.TAP) {
                        val obj = JSONObject(String(payload, StandardCharsets.UTF_8))
                        if (obj.optString("tag") == "tap1") capturedTap1 = payload.copyOf()
                    }
                    payload
                }
            },
            receiverOnReplayMemory = { replayMemory = it }
        )
        try {
            assertNull("first sender must succeed: ${first.senderError?.message}", first.senderError)
            assertNull("first receiver must succeed: ${first.receiverError?.message}", first.receiverError)
            assertNotNull("first session Tap1 must be captured", capturedTap1)
            assertTrue("replay memory must record the Tap1 nonce", replayMemory.isNotEmpty())
            first.receiver?.let {
                wipe(it.masterKey, it.manifestKey)
                it.ciphertextFile?.delete()
                it.ciphertextFile?.parentFile?.deleteRecursively()
            }

            val (fakeRaw, recvRaw) = pair()
            val executor = Executors.newFixedThreadPool(2)
            try {
                val recvTask = executor.submit<ReceivedPackageV2> {
                    try {
                        RealSessionV2(
                            bravo,
                            clock = { fixedNow },
                            replaySnapshot = replayMemory
                        ).runReceiver(
                            recvRaw,
                            alpha.ring,
                            null,
                            AotbcInput(420.0, 0.02, 0, true),
                            File(work, "rx-replay-${System.nanoTime()}").apply { mkdirs() }
                        )
                    } finally {
                        runCatching { fakeRaw.close() }
                        runCatching { recvRaw.close() }
                    }
                }
                val ready = fakeRaw.receive()
                assertEquals(FrameType.READY, ready.type)
                val hello = JSONObject()
                    .put("v", 2)
                    .put("role", "sender")
                    .put("name", "alpha")
                    .put("device_pub", alpha.signer.publicKey.toHex())
                    .put("nonce", "00".repeat(16))
                    .put("ts", fixedNow)
                fakeRaw.send(FrameType.HELLO, hello.toString().toByteArray(StandardCharsets.UTF_8))
                fakeRaw.send(FrameType.TAP, capturedTap1!!)
                val (received, failure) = await(recvTask)
                assertNull(received)
                assertNotNull("replayed Tap1 must be rejected", failure)
                assertTrue(failure is LetheException.HandshakeError)
                assertTrue(
                    "rejection should name the replay, got: ${failure?.message}",
                    failure?.message?.contains("replay") == true
                )
            } finally {
                executor.shutdownNow()
                runCatching { fakeRaw.close() }
                runCatching { recvRaw.close() }
            }
        } finally {
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun tamperedFlightChunkRejectedBeforeAckAndStagedDeleted() {
        val source = sourceFile("tamper.txt", "tamper me in flight ".repeat(12000))
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val rxWork = File(work, "rx-tamper-${System.nanoTime()}").apply { mkdirs() }
        val outcome = runSession(
            alpha, bravo, source,
            receiverWork = rxWork,
            senderWrap = { raw ->
                InterceptingChannel(raw) { type, payload ->
                    if (type == FrameType.FLIGHT_CHUNK && payload.isNotEmpty()) {
                        val copy = payload.copyOf()
                        copy[copy.size - 1] = (copy[copy.size - 1].toInt() xor 0x01).toByte()
                        copy
                    } else {
                        payload
                    }
                }
            }
        )
        try {
            assertNull(outcome.receiver)
            assertNotNull(outcome.receiverError)
            assertTrue(outcome.receiverError is LetheException.TransferError)
            val message = outcome.receiverError!!.message ?: ""
            assertTrue("unexpected error: $message", message.contains("digest") || message.contains("manifest"))
            assertNotNull("sender must not receive a receipt", outcome.senderError)
            val leftovers = rxWork.listFiles()?.filter { it.name.startsWith("received-") } ?: emptyList()
            assertTrue("staged ciphertext must be deleted on rejection", leftovers.isEmpty())

            // Pre-accept GCM tag verification must reject a ciphertext whose
            // size, digest and manifest MAC are all self-consistent but whose
            // GCM tag is broken (discard-sink verification pass).
            val keys = KeysV2.derive(ByteArray(32) { (it * 7 + 3).toByte() }, ByteArray(16) { (it + 1).toByte() })
            val sessionId = keys.sessionId
            val filename = "report.txt.enc"
            val senderPub = alpha.signer.publicKey
            val receiverPub = bravo.signer.publicKey
            val policyDigest = PccpV2.policyDigest(PolicyV2(recipientPub = receiverPub.toHex()))
            val sealed = TransferV2.sealBytes(
                keys, filename, senderPub, receiverPub, policyDigest,
                ByteArray(70000) { (it * 5).toByte() }
            )
            val tampered = sealed.ciphertext.copyOf()
            tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0x01).toByte()
            val digest = tampered.sha256()
            val macHex = TransferV2.manifestMacHex(
                keys.manifestKey, sessionId, tampered.size.toLong(), sealed.stats.chunkCount, digest
            )
            val failure = assertThrows(LetheException.TransferError::class.java) {
                TransferV2.verifyStaged(
                    keys.masterKey, keys.manifestKey, sessionId, filename,
                    senderPub, receiverPub, policyDigest, tampered,
                    tampered.size.toLong(), sealed.stats.chunkCount, digest, macHex
                )
            }
            assertTrue(
                "expected tag failure, got: ${failure.message}",
                failure.message?.contains("tag") == true || failure.message?.contains("tampered") == true
            )
            keys.wiped()
        } finally {
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun forgedReceiptMacRejectedBySender() {
        val source = sourceFile("receipt.txt", "receipt mac test ".repeat(1000))
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(
            alpha, bravo, source,
            receiverWrap = { raw ->
                InterceptingChannel(raw) { type, payload ->
                    if (type == FrameType.ACK) {
                        val obj = JSONObject(String(payload, StandardCharsets.UTF_8))
                        if (obj.optString("status") == "received") {
                            obj.put("mac", "00".repeat(32))
                            obj.toString().toByteArray(StandardCharsets.UTF_8)
                        } else {
                            payload
                        }
                    } else {
                        payload
                    }
                }
            }
        )
        try {
            assertNotNull(outcome.receiver)
            assertNull("receiver must succeed: ${outcome.receiverError?.message}", outcome.receiverError)
            assertNotNull("sender must reject a forged receipt MAC", outcome.senderError)
            assertTrue(outcome.senderError is LetheException.TransferError)
            assertTrue(
                "rejection should mention the missing receipt confirmation, got: ${outcome.senderError?.message}",
                outcome.senderError?.message?.contains("confirm") == true
            )

            val receiptKey = ByteArray(32) { 5 }
            val sessionId = ByteArray(16) { 2 }
            val manifest = "ab".repeat(32)
            assertFalse(
                TransferV2.verifyReceiptMac(receiptKey, sessionId, manifest, 123L, "00".repeat(32))
            )
        } finally {
            outcome.receiver?.let {
                wipe(it.masterKey, it.manifestKey)
                it.ciphertextFile?.delete()
                it.ciphertextFile?.parentFile?.deleteRecursively()
            }
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun weakAotbcRejectedFailClosed() {
        val source = sourceFile("weak.txt", "weak aotbc")
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val weak = AotbcInput(420.0, 0.02, 0, false)
        assertTrue(weak.score() < 0.7)
        val outcome = runSession(alpha, bravo, source, senderAotbc = weak)
        try {
            assertNull(outcome.receiver)
            assertNotNull(outcome.receiverError)
            assertTrue(outcome.receiverError is LetheException.HandshakeError)
            val message = outcome.receiverError!!.message ?: ""
            assertTrue("unexpected error: $message", message.contains("AOTBC") || message.contains("fail-closed"))
            assertTrue(message.contains("fail-closed"))
        } finally {
            source.parentFile?.deleteRecursively()
        }

        val source2 = sourceFile("weak2.txt", "weak receiver aotbc")
        val outcome2 = runSession(alpha, bravo, source2, receiverAotbc = weak)
        try {
            assertNull(outcome2.sender)
            assertNotNull(outcome2.senderError)
            assertTrue(outcome2.senderError is LetheException.HandshakeError)
            assertTrue(outcome2.senderError!!.message?.contains("fail-closed") == true)
        } finally {
            source2.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun policyAddressedToOtherRecipientPubRejected() {
        val source = sourceFile("wrong-recipient.txt", "wrong recipient pub")
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val attacker = identity("attacker")
        val outcome = runSession(
            alpha, bravo, source,
            policy = PolicyV2(
                maxViews = 1,
                recipient = "bravo",
                recipientPub = attacker.signer.publicKey.toHex()
            )
        )
        try {
            assertNull(outcome.receiver)
            assertNotNull(outcome.receiverError)
            assertTrue(outcome.receiverError is LetheException.PolicyError)
            assertTrue(
                "rejection should name recipient binding, got: ${outcome.receiverError?.message}",
                outcome.receiverError?.message?.contains("recipient binding") == true
            )
        } finally {
            outcome.receiver?.let {
                wipe(it.masterKey, it.manifestKey)
                it.ciphertextFile?.delete()
                it.ciphertextFile?.parentFile?.deleteRecursively()
            }
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun timeLockedPolicyAcceptedAtReceiptAndEnforcedAtView() {
        val fixedNow = 1790000000L
        val future = fixedNow + 1000
        val source = sourceFile("timelock.txt", "time locked policy")
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(
            alpha, bravo, source,
            policy = PolicyV2(
                maxViews = 1,
                notBefore = future,
                recipient = "@peer",
                recipientPub = "*"
            ),
            senderClock = { fixedNow },
            receiverClock = { fixedNow }
        )
        try {
            assertNull("sender must not fail: ${outcome.senderError?.message}", outcome.senderError)
            assertNull("receiver must accept a time-locked package: ${outcome.receiverError?.message}", outcome.receiverError)
            val sent = outcome.sender!!
            val rx = outcome.receiver!!
            assertEquals(future, rx.selectedPolicy.notBefore)
            assertEquals(future, rx.envelope.policy.notBefore)
            assertEquals("bravo", sent.peerName)
            assertEquals("alpha", rx.peerName)
            assertNotNull("time-locked package must be staged", rx.ciphertextFile)
            assertTrue(rx.ciphertextFile!!.isFile)
            assertEquals(32, rx.masterKey.size)
            assertEquals(32, rx.manifestKey.size)
        } finally {
            outcome.receiver?.let {
                wipe(it.masterKey, it.manifestKey)
                it.ciphertextFile?.delete()
                it.ciphertextFile?.parentFile?.deleteRecursively()
            }
            source.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun flightMetaDisplayNameMismatchRejected() {
        val source = sourceFile("meta.txt", "meta display name tamper")
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val outcome = runSession(
            alpha, bravo, source,
            senderWrap = { raw ->
                InterceptingChannel(raw) { type, payload ->
                    if (type == FrameType.FLIGHT_META) {
                        val obj = JSONObject(String(payload, StandardCharsets.UTF_8))
                        obj.put("display_name", "evil.txt")
                        obj.toString().toByteArray(StandardCharsets.UTF_8)
                    } else {
                        payload
                    }
                }
            }
        )
        try {
            assertNull(outcome.receiver)
            assertNotNull(outcome.receiverError)
            assertTrue(outcome.receiverError is LetheException.TransferError)
            assertTrue(
                "rejection should name the display name, got: ${outcome.receiverError?.message}",
                outcome.receiverError?.message?.contains("display name") == true
            )
        } finally {
            outcome.receiver?.let {
                wipe(it.masterKey, it.manifestKey)
                it.ciphertextFile?.delete()
                it.ciphertextFile?.parentFile?.deleteRecursively()
            }
            source.parentFile?.deleteRecursively()
        }
    }
}
