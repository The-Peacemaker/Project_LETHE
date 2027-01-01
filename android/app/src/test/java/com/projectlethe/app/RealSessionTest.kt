package com.projectlethe.app

import com.projectlethe.app.core.FileTransfer
import com.projectlethe.app.core.Policy
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.data.PocIssuer
import com.projectlethe.app.link.Frame
import com.projectlethe.app.link.FrameChannel
import com.projectlethe.app.link.FrameType
import com.projectlethe.app.link.RealSession
import com.projectlethe.app.link.ReceivedPackage
import com.projectlethe.app.link.SenderConfig
import com.projectlethe.app.link.SessionIdentity
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

/**
 * Real-session tests over an in-memory bi-directional framed channel. The
 * channel enforces the same type/length/payload framing as the TCP socket
 * channel; the production socket path is exercised by the instrumentation test.
 */
class RealSessionTest {
    private val work = File(System.getProperty("java.io.tmpdir") ?: ".", "lethe-real-session-tests")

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

    private fun pair(): Pair<MemoryChannel, MemoryChannel> {
        val a = MemoryChannel()
        val b = MemoryChannel()
        a.peer = b
        b.peer = a
        return a to b
    }

    private fun identity(name: String): SessionIdentity {
        val signer = SoftwareIdentity.generate()
        val ring = PocIssuer.provisionRing(signer.publicKey, "recovery-$name")
        return SessionIdentity(name, signer, ring, PocIssuer.publicKey)
    }

    private fun runPair(
        sender: SessionIdentity,
        receiver: SessionIdentity,
        senderPinned: com.projectlethe.app.core.Ring,
        receiverPinned: com.projectlethe.app.core.Ring,
        source: File
    ): Triple<ReceivedPackage, ReceivedPackage, ByteArray> {
        val (sendChannel, receiveChannel) = pair()
        val executor = Executors.newFixedThreadPool(2)
        try {
            val receiverWork = File(work, "rx-${System.nanoTime()}").apply { mkdirs() }
            val senderTask = executor.submit<ReceivedPackage> {
                try {
                    RealSession(sender).runSender(
                        sendChannel,
                        SenderConfig(
                            sourceFile = source,
                            displayName = source.name,
                            mimeType = "application/octet-stream",
                            originalSize = source.length(),
                            policy = Policy(maxViews = 1, recipient = "@peer", note = "unit test flight"),
                            expectedPeerRing = senderPinned,
                            expectedPeerName = null
                        )
                    )
                } finally {
                    sendChannel.close()
                    receiveChannel.close()
                }
            }
            val receiverTask = executor.submit<ReceivedPackage> {
                try {
                    RealSession(receiver).runReceiver(receiveChannel, receiverPinned, null, receiverWork)
                } finally {
                    sendChannel.close()
                    receiveChannel.close()
                }
            }
            val senderResult = senderTask.get(45, TimeUnit.SECONDS)
            val receiverResult = receiverTask.get(45, TimeUnit.SECONDS)
            return Triple(senderResult, receiverResult, receiverResult.aesKey)
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun realSenderReceiverSessionDerivesSameKeyAndTransfersVerifiedCiphertext() {
        val source = File(work.apply { mkdirs() }, "payload.txt").apply {
            writeText("LETHE real two-phone session test payload.\n".repeat(5000), StandardCharsets.UTF_8)
        }
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val (senderResult, receiverResult, key) = runPair(alpha, bravo, bravo.ring, alpha.ring, source)
        try {
            assertEquals("bravo", senderResult.peerName)
            assertEquals("alpha", receiverResult.peerName)
            assertArrayEquals("sender must pin the receiver ring", bravo.ring.pack(), senderResult.peerRing.pack())
            assertArrayEquals("receiver must pin the sender ring", alpha.ring.pack(), receiverResult.peerRing.pack())
            assertTrue("receiver AES key must be 32 bytes", key.size == 32)
            assertTrue("sender result must not retain the key", senderResult.aesKey.isEmpty())
            assertNull("sender result must not retain ciphertext", senderResult.ciphertextFile)
            assertNotNull("receiver staged ciphertext", receiverResult.ciphertextFile)
            assertEquals("policy recipient resolved to peer label", "bravo", receiverResult.envelope.policy.recipient)
            assertTrue(receiverResult.envelope.verifySignature())
            assertArrayEquals(alpha.signer.publicKey, receiverResult.envelope.senderPub)
            assertTrue(receiverResult.envelope.checkIntegrityHash(receiverResult.manifestHex))
            assertTrue(receiverResult.ciphertextFile!!.length() == receiverResult.ciphertextSize)

            val opened = File(work, "opened-${System.nanoTime()}.txt")
            FileTransfer.openFile(
                key = receiverResult.aesKey,
                ciphertext = receiverResult.ciphertextFile!!,
                destination = opened,
                expectedManifestHex = receiverResult.manifestHex
            )
            assertArrayEquals(source.readBytes(), opened.readBytes())
            assertTrue(receiverResult.ciphertextSize > source.length())
        } finally {
            receiverResult.aesKey.fill(0)
            receiverResult.ciphertextFile?.delete()
            receiverResult.ciphertextFile?.parentFile?.deleteRecursively()
            source.delete()
        }
    }

    @Test
    fun senderRejectsTap2FromRingOtherThanTheNfcPinnedPeer() {
        val source = File(work.apply { mkdirs() }, "negative.txt").apply { writeText("negative") }
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val attacker = identity("attacker")
        val (sendChannel, receiveChannel) = pair()
        val executor = Executors.newFixedThreadPool(2)
        try {
            val senderTask = executor.submit<ReceivedPackage> {
                try {
                    RealSession(alpha).runSender(
                        sendChannel,
                        SenderConfig(
                            sourceFile = source, displayName = source.name, mimeType = "text/plain",
                            originalSize = source.length(),
                            policy = Policy(maxViews = 1, recipient = "@peer"),
                            expectedPeerRing = attacker.ring, // wrong pin; Bravo is the real receiver
                            expectedPeerName = "bravo"
                        )
                    )
                } finally {
                    sendChannel.close()
                    receiveChannel.close()
                }
            }
            val receiverTask = executor.submit<ReceivedPackage> {
                try {
                    RealSession(bravo).runReceiver(
                        receiveChannel, alpha.ring, null,
                        File(work, "rx-neg-${System.nanoTime()}").apply { mkdirs() }
                    )
                } finally {
                    sendChannel.close()
                    receiveChannel.close()
                }
            }
            val failure = try {
                senderTask.get(45, TimeUnit.SECONDS)
                null
            } catch (e: ExecutionException) {
                e.cause
            }
            assertNotNull("sender must reject a Tap2 ring that differs from the NFC pin", failure)
            assertTrue(
                "rejection should name the ring pin, got: ${failure?.message}",
                failure?.message?.contains("ring") == true
            )
            try {
                receiverTask.get(45, TimeUnit.SECONDS)
            } catch (_: Exception) {
                // Expected: the receiver's peer link closes when the sender rejects Tap2.
            }
        } finally {
            executor.shutdownNow()
            source.delete()
        }
    }

    @Test
    fun receiverRejectsTap1FromRingOtherThanTheNfcPinnedPeer() {
        val source = File(work.apply { mkdirs() }, "negative-rx.txt").apply { writeText("negative rx") }
        val alpha = identity("alpha")
        val bravo = identity("bravo")
        val attacker = identity("attacker")
        val (sendChannel, receiveChannel) = pair()
        val executor = Executors.newFixedThreadPool(2)
        try {
            val senderTask = executor.submit<ReceivedPackage> {
                try {
                    RealSession(alpha).runSender(
                        sendChannel,
                        SenderConfig(
                            sourceFile = source, displayName = source.name, mimeType = "text/plain",
                            originalSize = source.length(),
                            policy = Policy(maxViews = 1, recipient = "@peer"),
                            expectedPeerRing = bravo.ring,
                            expectedPeerName = "bravo"
                        )
                    )
                } finally {
                    sendChannel.close()
                    receiveChannel.close()
                }
            }
            val receiverTask = executor.submit<ReceivedPackage> {
                try {
                    RealSession(bravo).runReceiver(
                        receiveChannel, attacker.ring, null, // wrong pin; Alpha is the real sender
                        File(work, "rx-neg2-${System.nanoTime()}").apply { mkdirs() }
                    )
                } finally {
                    sendChannel.close()
                    receiveChannel.close()
                }
            }
            val receiverFailure = try {
                receiverTask.get(45, TimeUnit.SECONDS)
                null
            } catch (e: ExecutionException) {
                e.cause
            }
            assertNotNull("receiver must reject a Tap1 ring that differs from the NFC pin", receiverFailure)
            assertTrue(
                "rejection should name the ring pin, got: ${receiverFailure?.message}",
                receiverFailure?.message?.contains("ring") == true
            )
            try {
                senderTask.get(45, TimeUnit.SECONDS)
            } catch (_: Exception) {
                // Expected: the sender's peer link closes when the receiver rejects Tap1.
            }
        } finally {
            executor.shutdownNow()
            source.delete()
        }
    }
}
