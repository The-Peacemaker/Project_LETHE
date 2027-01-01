package com.projectlethe.app

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Policy
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.wipe
import com.projectlethe.app.data.KeystoreCrypto
import com.projectlethe.app.data.PocIssuer
import com.projectlethe.app.data.SealedKeySlotStore
import com.projectlethe.app.data.VaultStore
import com.projectlethe.app.link.PeerLink
import com.projectlethe.app.link.RealSession
import com.projectlethe.app.link.ReceivedPackage
import com.projectlethe.app.link.SenderConfig
import com.projectlethe.app.link.SessionIdentity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Real TCP socket loopback on the device: RealSession sender + receiver over
 * PeerLink sockets, then receiver-side VaultStore ingestion and one-view
 * destruction through the AndroidKeyStore-wrapped KeySlot.
 */
@RunWith(AndroidJUnit4::class)
class TwoPhoneLoopbackTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val now: Long get() = System.currentTimeMillis() / 1000L

    private fun sessionIdentity(name: String, signer: SoftwareIdentity, ring: com.projectlethe.app.core.Ring) =
        SessionIdentity(name, signer, ring, PocIssuer.publicKey)

    @Test
    fun realSocketSessionThenReceiverVaultEnforcesOneViewAndErasesKey() {
        val alphaSigner = SoftwareIdentity.generate()
        val bravoSigner = SoftwareIdentity.generate()
        val alphaRing = PocIssuer.provisionRing(alphaSigner.publicKey, "loopback-alpha")
        val bravoRing = PocIssuer.provisionRing(bravoSigner.publicKey, "loopback-bravo")
        val alpha = sessionIdentity("alpha", alphaSigner, alphaRing)
        val bravo = sessionIdentity("bravo", bravoSigner, bravoRing)
        val packageId = "loop-" + UUID.randomUUID().toString().take(18)
        val plaintext = "real TCP loopback payload: one view, then this phone's key is erased.\n".repeat(300)
        val source = File(context.cacheDir, "loop-src-$packageId.txt").apply { writeText(plaintext) }
        val workDir = File(context.cacheDir, "loop-rx-$packageId").apply { mkdirs() }
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val pool = Executors.newFixedThreadPool(2)
        val server = PeerLink.openServer(0)
        val port = server.localPort
        var received: ReceivedPackage? = null
        try {
            val receiverTask = pool.submit<ReceivedPackage> {
                try {
                    PeerLink.accept(server, 30_000).use { channel ->
                        RealSession(bravo).runReceiver(channel, alphaRing, null, workDir)
                    }
                } finally {
                    runCatching { server.close() }
                }
            }
            val senderTask = pool.submit<ReceivedPackage> {
                PeerLink.connect("127.0.0.1", port, 15_000).use { channel ->
                    RealSession(alpha).runSender(
                        channel,
                        SenderConfig(
                            sourceFile = source,
                            displayName = "loopback.txt",
                            mimeType = "text/plain",
                            originalSize = source.length(),
                            policy = Policy(maxViews = 1, recipient = "@peer", note = "real TCP loopback"),
                            expectedPeerRing = bravoRing,
                            expectedPeerName = "bravo"
                        )
                    )
                }
            }
            val sent = senderTask.get(60, TimeUnit.SECONDS)
            val rx = receiverTask.get(60, TimeUnit.SECONDS)
            received = rx
            assertEquals("bravo", sent.peerName)
            assertEquals("alpha", rx.peerName)
            assertEquals("bravo", rx.envelope.policy.recipient)
            assertTrue(rx.envelope.verifySignature())
            assertTrue(rx.ciphertextFile!!.isFile)
            assertTrue(rx.aesKey.size == 32)

            val meta = vault.ingestReceivedPackage(
                packageId = packageId,
                displayName = rx.displayName,
                mimeType = rx.mimeType,
                originalSize = rx.originalSize,
                chunkCount = rx.chunkCount,
                encryptedCiphertext = rx.ciphertextFile!!,
                envelope = rx.envelope,
                senderName = rx.peerName,
                receiverName = "bravo",
                senderDevicePub = rx.peerDevicePub,
                receiverDevicePub = bravoSigner.publicKey,
                sessionId = rx.sessionId,
                manifestHex = rx.manifestHex,
                aesKey = rx.aesKey
            )
            assertEquals(packageId, meta.id)
            assertEquals("bravo", meta.receiverName)
            assertTrue("receiver key slot should exist after ingest", KeystoreCrypto.containsKeyStrict("lethe.slot.$packageId"))

            val view = vault.viewPackage(packageId)
            assertTrue(view.previewText?.contains("real TCP loopback payload") == true)
            assertTrue("single view must destroy the receiver's wrapped key", view.keyDestroyed)
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$packageId"))
            val denied = assertThrows(LetheException.AccessError::class.java) { vault.viewPackage(packageId) }
            assertEquals("Access denied. Cryptographic key has been destroyed.", denied.message)
        } finally {
            received?.aesKey?.let { wipe(it) }
            pool.shutdownNow()
            runCatching { server.close() }
            runCatching { vault.deletePackage(packageId) }
            source.delete()
            workDir.deleteRecursively()
        }
    }
}
