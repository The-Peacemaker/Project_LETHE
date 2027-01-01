package com.projectlethe.app

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.wipe
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.IssuerV2
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.data.KeystoreCrypto
import com.projectlethe.app.data.SealedKeySlotStore
import com.projectlethe.app.data.VaultStoreV2
import com.projectlethe.app.link.PeerLink
import com.projectlethe.app.link.RealSessionV2
import com.projectlethe.app.link.ReceivedPackageV2
import com.projectlethe.app.link.SenderConfigV2
import com.projectlethe.app.link.SessionIdentityV2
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
 * Real TCP socket loopback on device for LETHE v2: RealSessionV2 sender +
 * receiver over PeerLink sockets, then receiver-side VaultStoreV2 ingestion and
 * one-view destruction through the AndroidKeyStore-wrapped KeySlot.
 */
@RunWith(AndroidJUnit4::class)
class TwoPhoneLoopbackV2Test {
    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val now: Long get() = System.currentTimeMillis() / 1000L

    private fun sessionIdentity(name: String, signer: SoftwareIdentity, ring: com.projectlethe.app.core.Ring) =
        SessionIdentityV2(name, signer, ring, IssuerV2.publicKey)

    @Test
    fun realSocketV2SessionThenReceiverVaultEnforcesOneViewAndErasesKey() {
        val alphaSigner = SoftwareIdentity.generate()
        val bravoSigner = SoftwareIdentity.generate()
        val alphaRing = IssuerV2.provisionRing(alphaSigner.publicKey, "loopback-v2-alpha")
        val bravoRing = IssuerV2.provisionRing(bravoSigner.publicKey, "loopback-v2-bravo")
        val alpha = sessionIdentity("alpha", alphaSigner, alphaRing)
        val bravo = sessionIdentity("bravo", bravoSigner, bravoRing)
        val packageId = "loopv2-" + UUID.randomUUID().toString().take(18)
        val plaintext = "real TCP loopback v2 payload: one view, then this phone's key is erased.\n".repeat(300)
        val source = File(context.cacheDir, "loop-v2-src-$packageId.txt").apply { writeText(plaintext) }
        val workDir = File(context.cacheDir, "loop-v2-rx-$packageId").apply { mkdirs() }
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val pool = Executors.newFixedThreadPool(2)
        val server = PeerLink.openServer(0)
        val port = server.localPort
        val aotbc = AotbcInput(420.0, 0.02, 0, true)
        var received: ReceivedPackageV2? = null
        try {
            val receiverTask = pool.submit<ReceivedPackageV2> {
                try {
                    PeerLink.accept(server, 30_000).use { channel ->
                        RealSessionV2(bravo).runReceiver(
                            channel,
                            alphaRing,
                            null,
                            aotbc,
                            workDir
                        )
                    }
                } finally {
                    runCatching { server.close() }
                }
            }
            val senderTask = pool.submit<ReceivedPackageV2> {
                PeerLink.connect("127.0.0.1", port, 15_000).use { channel ->
                    RealSessionV2(alpha).runSender(
                        channel,
                        SenderConfigV2(
                            sourceFile = source,
                            displayName = "loopback.txt",
                            mimeType = "text/plain",
                            originalSize = source.length(),
                            policy = PolicyV2(
                                maxViews = 1,
                                recipient = "@peer",
                                recipientPub = "*",
                                note = "real TCP loopback v2"
                            ),
                            expectedPeerRing = bravoRing,
                            expectedPeerName = "bravo",
                            aotbc = aotbc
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
            assertEquals("bravo", rx.selectedPolicy.recipient)
            assertTrue(rx.envelope.verifySignature())
            assertTrue(rx.ciphertextFile!!.isFile)
            assertTrue(rx.masterKey.size == 32)
            assertTrue(rx.manifestKey.size == 32)

            val meta = vault.ingestReceivedPackage(
                packageId = packageId,
                received = rx,
                receiverName = "bravo",
                receiverDevicePub = bravoSigner.publicKey,
                mimeType = rx.mimeType,
                originalSize = rx.originalSize,
                now = now
            )
            assertEquals(packageId, meta.id)
            assertEquals("bravo", meta.receiverName)
            assertFalse(meta.isDecoy)
            assertTrue(
                "receiver key slot should exist after ingest",
                KeystoreCrypto.containsKeyStrict("lethe.slot.$packageId")
            )

            val view = vault.viewPackage(packageId)
            assertTrue(view.previewText?.contains("real TCP loopback v2 payload") == true)
            assertTrue("single view must destroy the receiver's wrapped key", view.keyDestroyed)
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$packageId"))
            assertFalse(File(context.noBackupFilesDir, "slots/$packageId.slot").exists())
            assertTrue(
                "ciphertext must remain as noise after key destruction",
                File(context.noBackupFilesDir, "packages/$packageId/payload.enc").isFile
            )
            val denied = assertThrows(LetheException.AccessError::class.java) { vault.viewPackage(packageId) }
            assertEquals("Access denied. Cryptographic key has been destroyed.", denied.message)
        } finally {
            received?.let { wipe(it.masterKey, it.manifestKey) }
            pool.shutdownNow()
            runCatching { server.close() }
            runCatching { vault.deletePackage(packageId) }
            source.delete()
            workDir.deleteRecursively()
        }
    }
}
