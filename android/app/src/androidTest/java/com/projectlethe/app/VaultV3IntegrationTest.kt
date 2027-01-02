package com.projectlethe.app

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.IssuerV2
import com.projectlethe.app.core.v2.KeysV3
import com.projectlethe.app.core.v2.PccpV2
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.SessionKeysV3
import com.projectlethe.app.core.v2.TransferV2
import com.projectlethe.app.core.v2.TransferV3
import com.projectlethe.app.core.v2.V2
import com.projectlethe.app.core.v2.V3
import com.projectlethe.app.data.CreatePackageInputV2
import com.projectlethe.app.data.KeystoreCrypto
import com.projectlethe.app.data.PackageStatus
import com.projectlethe.app.data.SealedKeySlotStore
import com.projectlethe.app.data.SlotState
import com.projectlethe.app.data.VaultStoreV2
import com.projectlethe.app.link.ReceivedPackageV2
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class VaultV3IntegrationTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val now: Long get() = System.currentTimeMillis() / 1000L

    private data class V3Fixture(
        val source: File,
        val keys: SessionKeysV3,
        val masterKey: ByteArray,
        val sender: SoftwareIdentity,
        val receiver: SoftwareIdentity
    )

    private fun createV3(
        vault: VaultStoreV2,
        id: String,
        maxViews: Int,
        plaintext: String,
        policyRecipientPub: String? = null
    ): V3Fixture {
        val source = File(context.cacheDir, "vault-v3-test-$id.txt")
        source.writeText(plaintext, StandardCharsets.UTF_8)
        val sender = SoftwareIdentity.generate()
        val receiver = SoftwareIdentity.generate()
        val sessionId = Crypto.randomBytes(16)
        val shared = Crypto.randomBytes(32)
        val total = TransferV3.chunkCountForBytes(source.length())
        val keys = KeysV3.derive(shared, sessionId, total)
        val master = Crypto.hkdfSha256(shared, sessionId, V2.MASTER_BYTES, 32)
        val policy = PolicyV2(
            maxViews = maxViews,
            recipient = "bravo",
            recipientPub = policyRecipientPub ?: receiver.publicKey.toHex(),
            note = "android v3 instrumentation test"
        )
        val input = CreatePackageInputV2(
            packageId = id,
            sourceFile = source,
            displayName = "vault-v3-test-$id.txt",
            mimeType = "text/plain",
            originalSize = source.length(),
            senderName = "alpha",
            receiverName = "bravo",
            senderIdentity = sender,
            senderDevicePub = sender.publicKey,
            receiverDevicePub = receiver.publicKey,
            sessionId = sessionId,
            masterKey = keys.chainRoot,
            manifestKey = keys.manifestKey,
            policy = policy,
            createdAt = now,
            schedule = V3.SCHEDULE_RATCHET
        )
        vault.createPackage(input)
        shared.fill(0)
        return V3Fixture(source, keys, master, sender, receiver)
    }

    private fun wipeFixture(fx: V3Fixture) {
        fx.keys.wiped()
        fx.masterKey.fill(0)
        fx.source.delete()
    }

    @Test
    fun v3CreateSlotStoresChainRootNotMasterAndFinalViewErases() {
        val logs = ArrayList<String>()
        val vault = VaultStoreV2(context, SealedKeySlotStore(context), log = { _, msg -> logs += msg })
        val id = UUID.randomUUID().toString()
        val fx = createV3(vault, id, maxViews = 1, plaintext = "v3 chainRoot slot secret payload")
        try {
            val meta = vault.readMeta(id)
            assertEquals(V3.SCHEDULE_RATCHET, meta.schedule)
            val envelope = vault.readEnvelope(id)
            assertEquals(V3.SCHEDULE_RATCHET, envelope.schedule)
            assertTrue(envelope.verifySignature())
            val metaJson = JSONObject(vault.metaFile(id).readText())
            assertEquals(V3.SCHEDULE_RATCHET, metaJson.getString("schedule"))

            val keys = fx.keys
            assertFalse("fixture master and chainRoot must differ", fx.masterKey.contentEquals(keys.chainRoot))
            assertFalse(fx.masterKey.contentEquals(keys.manifestKey))

            // Inspect the wrapped KeySlot: its 32-byte key must be chainRoot, NOT master.
            val slotStore = SealedKeySlotStore(context)
            val slot = slotStore.loadSlot(id)
            val blob = slot.toBlob()
            val slotKey = blob.copyOfRange(36, 68)
            assertArrayEquals("v3 KeySlot key must be chainRoot", keys.chainRoot, slotKey)
            assertFalse("v3 KeySlot must not store the master key", slotKey.contentEquals(fx.masterKey))
            slotKey.fill(0)
            blob.fill(0)

            // No log line may leak the master key (or raw slot key) hex.
            val secrets = listOf(fx.masterKey.toHex(), keys.chainRoot.toHex())
            for (line in logs) {
                for (secret in secrets) {
                    assertFalse("log leaked key material", line.contains(secret, ignoreCase = true))
                }
            }

            val outcome = vault.viewPackage(id)
            assertTrue(outcome.previewText?.contains("v3 chainRoot slot secret payload") == true)
            assertEquals(1L, outcome.meta.viewsGranted)
            assertTrue(outcome.keyDestroyed)
            assertEquals(V3.SCHEDULE_RATCHET, outcome.envelope.schedule)
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            assertFalse(File(context.noBackupFilesDir, "slots/$id.slot").exists())
            assertTrue(File(context.noBackupFilesDir, "packages/$id/payload.enc").isFile)
            val denied = assertThrows(LetheException.AccessError::class.java) { vault.viewPackage(id) }
            assertEquals("Access denied. Cryptographic key has been destroyed.", denied.message)
            assertEquals(PackageStatus.DESTROYED, vault.listPackages().first { it.meta.id == id }.status)
        } finally {
            runCatching { vault.deletePackage(id) }
            wipeFixture(fx)
        }
    }

    @Test
    fun v3MultiViewPolicyReDerivesRatchetSequentiallyThenErases() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = createV3(vault, id, maxViews = 2, plaintext = "v3 multi-view allowed payload")
        try {
            assertEquals(PackageStatus.SEALED, vault.listPackages().first { it.meta.id == id }.status)
            val first = vault.viewPackage(id)
            assertTrue(first.previewText?.contains("v3 multi-view allowed payload") == true)
            assertFalse(first.keyDestroyed)
            assertEquals(1L, first.viewsRemaining)
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            assertEquals(PackageStatus.PARTIALLY_VIEWED, vault.listPackages().first { it.meta.id == id }.status)

            val second = vault.viewPackage(id)
            assertTrue(second.previewText?.contains("v3 multi-view allowed payload") == true)
            assertTrue(second.keyDestroyed)
            assertEquals(0L, second.viewsRemaining)
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))

            val denied = assertThrows(LetheException.AccessError::class.java) { vault.viewPackage(id) }
            assertEquals("Access denied. Cryptographic key has been destroyed.", denied.message)
        } finally {
            runCatching { vault.deletePackage(id) }
            wipeFixture(fx)
        }
    }

    @Test
    fun v3ScheduleMismatchAndTamperedEnvelopeFailClosedWithoutSlotUse() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = createV3(vault, id, maxViews = 1, plaintext = "v3 tamper schedule payload")
        try {
            val metaFile = vault.metaFile(id)
            val originalMeta = metaFile.readText()
            val metaObj = JSONObject(originalMeta)
            metaObj.remove("schedule")
            metaFile.writeText(metaObj.toString(2))
            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.TAMPERED, summary.status)
            assertTrue(summary.error?.contains("schedule") == true)
            val scheduleFailure = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(scheduleFailure.message?.contains("schedule") == true)
            assertTrue("schedule tamper must not release or destroy the slot", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            metaFile.writeText(originalMeta)

            // Tamper the signed schedule in both envelope and meta: signature check fails.
            val envFile = vault.envelopeFile(id)
            val originalEnv = envFile.readText()
            val envObj = JSONObject(originalEnv)
            envObj.remove("schedule")
            envFile.writeText(envObj.toString(2))
            val envFailure = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(envFailure.message?.contains("signature") == true || envFailure.message?.contains("tampered") == true)
            assertTrue("envelope tamper must not release or destroy the slot", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            assertEquals(SlotState.AVAILABLE, SealedKeySlotStore(context).inspect(id).state)
            envFile.writeText(originalEnv)

            // Payload tamper after key consumption still fails closed and consumes the view.
            val payload = vault.payloadFile(id)
            val bytes = payload.readBytes()
            bytes[bytes.lastIndex] = (bytes[bytes.lastIndex].toInt() xor 1).toByte()
            payload.writeBytes(bytes)
            val tamperedView = assertThrows(LetheException.TransferError::class.java) { vault.viewPackage(id) }
            assertTrue(
                "unexpected error: ${tamperedView.message}",
                tamperedView.message?.contains("digest") == true ||
                    tamperedView.message?.contains("manifest") == true ||
                    tamperedView.message?.contains("tag") == true
            )
            assertFalse("final view budget consumed before failure", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
        } finally {
            runCatching { vault.deletePackage(id) }
            wipeFixture(fx)
        }
    }

    @Test
    fun v3IngestStoresChainRootFromReceivedPackageAndSupportsViews() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = "ingv3-" + UUID.randomUUID().toString().take(18)
        val sender = SoftwareIdentity.generate()
        val receiver = SoftwareIdentity.generate()
        val senderRing = IssuerV2.provisionRing(sender.publicKey, "ingest-v3-sender")
        val sessionId = Crypto.randomBytes(16)
        val shared = Crypto.randomBytes(32)
        val plaintext = "v3 ingested payload over the real session path".toByteArray(StandardCharsets.UTF_8)
        val total = TransferV3.chunkCountForBytes(plaintext.size.toLong())
        val keys = KeysV3.derive(shared, sessionId, total)
        val master = Crypto.hkdfSha256(shared, sessionId, V2.MASTER_BYTES, 32)
        resetSessionKeys(keys, master)
        val policy = PolicyV2(
            maxViews = 2,
            recipient = "bravo",
            recipientPub = receiver.publicKey.toHex(),
            note = "v3 ingest test"
        )
        val filename = "ingested-v3.txt.enc"
        val policyDigest = PccpV2.policyDigest(policy)
        val sealed = TransferV3.sealBytes(
            keys.chainRoot, keys.manifestKey, sessionId, filename,
            sender.publicKey, receiver.publicKey, policyDigest, plaintext
        )
        val envelope = PccpV2.seal(
            filename = filename,
            policy = policy,
            sender = sender,
            sessionId = sessionId,
            ciphertextDigest = sealed.stats.ciphertextDigest,
            ciphertextSize = sealed.stats.ciphertextBytes,
            chunkCount = sealed.stats.chunkCount,
            manifestMac = sealed.stats.manifestMacHex,
            schedule = V3.SCHEDULE_RATCHET
        )
        val staged = File(context.cacheDir, "v3-ingest-stage-$id.enc").apply { writeBytes(sealed.ciphertext) }
        val received = ReceivedPackageV2(
            packageId = id,
            envelope = envelope,
            ciphertextFile = staged,
            ciphertextSize = sealed.stats.ciphertextBytes,
            chunkCount = sealed.stats.chunkCount,
            manifestDigestHex = sealed.stats.ciphertextDigestHex,
            manifestMacHex = sealed.stats.manifestMacHex,
            displayName = "ingested-v3.txt",
            mimeType = "text/plain",
            originalSize = plaintext.size.toLong(),
            peerName = "alpha",
            peerDevicePub = sender.publicKey,
            peerRing = senderRing,
            sessionId = sessionId,
            masterKey = keys.chainRoot.copyOf(),
            manifestKey = keys.manifestKey.copyOf(),
            flightElapsedMs = 0L,
            selectedPolicy = policy,
            schedule = V3.SCHEDULE_RATCHET
        )
        try {
            // Wrong schedule marker is rejected before any slot is created.
            val wrongSchedule = received.copy(schedule = null)
            assertThrows(LetheException.PolicyError::class.java) {
                vault.ingestReceivedPackage(id, wrongSchedule, "bravo", receiver.publicKey)
            }
            // Wrong manifest key (e.g., derived from master instead of chainRoot) is rejected.
            val wrongManifest = KeysV3.manifestKey(master, sessionId)
            val wrongKeys = received.copy(masterKey = master.copyOf(), manifestKey = wrongManifest)
            assertThrows(LetheException.TransferError::class.java) {
                vault.ingestReceivedPackage(id, wrongKeys, "bravo", receiver.publicKey)
            }
            master.fill(0)
            wrongManifest.fill(0)

            val meta = vault.ingestReceivedPackage(
                packageId = id,
                received = received,
                receiverName = "bravo",
                receiverDevicePub = receiver.publicKey,
                mimeType = received.mimeType,
                originalSize = received.originalSize,
                now = now
            )
            assertEquals(V3.SCHEDULE_RATCHET, meta.schedule)
            assertEquals(V3.SCHEDULE_RATCHET, vault.readEnvelope(id).schedule)
            assertEquals(V3.SCHEDULE_RATCHET, JSONObject(vault.metaFile(id).readText()).getString("schedule"))

            val slot = SealedKeySlotStore(context).loadSlot(id)
            val blob = slot.toBlob()
            val slotKey = blob.copyOfRange(36, 68)
            assertArrayEquals("ingested v3 slot must store chainRoot", keys.chainRoot, slotKey)
            slotKey.fill(0)
            blob.fill(0)

            val first = vault.viewPackage(id)
            assertTrue(first.previewText?.contains("v3 ingested payload") == true)
            assertFalse(first.keyDestroyed)
            val second = vault.viewPackage(id)
            assertTrue(second.previewText?.contains("v3 ingested payload") == true)
            assertTrue(second.keyDestroyed)
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val denied = assertThrows(LetheException.AccessError::class.java) { vault.viewPackage(id) }
            assertEquals("Access denied. Cryptographic key has been destroyed.", denied.message)
        } finally {
            keys.wiped()
            master.fill(0)
            runCatching { vault.deletePackage(id) }
            staged.delete()
        }
    }

    @Test
    fun legacyV2IngestStillStoresMasterSlotKeyAndViews() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = "ingv2-" + UUID.randomUUID().toString().take(18)
        val sender = SoftwareIdentity.generate()
        val receiver = SoftwareIdentity.generate()
        val senderRing = IssuerV2.provisionRing(sender.publicKey, "ingest-v2-sender")
        val sessionId = Crypto.randomBytes(16)
        val master = Crypto.randomBytes(32)
        val manifestKey = Crypto.hkdfSha256(master, sessionId, V2.MANIFEST_BYTES, V2.KEY_BYTES)
        val plaintext = "legacy v2 ingested payload".toByteArray(StandardCharsets.UTF_8)
        val policy = PolicyV2(
            maxViews = 1,
            recipient = "bravo",
            recipientPub = receiver.publicKey.toHex(),
            note = "v2 legacy ingest test"
        )
        val filename = "ingested-v2.txt.enc"
        val policyDigest = PccpV2.policyDigest(policy)
        val sealed = TransferV2.sealBytes(
            master, manifestKey, sessionId, filename,
            sender.publicKey, receiver.publicKey, policyDigest, plaintext
        )
        val envelope = PccpV2.seal(
            filename = filename,
            policy = policy,
            sender = sender,
            sessionId = sessionId,
            ciphertextDigest = sealed.stats.ciphertextDigest,
            ciphertextSize = sealed.stats.ciphertextBytes,
            chunkCount = sealed.stats.chunkCount,
            manifestMac = sealed.stats.manifestMacHex
        )
        assertTrue(envelope.schedule == null)
        val staged = File(context.cacheDir, "v2-ingest-stage-$id.enc").apply { writeBytes(sealed.ciphertext) }
        val received = ReceivedPackageV2(
            packageId = id,
            envelope = envelope,
            ciphertextFile = staged,
            ciphertextSize = sealed.stats.ciphertextBytes,
            chunkCount = sealed.stats.chunkCount,
            manifestDigestHex = sealed.stats.ciphertextDigestHex,
            manifestMacHex = sealed.stats.manifestMacHex,
            displayName = "ingested-v2.txt",
            mimeType = "text/plain",
            originalSize = plaintext.size.toLong(),
            peerName = "alpha",
            peerDevicePub = sender.publicKey,
            peerRing = senderRing,
            sessionId = sessionId,
            masterKey = master.copyOf(),
            manifestKey = manifestKey.copyOf(),
            flightElapsedMs = 0L,
            selectedPolicy = policy,
            schedule = null
        )
        try {
            val meta = vault.ingestReceivedPackage(
                packageId = id,
                received = received,
                receiverName = "bravo",
                receiverDevicePub = receiver.publicKey,
                mimeType = received.mimeType,
                originalSize = received.originalSize,
                now = now
            )
            assertTrue(meta.schedule == null)
            assertTrue(vault.readEnvelope(id).schedule == null)
            assertFalse(JSONObject(vault.metaFile(id).readText()).has("schedule"))

            val slot = SealedKeySlotStore(context).loadSlot(id)
            val blob = slot.toBlob()
            val slotKey = blob.copyOfRange(36, 68)
            assertArrayEquals("v2 KeySlot still stores the v2 master key", master, slotKey)
            slotKey.fill(0)
            blob.fill(0)

            val view = vault.viewPackage(id)
            assertTrue(view.previewText?.contains("legacy v2 ingested payload") == true)
            assertTrue(view.keyDestroyed)
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
        } finally {
            master.fill(0)
            manifestKey.fill(0)
            runCatching { vault.deletePackage(id) }
            staged.delete()
        }
    }

    private fun resetSessionKeys(keys: SessionKeysV3, master: ByteArray) {
        // Touch both so the compiler/lint sees the fixture master is intentionally distinct.
        assertNotNull(keys)
        assertTrue(master.size == 32)
    }
}
