package com.projectlethe.app

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Policy
import com.projectlethe.app.core.SignedEnvelope
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.data.CreatePackageInput
import com.projectlethe.app.data.KeystoreCrypto
import com.projectlethe.app.data.PackageStatus
import com.projectlethe.app.data.SealedKeySlotStore
import com.projectlethe.app.data.SlotState
import com.projectlethe.app.data.VaultStore
import org.json.JSONObject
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
class VaultIntegrationTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val now: Long get() = System.currentTimeMillis() / 1000L

    private fun create(
        vault: VaultStore,
        id: String,
        maxViews: Int,
        expiresAt: Long? = null,
        plaintext: String = "vault integration payload $id",
        sender: SoftwareIdentity = SoftwareIdentity.generate()
    ): Pair<File, Long> {
        val source = File(context.cacheDir, "vault-test-$id.txt")
        source.writeText(plaintext, StandardCharsets.UTF_8)
        val createdAt = now
        val input = CreatePackageInput(
            packageId = id,
            sourceFile = source,
            displayName = "vault-test-$id.txt",
            mimeType = "text/plain",
            originalSize = source.length(),
            senderName = "alpha",
            receiverName = "bravo",
            senderIdentity = sender,
            senderDevicePub = sender.publicKey,
            receiverDevicePub = Crypto.randomBytes(32),
            sessionId = Crypto.randomBytes(16),
            key = Crypto.randomBytes(32),
            policy = Policy(maxViews = maxViews, expiresAt = expiresAt, recipient = "bravo", note = "android instrumentation test"),
            createdAt = createdAt
        )
        vault.createPackage(input)
        return source to createdAt
    }

    @Test
    fun oneViewIsGrantedThenWrappingKeyAndSlotAreDestroyed() {
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val (source, _) = create(vault, id, maxViews = 1, plaintext = "one view only")
        try {
            assertTrue("slot wrapping key should exist before the view", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val outcome = vault.viewPackage(id)
            assertTrue(outcome.previewText?.contains("one view only") == true)
            assertEquals(1L, outcome.meta.viewsGranted)
            assertTrue(outcome.keyDestroyed)
            assertEquals(0L, outcome.viewsRemaining)
            assertNotNull(outcome.openedFile)
            assertTrue(File(outcome.openedFile!!).isFile)

            assertFalse("Keystore wrapping key must be deleted after the final view", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            assertFalse("Slot file must be unlinked after the final view", File(context.noBackupFilesDir, "slots/$id.slot").exists())
            assertTrue("Ciphertext must remain as noise", File(context.noBackupFilesDir, "packages/$id/payload.enc").isFile)

            val denied = assertThrows(LetheException.AccessError::class.java) { vault.viewPackage(id) }
            assertEquals("Access denied. Cryptographic key has been destroyed.", denied.message)
            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.DESTROYED, summary.status)
        } finally {
            vault.deletePackage(id)
            source.delete()
        }
    }

    @Test
    fun twoViewsAreEnforcedAndTheSecondDestroysTheKey() {
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val (source, _) = create(vault, id, maxViews = 2, plaintext = "two views allowed")
        try {
            val first = vault.viewPackage(id)
            assertFalse(first.keyDestroyed)
            assertEquals(1L, first.viewsRemaining)
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            assertEquals(PackageStatus.PARTIALLY_VIEWED, vault.listPackages().first { it.meta.id == id }.status)

            val second = vault.viewPackage(id)
            assertTrue(second.keyDestroyed)
            assertEquals(0L, second.viewsRemaining)
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))

            val denied = assertThrows(LetheException.AccessError::class.java) { vault.viewPackage(id) }
            assertEquals("Access denied. Cryptographic key has been destroyed.", denied.message)
        } finally {
            vault.deletePackage(id)
            source.delete()
        }
    }

    @Test
    fun expiredPolicyDeniesAndDestroysTheSlot() {
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val (source, _) = create(vault, id, maxViews = 1, expiresAt = now - 5, plaintext = "already expired")
        try {
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val expired = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(expired.message?.contains("expired") == true)
            assertFalse("expired slot's wrapping key must be destroyed by the app-layer expiry cleanup", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.EXPIRED, summary.status)
        } finally {
            vault.deletePackage(id)
            source.delete()
        }
    }

    @Test
    fun tamperedCiphertextFailsClosedAndConsumesTheView() {
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val (source, _) = create(vault, id, maxViews = 1, plaintext = "tamper test payload")
        try {
            val payload = File(context.noBackupFilesDir, "packages/$id/payload.enc")
            val bytes = payload.readBytes()
            bytes[bytes.lastIndex] = (bytes[bytes.lastIndex].toInt() xor 0x01).toByte()
            payload.writeBytes(bytes)
            val failure = assertThrows(LetheException.TransferError::class.java) { vault.viewPackage(id) }
            assertTrue(failure.message?.contains("manifest") == true || failure.message?.contains("tag") == true)
            assertFalse("final view budget was consumed before decryption failed", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val denied = assertThrows(LetheException.AccessError::class.java) { vault.viewPackage(id) }
            assertEquals("Access denied. Cryptographic key has been destroyed.", denied.message)
        } finally {
            vault.deletePackage(id)
            source.delete()
        }
    }

    @Test
    fun deletingAPackageRemovesCiphertextSlotAndWrappingKey() {
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val (source, _) = create(vault, id, maxViews = 1, plaintext = "delete me")
        try {
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            vault.deletePackage(id)
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            assertFalse(File(context.noBackupFilesDir, "packages/$id").exists())
            assertFalse(File(context.noBackupFilesDir, "slots/$id.slot").exists())
            assertTrue(vault.listPackages().none { it.meta.id == id })
        } finally {
            vault.deletePackage(id)
            source.delete()
        }
    }

    @Test
    fun tamperedUnsignedExpiryCannotDestroyTheSlot() {
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val (source, _) = create(vault, id, maxViews = 1, plaintext = "unsigned expiry must not erase")
        try {
            val envelopeFile = File(context.noBackupFilesDir, "packages/$id/envelope.json")
            val obj = JSONObject(envelopeFile.readText())
            obj.getJSONObject("policy").put("expires_at", now - 60)
            envelopeFile.writeText(obj.toString(2))

            val failure = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(failure.message?.contains("policy tampered") == true)
            assertTrue("a tampered expiry must not cause key deletion", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.TAMPERED, summary.status)
            assertEquals(SlotState.AVAILABLE, summary.slot?.state)
            assertTrue(summary.slot?.live == true)
        } finally {
            vault.deletePackage(id)
            source.delete()
        }
    }

    @Test
    fun tamperedPeerRecordAndManifestAreRejectedBeforeSlotUse() {
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val (source, _) = create(vault, id, maxViews = 1, plaintext = "peer binding")
        try {
            val metaFile = File(context.noBackupFilesDir, "packages/$id/meta.json")
            val obj = JSONObject(metaFile.readText())
            obj.put("sender_device_pub_hex", Crypto.randomBytes(32).joinToString("") { "%02x".format(it) })
            metaFile.writeText(obj.toString(2))

            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.TAMPERED, summary.status)
            assertTrue(summary.error?.contains("peer") == true)
            val failure = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(failure.message?.contains("authenticated handshake peer") == true)
            assertTrue("binding failure must happen before slot/key release", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
        } finally {
            vault.deletePackage(id)
            source.delete()
        }
    }

    @Test
    fun missingSlotFileWithLiveWrappingKeyIsLeftForRetryNotDestroyed() {
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val (source, _) = create(vault, id, maxViews = 1, plaintext = "missing slot file")
        try {
            val slotFile = File(context.noBackupFilesDir, "slots/$id.slot")
            assertTrue(slotFile.isFile)
            assertTrue(slotFile.delete())

            val failure = assertThrows(LetheException.StorageError::class.java) { vault.viewPackage(id) }
            assertTrue(failure.message?.contains("missing while its wrapping key") == true)
            assertTrue("transient missing file must not delete the wrapping key", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.ERROR, summary.status)
            assertEquals(SlotState.ERROR, summary.slot?.state)
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
        } finally {
            vault.deletePackage(id)
            source.delete()
        }
    }

    @Test
    fun clearingPlaintextCacheRemovesOpenedStageAndVerificationDirs() {
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val opened = File(context.cacheDir, "opened/cache-test/plain.txt").apply {
            parentFile?.mkdirs()
            writeText("opened plaintext")
        }
        val stage = File(context.cacheDir, "stage/cache-test/source.txt").apply {
            parentFile?.mkdirs()
            writeText("staged plaintext")
        }
        val verify = File(context.cacheDir, "lethe-verify/cache-test/roundtrip.bin").apply {
            parentFile?.mkdirs()
            writeText("verification plaintext")
        }
        vault.clearOpenedCache()
        assertFalse("opened cache must be cleared", opened.exists())
        assertFalse("stage cache must be cleared", stage.exists())
        assertFalse("phase-7 verification cache must be cleared", verify.exists())
    }

    @Test
    fun metadataManifestTamperIsRejectedBeforeSlotUse() {
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val (source, _) = create(vault, id, maxViews = 1, plaintext = "manifest binding")
        try {
            val metaFile = File(context.noBackupFilesDir, "packages/$id/meta.json")
            val obj = JSONObject(metaFile.readText())
            obj.put("manifest_hex", Crypto.randomBytes(32).joinToString("") { "%02x".format(it) })
            metaFile.writeText(obj.toString(2))

            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.TAMPERED, summary.status)
            val failure = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(failure.message?.contains("signed integrity hash") == true)
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
        } finally {
            vault.deletePackage(id)
            source.delete()
        }
    }

    @Test
    fun validlySignedNonPeerExpiredEnvelopeCannotDestroyTheSlot() {
        val vault = VaultStore(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val (source, _) = create(vault, id, maxViews = 1, plaintext = "non-peer expired envelope")
        try {
            val meta = vault.readMeta(id)
            val attacker = SoftwareIdentity.generate()
            val forged = SignedEnvelope.sealFromManifest(
                filename = "forged-expired.enc",
                policy = Policy(maxViews = 1, expiresAt = now - 60, recipient = "bravo", note = "forged by a non-peer"),
                manifestHex = meta.manifestHex,
                sender = attacker
            )
            File(context.noBackupFilesDir, "packages/$id/envelope.json").writeText(forged.toPrettyJson())
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))

            val failure = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(failure.message?.contains("authenticated handshake peer") == true)
            assertTrue("a validly signed non-peer envelope must not trigger expiry cleanup", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.TAMPERED, summary.status)
            assertEquals(SlotState.AVAILABLE, summary.slot?.state)
        } finally {
            vault.deletePackage(id)
            source.delete()
        }
    }
}
