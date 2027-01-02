package com.projectlethe.app

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.data.CreatePackageInputV2
import com.projectlethe.app.data.KeystoreCrypto
import com.projectlethe.app.data.PackageStatus
import com.projectlethe.app.data.SealedKeySlotStore
import com.projectlethe.app.data.SlotState
import com.projectlethe.app.data.VaultStoreV2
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
class VaultV2IntegrationTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val now: Long get() = System.currentTimeMillis() / 1000L

    private data class Fixture(
        val source: File,
        val sender: SoftwareIdentity,
        val receiver: SoftwareIdentity
    )

    private fun create(
        vault: VaultStoreV2,
        id: String,
        maxViews: Int,
        expiresAt: Long? = null,
        notBefore: Long? = null,
        recipient: String = "bravo",
        recipientPub: String? = null,
        plaintext: String = "vault v2 integration payload $id",
        sender: SoftwareIdentity = SoftwareIdentity.generate(),
        receiver: SoftwareIdentity = SoftwareIdentity.generate()
    ): Fixture {
        val source = File(context.cacheDir, "vault-v2-test-$id.txt")
        source.writeText(plaintext, StandardCharsets.UTF_8)
        val policy = PolicyV2(
            maxViews = maxViews,
            notBefore = notBefore,
            expiresAt = expiresAt,
            recipient = recipient,
            recipientPub = recipientPub ?: receiver.publicKey.toHex(),
            note = "android v2 instrumentation test"
        )
        val sessionId = Crypto.randomBytes(16)
        val masterKey = Crypto.randomBytes(32)
        val manifestKey = com.projectlethe.app.core.Crypto.hkdfSha256(
            masterKey,
            sessionId,
            com.projectlethe.app.core.v2.V2.MANIFEST_BYTES,
            com.projectlethe.app.core.v2.V2.KEY_BYTES
        )
        val input = CreatePackageInputV2(
            packageId = id,
            sourceFile = source,
            displayName = "vault-v2-test-$id.txt",
            mimeType = "text/plain",
            originalSize = source.length(),
            senderName = "alpha",
            receiverName = "bravo",
            senderIdentity = sender,
            senderDevicePub = sender.publicKey,
            receiverDevicePub = receiver.publicKey,
            sessionId = sessionId,
            masterKey = masterKey,
            manifestKey = manifestKey,
            policy = policy,
            createdAt = now
        )
        vault.createPackage(input)
        return Fixture(source, sender, receiver)
    }

    @Test
    fun oneViewDestroysWrappingKeyAndSlotWhileCiphertextRemains() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 1, plaintext = "one view only v2")
        try {
            assertTrue("slot wrapping key should exist before the view", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val outcome = vault.viewPackage(id)
            assertTrue(outcome.previewText?.contains("one view only v2") == true)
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
            fx.source.delete()
        }
    }

    @Test
    fun twoViewsAreEnforcedAndTheSecondDestroysTheKey() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 2, plaintext = "two views allowed v2")
        try {
            assertEquals(PackageStatus.SEALED, vault.listPackages().first { it.meta.id == id }.status)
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
            fx.source.delete()
        }
    }

    @Test
    fun expiredPolicyDeniesAndDestroysTheSlot() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 1, expiresAt = now - 5, plaintext = "already expired v2")
        try {
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val expired = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(expired.message?.contains("expired") == true)
            assertFalse(
                "expired slot's wrapping key must be destroyed by the app-layer expiry cleanup",
                KeystoreCrypto.containsKeyStrict("lethe.slot.$id")
            )
            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.EXPIRED, summary.status)
        } finally {
            vault.deletePackage(id)
            fx.source.delete()
        }
    }

    @Test
    fun timeLockedPolicyDeniesWithoutConsumingOrDestroyingTheSlot() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 1, notBefore = now + 1000, plaintext = "time locked v2")
        try {
            val locked = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(
                "expected time-lock denial, got: ${locked.message}",
                locked.message?.contains("not yet valid") == true
            )
            assertTrue(
                "expected time-lock denial, got: ${locked.message}",
                locked.message?.contains("time-locked") == true
            )
            assertTrue("time-lock denial must not destroy the wrapping key", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(SlotState.AVAILABLE, summary.slot.state)
            assertTrue(summary.slot.live)
            assertEquals(0L, summary.meta.viewsGranted)

            val unlocked = vault.viewPackage(id, now = now + 2000)
            assertTrue(unlocked.previewText?.contains("time locked v2") == true)
            assertTrue(unlocked.keyDestroyed)
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
        } finally {
            vault.deletePackage(id)
            fx.source.delete()
        }
    }

    @Test
    fun tamperedEnvelopeSignatureRejectedBeforeSlotUse() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 1, plaintext = "tampered envelope v2")
        try {
            val envelopeFile = File(context.noBackupFilesDir, "packages/$id/envelope.json")
            val obj = JSONObject(envelopeFile.readText())
            obj.getJSONObject("policy").put("note", "tampered note")
            envelopeFile.writeText(obj.toString(2))

            val failure = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(failure.message?.contains("policy tampered") == true)
            assertTrue("a tampered policy must not cause key deletion", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.TAMPERED, summary.status)
            assertEquals(SlotState.AVAILABLE, summary.slot.state)
            assertTrue(summary.slot.live)
        } finally {
            vault.deletePackage(id)
            fx.source.delete()
        }
    }

    @Test
    fun tamperedPeerRecordRejectedBeforeSlotUse() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 1, plaintext = "peer binding v2")
        try {
            val metaFile = File(context.noBackupFilesDir, "packages/$id/meta.json")
            val obj = JSONObject(metaFile.readText())
            obj.put("sender_device_pub_hex", Crypto.randomBytes(32).toHex())
            metaFile.writeText(obj.toString(2))

            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.TAMPERED, summary.status)
            assertTrue(summary.error?.contains("peer") == true)
            val failure = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(failure.message?.contains("authenticated handshake peer") == true)
            assertTrue("binding failure must happen before slot/key release", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
        } finally {
            vault.deletePackage(id)
            fx.source.delete()
        }
    }

    @Test
    fun tamperedManifestIntegrityRejectedBeforeSlotUse() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 1, plaintext = "manifest binding v2")
        try {
            val metaFile = File(context.noBackupFilesDir, "packages/$id/meta.json")
            val obj = JSONObject(metaFile.readText())
            obj.put("manifest_hex", Crypto.randomBytes(32).toHex())
            metaFile.writeText(obj.toString(2))

            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.TAMPERED, summary.status)
            val failure = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(failure.message?.contains("signed integrity hash") == true)
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
        } finally {
            vault.deletePackage(id)
            fx.source.delete()
        }
    }

    @Test
    fun tamperedManifestMacRejectedBeforeSlotUse() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 1, plaintext = "manifest mac binding v2")
        try {
            val metaFile = File(context.noBackupFilesDir, "packages/$id/meta.json")
            val obj = JSONObject(metaFile.readText())
            obj.put("manifest_mac_hex", "00".repeat(32))
            metaFile.writeText(obj.toString(2))

            val summary = vault.listPackages().first { it.meta.id == id }
            assertEquals(PackageStatus.TAMPERED, summary.status)
            assertTrue(summary.error?.contains("manifest MAC") == true)
            val failure = assertThrows(LetheException.PolicyError::class.java) { vault.viewPackage(id) }
            assertTrue(failure.message?.contains("manifest MAC") == true)
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
        } finally {
            vault.deletePackage(id)
            fx.source.delete()
        }
    }

    @Test
    fun tamperedCiphertextFailsClosedAndConsumesTheView() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 1, plaintext = "tamper payload v2")
        try {
            val payload = File(context.noBackupFilesDir, "packages/$id/payload.enc")
            val bytes = payload.readBytes()
            bytes[bytes.lastIndex] = (bytes[bytes.lastIndex].toInt() xor 0x01).toByte()
            payload.writeBytes(bytes)
            val failure = assertThrows(LetheException.TransferError::class.java) { vault.viewPackage(id) }
            assertTrue(
                "unexpected error: ${failure.message}",
                failure.message?.contains("manifest") == true ||
                    failure.message?.contains("digest") == true ||
                    failure.message?.contains("tag") == true
            )
            assertFalse("final view budget was consumed before decryption failed", KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            val denied = assertThrows(LetheException.AccessError::class.java) { vault.viewPackage(id) }
            assertEquals("Access denied. Cryptographic key has been destroyed.", denied.message)
        } finally {
            vault.deletePackage(id)
            fx.source.delete()
        }
    }

    @Test
    fun wrongViewerPubOrRecipientLabelRejectedWithoutSlotUse() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 1, plaintext = "recipient binding v2")
        val id2 = UUID.randomUUID().toString()
        val fx2 = create(vault, id2, maxViews = 1, recipient = "bravo", recipientPub = "*", plaintext = "label binding v2")
        try {
            val attacker = SoftwareIdentity.generate()
            val denied = assertThrows(LetheException.PolicyError::class.java) {
                vault.viewPackage(id, viewerPub = attacker.publicKey)
            }
            assertTrue(denied.message?.contains("recipient binding") == true)
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))

            val deniedLabel = assertThrows(LetheException.PolicyError::class.java) {
                vault.viewPackage(id2, viewerId = "charlie", viewerPub = fx2.receiver.publicKey)
            }
            assertTrue(deniedLabel.message?.contains("recipient binding") == true)
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id2"))

            val ok = vault.viewPackage(id, viewerPub = fx.receiver.publicKey)
            assertTrue(ok.previewText?.contains("recipient binding v2") == true)
            assertTrue(ok.keyDestroyed)
        } finally {
            vault.deletePackage(id)
            vault.deletePackage(id2)
            fx.source.delete()
            fx2.source.delete()
        }
    }

    @Test
    fun deletingAPackageRemovesCiphertextSlotAndWrappingKey() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 1, plaintext = "delete me v2")
        try {
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            vault.deletePackage(id)
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            assertFalse(File(context.noBackupFilesDir, "packages/$id").exists())
            assertFalse(File(context.noBackupFilesDir, "slots/$id.slot").exists())
            assertTrue(vault.listPackages().none { it.meta.id == id })
        } finally {
            vault.deletePackage(id)
            fx.source.delete()
        }
    }

    @Test
    fun decoyPackageSurvivesDestroyAllExceptDecoy() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val realId = UUID.randomUUID().toString()
        val decoyId = UUID.randomUUID().toString()
        val realFx = create(vault, realId, maxViews = 1, plaintext = "real secret v2")
        val decoyFx = create(vault, decoyId, maxViews = 1, plaintext = "decoy plaintext v2")
        try {
            vault.markDecoy(decoyId, true)
            assertEquals(listOf(decoyId), vault.listDecoyPackageIds())
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$realId"))
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$decoyId"))

            // Simulate a stray/wrongly-set is_decoy=true flag on another package:
            // the designated decoyId is authoritative, so the real package must
            // still be destroyed even though its metadata says is_decoy=true.
            val realMetaFile = File(context.noBackupFilesDir, "packages/$realId/meta.json")
            val realMetaJson = JSONObject(realMetaFile.readText()).put("is_decoy", true)
            realMetaFile.writeText(realMetaJson.toString(2))
            assertTrue(vault.readMeta(realId).isDecoy)

            val destroyed = vault.destroyAllExceptDecoy(decoyId)
            assertTrue("real package must be destroyed: $destroyed", destroyed.contains(realId))
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$realId"))
            assertFalse(File(context.noBackupFilesDir, "slots/$realId.slot").exists())
            assertTrue("decoy slot must be untouched", KeystoreCrypto.containsKeyStrict("lethe.slot.$decoyId"))
            assertTrue(vault.readMeta(realId).keyDestroyed)
            assertFalse(vault.readMeta(decoyId).keyDestroyed)

            val decoyView = vault.viewPackage(decoyId)
            assertTrue(decoyView.previewText?.contains("decoy plaintext v2") == true)
            assertTrue(decoyView.keyDestroyed)
        } finally {
            runCatching { vault.deletePackage(realId) }
            runCatching { vault.deletePackage(decoyId) }
            realFx.source.delete()
            decoyFx.source.delete()
        }
    }

    @Test
    fun markDecoyEnforcesSingleDesignatedDecoy() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val firstId = UUID.randomUUID().toString()
        val secondId = UUID.randomUUID().toString()
        val firstFx = create(vault, firstId, maxViews = 1, plaintext = "decoy candidate A v2")
        val secondFx = create(vault, secondId, maxViews = 1, plaintext = "decoy candidate B v2")
        try {
            vault.markDecoy(secondId, true)
            assertEquals(listOf(secondId), vault.listDecoyPackageIds())
            // Marking A as decoy must clear B's stale flag: single decoy only.
            vault.markDecoy(firstId, true)
            assertEquals(listOf(firstId), vault.listDecoyPackageIds())
            assertTrue(vault.readMeta(firstId).isDecoy)
            assertFalse("previous decoy flag must be cleared", vault.readMeta(secondId).isDecoy)
            // Clearing the designated decoy leaves no decoys.
            vault.markDecoy(firstId, false)
            assertEquals(emptyList<String>(), vault.listDecoyPackageIds())
            assertFalse(vault.readMeta(firstId).isDecoy)
        } finally {
            runCatching { vault.deletePackage(firstId) }
            runCatching { vault.deletePackage(secondId) }
            firstFx.source.delete()
            secondFx.source.delete()
        }
    }

    @Test
    fun failedDuressDestructionIsRetriedAndLeavesDecoyIntact() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val realId = UUID.randomUUID().toString()
        val decoyId = UUID.randomUUID().toString()
        val realFx = create(vault, realId, maxViews = 1, plaintext = "retry real v2")
        val decoyFx = create(vault, decoyId, maxViews = 1, plaintext = "retry decoy v2")
        try {
            vault.markDecoy(decoyId, true)
            val slotFile = File(context.noBackupFilesDir, "slots/$realId.slot")
            assertTrue(slotFile.isFile)
            assertTrue(slotFile.delete())
            assertTrue(slotFile.mkdirs())
            val blocker = File(slotFile, "block")
            blocker.writeText("x")

            val failure = assertThrows(LetheException.StorageError::class.java) { vault.destroyAllExceptDecoy(decoyId) }
            assertTrue("failure should name the package: ${failure.message}", failure.message?.contains(realId) == true)
            assertFalse("failed destruction must not mark the package destroyed", vault.readMeta(realId).keyDestroyed)
            assertTrue("decoy must stay untouched after partial failure", KeystoreCrypto.containsKeyStrict("lethe.slot.$decoyId"))

            assertTrue(blocker.delete())
            assertTrue(slotFile.delete())
            val destroyed = vault.destroyAllExceptDecoy(decoyId)
            assertEquals(listOf(realId), destroyed)
            assertTrue(vault.readMeta(realId).keyDestroyed)
            assertFalse(File(context.noBackupFilesDir, "slots/$realId.slot").exists())
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$decoyId"))
        } finally {
            runCatching { vault.deletePackage(realId) }
            runCatching { vault.deletePackage(decoyId) }
            realFx.source.delete()
            decoyFx.source.delete()
        }
    }

    @Test
    fun clearingPlaintextCacheRemovesOpenedStageAndVerificationDirs() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val opened = File(context.cacheDir, "opened/cache-v2-test/plain.txt").apply {
            parentFile?.mkdirs()
            writeText("opened plaintext")
        }
        val stage = File(context.cacheDir, "stage/cache-v2-test/source.txt").apply {
            parentFile?.mkdirs()
            writeText("staged plaintext")
        }
        val verify = File(context.cacheDir, "lethe-verify/cache-v2-test/roundtrip.bin").apply {
            parentFile?.mkdirs()
            writeText("verification plaintext")
        }
        vault.clearOpenedCache()
        assertFalse("opened cache must be cleared", opened.exists())
        assertFalse("stage cache must be cleared", stage.exists())
        assertFalse("v2 verification cache must be cleared", verify.exists())
    }

    @Test
    fun destroyAllExceptDecoySweepsOrphanSlotWithoutPackageMetadata() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val slotStore = SealedKeySlotStore(context)
        val decoyId = UUID.randomUUID().toString()
        val orphanId = "orphan-" + UUID.randomUUID().toString().take(18)
        val decoyFx = create(vault, decoyId, maxViews = 1, plaintext = "decoy survives orphan sweep v2")
        val orphanKey = Crypto.randomBytes(32)
        try {
            vault.markDecoy(decoyId, true)
            // Orphan slot: a real wrapped KeySlot + Keystore wrapping key with no package metadata directory.
            slotStore.create(
                slotId = orphanId,
                key = orphanKey,
                maxViews = 1,
                expiresAt = null,
                created = now
            )
            assertTrue("orphan wrapping key must exist before sweep", KeystoreCrypto.containsKeyStrict("lethe.slot.$orphanId"))
            assertTrue(
                "orphan slot file must exist before sweep",
                File(context.noBackupFilesDir, "slots/$orphanId.slot").isFile
            )
            assertTrue(vault.listPackages().none { it.meta.id == orphanId })
            assertEquals(SlotState.AVAILABLE, slotStore.inspect(orphanId).state)

            val destroyed = vault.destroyAllExceptDecoy(decoyId)
            assertTrue("orphan slot id must be reported destroyed: $destroyed", destroyed.contains(orphanId))
            assertFalse("orphan wrapping key must be deleted", KeystoreCrypto.containsKeyStrict("lethe.slot.$orphanId"))
            assertFalse(File(context.noBackupFilesDir, "slots/$orphanId.slot").exists())
            assertEquals(SlotState.DESTROYED, slotStore.inspect(orphanId).state)

            assertTrue("decoy wrapping key must be kept", KeystoreCrypto.containsKeyStrict("lethe.slot.$decoyId"))
            assertEquals(SlotState.AVAILABLE, slotStore.inspect(decoyId).state)
            assertFalse(vault.readMeta(decoyId).keyDestroyed)
        } finally {
            orphanKey.fill(0)
            runCatching { slotStore.deleteSlot(orphanId) }
            runCatching { vault.deletePackage(decoyId) }
            decoyFx.source.delete()
        }
    }
}
