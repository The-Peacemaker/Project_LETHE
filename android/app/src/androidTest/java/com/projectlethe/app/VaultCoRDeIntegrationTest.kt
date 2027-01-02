package com.projectlethe.app

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.data.CoRDeVaultOps
import com.projectlethe.app.data.CreatePackageInputV2
import com.projectlethe.app.data.KeystoreCrypto
import com.projectlethe.app.data.SealedKeySlotStore
import com.projectlethe.app.data.SlotState
import com.projectlethe.app.data.VaultStoreV2
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.UUID

/**
 * Instrumentation coverage for D-CORDE app-layer integration:
 *  - VaultStoreV2.validateDecoyPackage pre-checks (no view consumed);
 *  - CoRDeVaultOps.destroyRealKeysAndOpenDecoy (confirmed real-key destruction
 *    followed by immediate policy-enforced auto-open of the reserved package);
 *  - failure of auto-open keeps real keys destroyed and reports a generic error;
 *  - clearOpenedPackage deletes one package's plaintext cache copy only.
 */
@RunWith(AndroidJUnit4::class)
class VaultCoRDeIntegrationTest {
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
        plaintext: String = "corde payload $id",
        receiver: SoftwareIdentity = SoftwareIdentity.generate()
    ): Fixture {
        val source = File(context.cacheDir, "corde-test-$id.txt")
        source.writeText(plaintext, StandardCharsets.UTF_8)
        val sender = SoftwareIdentity.generate()
        val policy = PolicyV2(
            maxViews = maxViews,
            notBefore = notBefore,
            expiresAt = expiresAt,
            recipient = "bravo",
            recipientPub = receiver.publicKey.toHex(),
            note = "corde instrumentation test"
        )
        val sessionId = Crypto.randomBytes(16)
        val masterKey = Crypto.randomBytes(32)
        val manifestKey = Crypto.hkdfSha256(
            masterKey,
            sessionId,
            com.projectlethe.app.core.v2.V2.MANIFEST_BYTES,
            com.projectlethe.app.core.v2.V2.KEY_BYTES
        )
        vault.createPackage(
            CreatePackageInputV2(
                packageId = id,
                sourceFile = source,
                displayName = "corde-test-$id.txt",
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
        )
        return Fixture(source, sender, receiver)
    }

    @Test
    fun validateDecoyAcceptsOpenablePackageWithoutConsumingAView() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 2, plaintext = "valid reserved package")
        try {
            vault.validateDecoyPackage(id, "bravo", fx.receiver.publicKey, now)
            val slot = SealedKeySlotStore(context).inspect(id)
            assertEquals(SlotState.AVAILABLE, slot.state)
            assertTrue(slot.live)
            assertEquals(0L, slot.views)
            assertEquals(2L, slot.viewsRemaining)
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$id"))
            assertFalse(File(context.cacheDir, "opened/$id").exists())

            val outcome = vault.viewPackage(id, "bravo", fx.receiver.publicKey, now)
            assertTrue(outcome.previewText?.contains("valid reserved package") == true)
            assertEquals(1L, outcome.meta.viewsGranted)
            assertFalse(outcome.keyDestroyed)
            assertEquals(1L, outcome.viewsRemaining)
        } finally {
            runCatching { vault.deletePackage(id) }
            fx.source.delete()
        }
    }

    @Test
    fun validateDecoyRejectsInvalidPoliciesBindingsAndDeadSlotsWithoutConsuming() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val slotStore = SealedKeySlotStore(context)

        val expiredId = UUID.randomUUID().toString()
        val expiredFx = create(vault, expiredId, maxViews = 1, expiresAt = now - 5, plaintext = "expired reserved")
        val lockedId = UUID.randomUUID().toString()
        val lockedFx = create(vault, lockedId, maxViews = 1, notBefore = now + 1000, plaintext = "time locked reserved")
        val tamperedId = UUID.randomUUID().toString()
        val tamperedFx = create(vault, tamperedId, maxViews = 1, plaintext = "tampered reserved")
        val destroyedId = UUID.randomUUID().toString()
        val destroyedFx = create(vault, destroyedId, maxViews = 1, plaintext = "destroyed reserved")
        try {
            // Expired signed policy.
            val expired = assertThrows(LetheException.PolicyError::class.java) {
                vault.validateDecoyPackage(expiredId, "bravo", expiredFx.receiver.publicKey, now)
            }
            assertTrue(expired.message?.contains("expired") == true)
            // Validation must not consume the view or destroy the slot.
            assertEquals(0L, slotStore.inspect(expiredId).views)
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$expiredId"))

            // Time-locked signed policy.
            val locked = assertThrows(LetheException.PolicyError::class.java) {
                vault.validateDecoyPackage(lockedId, "bravo", lockedFx.receiver.publicKey, now)
            }
            assertTrue(locked.message?.contains("not yet valid") == true)
            assertEquals(0L, slotStore.inspect(lockedId).views)
            assertTrue(KeystoreCrypto.containsKeyStrict("lethe.slot.$lockedId"))

            // Wrong viewer / recipient binding.
            val wrongViewer = SoftwareIdentity.generate()
            assertThrows(LetheException.PolicyError::class.java) {
                vault.validateDecoyPackage(lockedId, "bravo", wrongViewer.publicKey, now + 5000)
            }
            assertEquals(0L, slotStore.inspect(lockedId).views)

            // Tampered envelope signature.
            val envFile = File(context.noBackupFilesDir, "packages/$tamperedId/envelope.json")
            val obj = org.json.JSONObject(envFile.readText()).put("signature", "00".repeat(64))
            envFile.writeText(obj.toString(2))
            assertThrows(LetheException.PolicyError::class.java) {
                vault.validateDecoyPackage(tamperedId, "bravo", tamperedFx.receiver.publicKey, now)
            }
            assertEquals(0L, slotStore.inspect(tamperedId).views)

            // Dead slot (key destroyed).
            slotStore.deleteSlot(destroyedId)
            assertThrows(LetheException.AccessError::class.java) {
                vault.validateDecoyPackage(destroyedId, "bravo", destroyedFx.receiver.publicKey, now)
            }
        } finally {
            listOf(expiredId to expiredFx, lockedId to lockedFx, tamperedId to tamperedFx, destroyedId to destroyedFx)
                .forEach { (id, fx) ->
                    runCatching { vault.deletePackage(id) }
                    fx.source.delete()
                }
        }
    }

    @Test
    fun validateDecoyRejectsExhaustedSlotAfterPreviousView() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val id = UUID.randomUUID().toString()
        val fx = create(vault, id, maxViews = 1, plaintext = "one view reserved")
        try {
            vault.validateDecoyPackage(id, "bravo", fx.receiver.publicKey, now)
            val first = vault.viewPackage(id, "bravo", fx.receiver.publicKey, now)
            assertTrue(first.keyDestroyed)
            assertThrows(LetheException.AccessError::class.java) {
                vault.validateDecoyPackage(id, "bravo", fx.receiver.publicKey, now)
            }
        } finally {
            runCatching { vault.deletePackage(id) }
            fx.source.delete()
        }
    }

    @Test
    fun secondaryPinOpsDestroyRealKeysAndAutoOpenReservedOnce() {
        val logs = ArrayList<String>()
        val vault = VaultStoreV2(context, SealedKeySlotStore(context), log = { _, msg -> logs += msg })
        val slotStore = SealedKeySlotStore(context)
        val realId = UUID.randomUUID().toString()
        val reservedId = UUID.randomUUID().toString()
        val realFx = create(vault, realId, maxViews = 1, plaintext = "REAL SECRET v2")
        val reservedFx = create(vault, reservedId, maxViews = 1, plaintext = "RESERVED PLAINTEXT v2")
        try {
            vault.markDecoy(reservedId, true)
            vault.validateDecoyPackage(reservedId, "bravo", reservedFx.receiver.publicKey, now)
            logs.clear()

            val result = CoRDeVaultOps.destroyRealKeysAndOpenDecoy(
                vaultStore = vault,
                decoyId = reservedId,
                viewerId = "bravo",
                viewerPub = reservedFx.receiver.publicKey,
                now = now
            )
            assertTrue("real package key destruction must be confirmed: ${result.destroyedIds}", result.destroyedIds.contains(realId))
            assertFalse(result.destroyedIds.contains(reservedId))
            assertNotNull("reserved package must auto-open", result.outcome)
            assertNull(result.openFailure)
            val outcome = result.outcome!!
            assertEquals(reservedId, outcome.meta.id)
            assertTrue(outcome.previewText?.contains("RESERVED PLAINTEXT v2") == true)
            assertFalse(outcome.previewText?.contains("REAL SECRET") == true)
            assertTrue("single view policy must destroy the reserved key", outcome.keyDestroyed)
            assertEquals(0L, outcome.viewsRemaining)

            // Real key is gone; real ciphertext remains as noise; real package denies access.
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$realId"))
            assertFalse(File(context.noBackupFilesDir, "slots/$realId.slot").exists())
            assertTrue(File(context.noBackupFilesDir, "packages/$realId/payload.enc").isFile)
            assertTrue(vault.readMeta(realId).keyDestroyed)
            assertThrows(LetheException.AccessError::class.java) {
                vault.viewPackage(realId, "bravo", realFx.receiver.publicKey, now)
            }

            // Reserved package view was consumed by the auto-open; a second view denies.
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$reservedId"))
            assertTrue(vault.readMeta(reservedId).keyDestroyed)
            assertEquals(1L, vault.readMeta(reservedId).viewsGranted)
            assertThrows(LetheException.AccessError::class.java) {
                vault.viewPackage(reservedId, "bravo", reservedFx.receiver.publicKey, now)
            }
            assertEquals(SlotState.DESTROYED, slotStore.inspect(reservedId).state)

            // Duress-path log lines must not reveal special-vault labels.
            val forbidden = Regex("decoy|duress|designated", RegexOption.IGNORE_CASE)
            val offending = logs.filter { forbidden.containsMatchIn(it) }
            assertTrue("duress-path logs must be neutral, found: $offending", offending.isEmpty())
        } finally {
            runCatching { vault.deletePackage(realId) }
            runCatching { vault.deletePackage(reservedId) }
            realFx.source.delete()
            reservedFx.source.delete()
        }
    }

    @Test
    fun autoOpenFailureStillKeepsRealKeysDestroyedWithGenericError() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val realId = UUID.randomUUID().toString()
        val reservedId = UUID.randomUUID().toString()
        val realFx = create(vault, realId, maxViews = 1, plaintext = "REAL SECRET STAYS LOCKED")
        val reservedFx = create(vault, reservedId, maxViews = 1, expiresAt = now - 10, plaintext = "EXPIRED RESERVED")
        try {
            vault.markDecoy(reservedId, true)
            // Setup validation would reject this expired package; simulate a
            // reserved package that became un-openable after setup.
            val result = CoRDeVaultOps.destroyRealKeysAndOpenDecoy(
                vaultStore = vault,
                decoyId = reservedId,
                viewerId = "bravo",
                viewerPub = reservedFx.receiver.publicKey,
                now = now
            )
            assertTrue(result.destroyedIds.contains(realId))
            assertNull("expired reserved package must not auto-open", result.outcome)
            assertNotNull(result.openFailure)
            assertFalse(result.openFailure!!.contains("decoy", ignoreCase = true))
            assertFalse(result.openFailure!!.contains("duress", ignoreCase = true))

            // Real keys remain destroyed and real package still denies access.
            assertFalse(KeystoreCrypto.containsKeyStrict("lethe.slot.$realId"))
            assertTrue(vault.readMeta(realId).keyDestroyed)
            assertThrows(LetheException.AccessError::class.java) {
                vault.viewPackage(realId, "bravo", realFx.receiver.publicKey, now)
            }
            assertFalse(File(context.cacheDir, "opened/$reservedId").exists())
        } finally {
            runCatching { vault.deletePackage(realId) }
            runCatching { vault.deletePackage(reservedId) }
            realFx.source.delete()
            reservedFx.source.delete()
        }
    }

    @Test
    fun clearOpenedPackageDeletesOnlyThatPackagesPlaintextCache() {
        val vault = VaultStoreV2(context, SealedKeySlotStore(context))
        val idA = UUID.randomUUID().toString()
        val idB = UUID.randomUUID().toString()
        val fxB = create(vault, idB, maxViews = 2, plaintext = "cache B plaintext")
        val fxA = create(vault, idA, maxViews = 2, plaintext = "cache A plaintext")
        try {
            val a = vault.viewPackage(idA, "bravo", fxA.receiver.publicKey, now)
            val b = vault.viewPackage(idB, "bravo", fxB.receiver.publicKey, now)
            val aDir = File(context.cacheDir, "opened/$idA")
            val bDir = File(context.cacheDir, "opened/$idB")
            assertTrue(File(a.openedFile!!).isFile)
            assertTrue(File(b.openedFile!!).isFile)

            vault.clearOpenedPackage(idA)
            assertFalse("cleared package's plaintext cache must be deleted", aDir.exists())
            assertTrue("other package's cache copy must remain until cleared", bDir.exists())
            assertTrue("clearing cache must not touch the slot/key", KeystoreCrypto.containsKeyStrict("lethe.slot.$idA"))
            assertTrue("clearing cache must not consume a view", vault.readMeta(idA).viewsGranted == 1L)

            vault.clearOpenedCache()
            assertFalse(bDir.exists())
        } finally {
            runCatching { vault.deletePackage(idA) }
            runCatching { vault.deletePackage(idB) }
            fxA.source.delete()
            fxB.source.delete()
        }
    }
}
