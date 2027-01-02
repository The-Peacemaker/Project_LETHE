package com.projectlethe.app

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.CanonicalJsonV2
import com.projectlethe.app.core.v2.RevocationEntry
import com.projectlethe.app.core.v2.RevocationError
import com.projectlethe.app.core.v2.RevocationEpochError
import com.projectlethe.app.core.v2.RevocationForkError
import com.projectlethe.app.core.v2.RevocationIssuerError
import com.projectlethe.app.core.v2.RevocationV3
import com.projectlethe.app.data.PocIssuer
import com.projectlethe.app.data.RevocationStore
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * Instrumentation coverage for D-REVOKE app persistence:
 * valid import/persist, tamper/wrong-issuer rejection, rollback/fork/identical
 * handling, revoked-ring query, corrupt-state fail-closed, and no private seed
 * persisted. Uses the debug factory test issuer seed to build signed lists
 * (release builds never carry that seed and remain verifier-only).
 */
@RunWith(AndroidJUnit4::class)
class RevocationStoreInstrumentationTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private lateinit var store: RevocationStore

    private val ownerA = ByteArray(16) { (it + 1).toByte() }
    private val ownerB = ByteArray(16) { (it + 30).toByte() }
    private val devA = ByteArray(32) { (it + 2).toByte() }
    private val devB = ByteArray(32) { (it + 50).toByte() }
    private val devC = ByteArray(32) { (it + 90).toByte() }

    private fun entry(owner: ByteArray, device: ByteArray, at: Long = 1000L, reason: String = "lost") =
        RevocationEntry(owner, device, at, reason)

    private fun ring(owner: ByteArray, device: ByteArray) =
        Ring(owner, device, ByteArray(16), ByteArray(64))

    private fun seed(): ByteArray = PocIssuer.privateSeed

    private fun listJson(entries: List<RevocationEntry>, epoch: Long): String =
        RevocationV3.build(seed(), entries, epoch, issuedAt = 1790000000L + epoch).canonicalTransportJson()

    @Before
    fun setUp() {
        store = RevocationStore(context)
        store.clear()
    }

    @After
    fun tearDown() {
        runCatching { store.clear() }
    }

    @Test
    fun validImportPersistsAndDetectsRevokedRingWithoutStoringSeed() {
        assertNull(store.current())
        assertFalse(store.hasList())
        assertNull(store.epoch())

        val json = listJson(listOf(entry(ownerA, devA, reason = "compromised")), epoch = 1)
        val imported = store.importList(json)
        assertEquals(1L, imported.epoch)
        assertEquals(1, imported.entries.size)
        assertEquals(imported.listHash(), store.current()?.listHash())
        assertEquals(1L, store.epoch())
        assertTrue(store.hasList())
        assertTrue(store.isRevoked(ring(ownerA, devA)))
        assertFalse(store.isRevoked(ring(ownerB, devB)))

        // Reload through a fresh store instance: state is persisted.
        val reloaded = RevocationStore(context)
        val current = reloaded.current()
        assertNotNull(current)
        assertEquals(1L, current!!.epoch)
        assertTrue(current.isValid(PocIssuer.publicKey))
        assertTrue(reloaded.isRevoked(ring(ownerA, devA)))

        // Stored file is public signed JSON only; it must not contain the issuer seed.
        val listFile = File(context.noBackupFilesDir, "revocations/list.json")
        assertTrue(listFile.isFile)
        val text = listFile.readText()
        assertTrue(text.contains("LETHE_REVOCATION_LIST_V1"))
        val seedHex = seed().toHex()
        assertFalse("issuer seed must never be persisted", text.contains(seedHex, ignoreCase = true))
        val prefs = context.getSharedPreferences("lethe_revocations", Context.MODE_PRIVATE)
        assertFalse(prefs.all.values.any { it.toString().contains(seedHex, ignoreCase = true) })
    }

    @Test
    fun tamperedWrongIssuerAndMalformedListsAreRejectedWithoutStateChange() {
        val valid = RevocationV3.build(
            seed(),
            listOf(entry(ownerA, devA)),
            epoch = 1,
            issuedAt = 1790000000L
        )
        // Tampered signature.
        val tampered = LinkedHashMap(valid.toTransportMap()).also {
            it["signature"] = "ed25519:" + "00".repeat(64)
        }
        assertThrows(RevocationError::class.java) {
            store.importList(CanonicalJsonV2.encode(tampered))
        }
        // Tampered signed content with the old signature.
        val mutated = LinkedHashMap(valid.toTransportMap()).also { m ->
            m["entries"] = (m["entries"] as List<*>).map { raw ->
                LinkedHashMap(raw as Map<*, *>).also { e -> e["reason"] = "compromised" }
            }
        }
        assertThrows(RevocationError::class.java) {
            store.importList(CanonicalJsonV2.encode(mutated))
        }
        // Wrong issuer (valid signature under a different key).
        val otherSeed = ByteArray(32) { ((it * 11 + 7) and 0xFF).toByte() }
        val otherList = RevocationV3.build(
            otherSeed,
            listOf(entry(ownerA, devA)),
            epoch = 1,
            issuedAt = 1790000000L
        )
        assertThrows(RevocationIssuerError::class.java) {
            store.importList(otherList.canonicalTransportJson())
        }
        // Malformed JSON / missing fields / blank.
        assertThrows(RevocationError::class.java) { store.importList("{not json") }
        assertThrows(RevocationError::class.java) { store.importList("") }
        assertNull("rejected imports must not create state", store.current())
    }

    @Test
    fun epochUpdateRulesEnforceIdenticalRollbackAndFork() {
        val epoch2 = listJson(listOf(entry(ownerA, devA)), epoch = 2)
        val imported2 = store.importList(epoch2)
        assertEquals(2L, imported2.epoch)

        // Identical epoch + hash is a no-op returning the stored list.
        val identical = store.importList(epoch2)
        assertEquals(imported2.listHash(), identical.listHash())
        assertEquals(2L, store.epoch())

        // Lower epoch is a rollback and must be rejected without changing state.
        val epoch1 = listJson(listOf(entry(ownerA, devA)), epoch = 1)
        assertThrows(RevocationEpochError::class.java) { store.importList(epoch1) }
        assertEquals(2L, store.epoch())
        assertEquals(imported2.listHash(), store.current()?.listHash())

        // Same epoch with a different signed list is a fork.
        val fork = listJson(listOf(entry(ownerA, devA), entry(ownerB, devB)), epoch = 2)
        assertThrows(RevocationForkError::class.java) { store.importList(fork) }
        assertEquals(2L, store.epoch())
        assertEquals(1, store.current()?.entries?.size)
        assertFalse(store.isRevoked(ring(ownerB, devB)))

        // Higher epoch is accepted and can add/remove (issuer-signed) entries.
        val epoch3 = listJson(listOf(entry(ownerB, devB, reason = "recovered")), epoch = 3)
        val imported3 = store.importList(epoch3)
        assertEquals(3L, imported3.epoch)
        assertEquals(3L, store.epoch())
        assertTrue(store.isRevoked(ring(ownerB, devB)))
        assertFalse("newer signed list is authoritative", store.isRevoked(ring(ownerA, devA)))
    }

    @Test
    fun corruptStoredStateFailsClosedAndRejectsImports() {
        val valid = listJson(listOf(entry(ownerA, devA)), epoch = 1)
        store.importList(valid)
        val listFile = File(context.noBackupFilesDir, "revocations/list.json")
        assertTrue(listFile.isFile)

        // Corrupt the stored list on disk.
        listFile.writeText("{corrupt")
        assertThrows(RevocationError::class.java) { store.current() }
        assertThrows(RevocationError::class.java) { store.isRevoked(ring(ownerA, devA)) }
        // Fail closed: importing even a valid list is rejected while stored state is corrupt.
        assertThrows(RevocationError::class.java) { store.importList(valid) }
        assertThrows(RevocationError::class.java) { store.current() }

        // Clear (test/administrative reset) recovers to an empty state.
        store.clear()
        assertNull(store.current())
        store.importList(valid)
        assertEquals(1L, store.epoch())

        // Cached epoch/hash mismatch is also corrupt.
        val prefs = context.getSharedPreferences("lethe_revocations", Context.MODE_PRIVATE)
        assertTrue(prefs.edit().putLong("epoch", 99L).commit())
        assertThrows(RevocationError::class.java) { store.current() }
    }
}
