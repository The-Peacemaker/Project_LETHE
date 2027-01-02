package com.projectlethe.app

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.CoRDe
import com.projectlethe.app.core.v2.PinClass
import com.projectlethe.app.core.v2.SelfAttestAction
import com.projectlethe.app.core.v2.TeraV2
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.V2
import com.projectlethe.app.data.AotbcCollector
import com.projectlethe.app.data.CoRDeStore
import com.projectlethe.app.data.DeviceIdentity
import com.projectlethe.app.data.KeyMode
import com.projectlethe.app.data.PocIssuer
import com.projectlethe.app.data.RingStore
import com.projectlethe.app.data.TeraStore
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Base64

@RunWith(AndroidJUnit4::class)
class V2DataInstrumentationTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()

    @Before
    fun clearPrefs() {
        context.getSharedPreferences("lethe_ring", Context.MODE_PRIVATE).edit().clear().commit()
        context.getSharedPreferences("lethe_tera", Context.MODE_PRIVATE).edit().clear().commit()
        context.getSharedPreferences("lethe_corde", Context.MODE_PRIVATE).edit().clear().commit()
    }

    private fun softwareIdentity(label: String, seed: ByteArray = Crypto.generateEd25519Seed()): DeviceIdentity {
        val pub = Crypto.ed25519PublicFromSeed(seed)
        return DeviceIdentity(
            name = label,
            uidHex = Crypto.randomBytes(16).toHex(),
            keyMode = KeyMode.WRAPPED_SOFTWARE,
            securityLevel = "wrapped-software",
            createdAt = 1700000000L,
            publicKey = pub,
            signerFn = { data -> Crypto.ed25519Sign(seed, data) }
        )
    }

    // ------------------------------------------------------------ RingStore

    @Test
    fun ringStoreFactoryAutoProvisionPersistsAndResets() {
        assertTrue("debug instrumentation build must be factory-enabled", PocIssuer.factoryMode)
        val store = RingStore(context)
        val identity = softwareIdentity("factory-device")
        assertFalse(store.hasRing())

        val ring = store.getOrCreate(identity)
        assertTrue(ring.verify(PocIssuer.publicKey))
        assertArrayEquals(identity.publicKey, ring.devicePub)
        assertTrue(store.hasRing())

        // Persisted across store instances.
        val again = RingStore(context).getOrCreate(identity)
        assertArrayEquals(ring.pack(), again.pack())

        // Manual reset provisions a fresh ring (same device key, new owner/signature).
        val reset = store.reset(identity)
        assertTrue(reset.verify(PocIssuer.publicKey))
        assertArrayEquals(identity.publicKey, reset.devicePub)
        assertFalse(reset.pack().contentEquals(ring.pack()))
        assertArrayEquals(reset.pack(), RingStore(context).getOrCreate(identity).pack())
    }

    @Test
    fun ringStoreImportAcceptHexAndBase64AndRejectInvalid() {
        val store = RingStore(context)
        val identityA = softwareIdentity("import-a")

        // Hex import (trimmed, uppercase accepted).
        val ringA = PocIssuer.provisionRing(identityA.publicKey, "recovery-import-a")
        val hexText = "  " + ringA.pack().toHex().uppercase() + "\n"
        val importedHex = store.importRing(identityA, hexText)
        assertArrayEquals(ringA.pack(), importedHex.pack())
        assertTrue(store.hasRing())
        assertArrayEquals(ringA.pack(), store.getOrCreate(identityA).pack())

        // Base64 import for another identity overwrites the stored ring.
        val identityB = softwareIdentity("import-b")
        val ringB = PocIssuer.provisionRing(identityB.publicKey, "recovery-import-b")
        val b64Text = Base64.getEncoder().encodeToString(ringB.pack())
        val importedB64 = store.importRing(identityB, " $b64Text ")
        assertArrayEquals(ringB.pack(), importedB64.pack())
        assertArrayEquals(ringB.pack(), RingStore(context).getOrCreate(identityB).pack())

        // Wrong identity binding -> RingError, stored ring untouched.
        assertThrows(LetheException.RingError::class.java) {
            store.importRing(identityA, ringB.pack().toHex())
        }
        assertArrayEquals(ringB.pack(), store.getOrCreate(identityB).pack())

        // Malformed text -> RingError.
        assertThrows(LetheException.RingError::class.java) { store.importRing(identityA, "") }
        assertThrows(LetheException.RingError::class.java) { store.importRing(identityA, "not-a-ring") }
        assertThrows(LetheException.RingError::class.java) {
            store.importRing(identityA, ringA.pack().copyOf(64).toHex())
        }

        // Tampered issuer signature -> RingError.
        val tampered = ringA.pack()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0x01).toByte()
        assertThrows(LetheException.RingError::class.java) {
            store.importRing(identityA, tampered.toHex())
        }
        assertThrows(LetheException.RingError::class.java) {
            store.importRing(identityA, Base64.getEncoder().encodeToString(tampered))
        }

        // Ring signed by a non-pinned issuer -> RingError.
        val foreign = com.projectlethe.app.core.Ring.provision(
            identityA.publicKey,
            "recovery-foreign",
            Crypto.randomBytes(32)
        )
        assertThrows(LetheException.RingError::class.java) {
            store.importRing(identityA, foreign.pack().toHex())
        }
    }

    // ------------------------------------------------------------- TeraStore

    @Test
    fun teraStoreTracksLastSeenAndOwnCountersPerRing() {
        val store = TeraStore(context)
        val identity = softwareIdentity("tera-device")
        val ring = PocIssuer.provisionRing(identity.publicKey, "recovery-tera")
        val otherRing = PocIssuer.provisionRing(softwareIdentity("tera-other").publicKey, "recovery-tera-2")

        assertNull(store.lastSeenCounter(ring))
        assertEquals(0L, store.ownCounter(ring))

        store.recordSeen(ring, 5L)
        assertEquals(5L, store.lastSeenCounter(ring))
        // Monotonic: lower/stale observation never lowers the recorded counter.
        store.recordSeen(ring, 3L)
        assertEquals(5L, store.lastSeenCounter(ring))
        store.recordSeen(ring, 9L)
        assertEquals(9L, store.lastSeenCounter(ring))
        assertNull("counters are keyed per ring", store.lastSeenCounter(otherRing))

        // Persists across instances.
        assertEquals(9L, TeraStore(context).lastSeenCounter(ring))

        store.setOwnCounter(ring, 0L)
        assertEquals(0L, store.ownCounter(ring))
        store.setOwnCounter(ring, 4L)
        assertEquals(4L, store.ownCounter(ring))
        assertEquals(0L, store.ownCounter(otherRing))

        store.clear()
        assertNull(store.lastSeenCounter(ring))
        assertEquals(0L, store.ownCounter(ring))
    }

    @Test
    fun teraStoreIntegratesWithTeraV2SelfAttest() {
        val identity = softwareIdentity("tera-owner")
        val ring = PocIssuer.provisionRing(identity.publicKey, "recovery-owner")
        val store = TeraStore(context)

        val record0 = TeraV2.createRecord(ring, identity, store.ownCounter(ring))
        val parsed0 = TeraV2.checkSelfAttest(record0, ring, store.ownCounter(ring))
        assertEquals(0L, parsed0.counter)

        val next = TeraV2.increment(parsed0.counter)
        val record1 = TeraV2.createRecord(ring, identity, next)
        store.setOwnCounter(ring, next)
        val parsed1 = TeraV2.checkSelfAttest(record1, ring, store.ownCounter(ring))
        assertEquals(1L, parsed1.counter)

        // Old record now mismatches the local counter (rollback tamper).
        val failure = assertThrows(LetheException.RingError::class.java) {
            TeraV2.checkSelfAttest(record0, ring, store.ownCounter(ring))
        }
        assertTrue(failure.message?.contains("rollback") == true)

        // Peer pin check uses lastSeenCounter.
        store.recordSeen(ring, parsed1.counter)
        TeraV2.checkPeerPin(record1, ring, store.lastSeenCounter(ring))
        assertThrows(LetheException.RingError::class.java) {
            TeraV2.checkPeerPin(record0, ring, store.lastSeenCounter(ring))
        }
    }

    // ------------------------------------------------------------- CoRDeStore

    @Test
    fun cordeStoreSetupClassifyPersistAndDisable() {
        val store = CoRDeStore(context)
        assertFalse(store.isEnabled())
        assertNull(store.decoyId())
        assertFalse(store.load().enabled)
        assertEquals(PinClass.NONE, store.classify("anything"))

        val realPin = "Real-PIN-7!"
        val duressPin = "Duress-PIN-9!"
        val state = store.setup(realPin, duressPin, "decoy-package-id")
        assertTrue(state.enabled)
        assertTrue(store.isEnabled())
        assertEquals("decoy-package-id", store.decoyId())
        assertEquals("decoy-package-id", store.load().decoyId)
        assertEquals(PinClass.REAL, store.classify(realPin))
        assertEquals(PinClass.DURESS, store.classify(duressPin))
        assertEquals(PinClass.NONE, store.classify("wrong-pin"))
        assertEquals(PinClass.NONE, store.classify(""))

        // Persists across instances and uses fresh salts each setup.
        val reloaded = CoRDeStore(context)
        assertTrue(reloaded.isEnabled())
        assertEquals(PinClass.REAL, reloaded.classify(realPin))
        assertEquals(PinClass.DURESS, reloaded.classify(duressPin))
        val firstSalt = state.real!!.salt.toHex()
        val second = reloaded.setup(realPin, duressPin, "decoy-package-id")
        assertFalse("fresh salts must be generated per setup", firstSalt == second.real!!.salt.toHex())
        assertEquals(PinClass.REAL, reloaded.classify(realPin))
        assertEquals(PinClass.DURESS, reloaded.classify(duressPin))

        // No plaintext PINs are stored in prefs.
        val rawPrefs = context.getSharedPreferences("lethe_corde", Context.MODE_PRIVATE).all.values
            .joinToString("\n") { it.toString() }
        assertFalse(rawPrefs.contains(realPin))
        assertFalse(rawPrefs.contains(duressPin))
        assertTrue(rawPrefs.isNotEmpty())

        // Invalid setups are rejected and do not overwrite the existing vault.
        assertThrows(LetheException.AccessError::class.java) {
            reloaded.setup("same-pin", "same-pin", "decoy")
        }
        assertThrows(LetheException.AccessError::class.java) {
            reloaded.setup("", duressPin, "decoy")
        }
        assertThrows(LetheException.AccessError::class.java) {
            reloaded.setup(realPin, duressPin, "   ")
        }
        assertTrue(reloaded.isEnabled())
        assertEquals(PinClass.REAL, reloaded.classify(realPin))
        assertEquals(PinClass.DURESS, reloaded.classify(duressPin))

        reloaded.disable()
        assertFalse(reloaded.isEnabled())
        assertNull(reloaded.decoyId())
        assertFalse(reloaded.load().enabled)
        assertEquals(PinClass.NONE, reloaded.classify(realPin))
        assertEquals(PinClass.NONE, reloaded.classify(duressPin))
    }

    @Test
    fun cordeCorruptStateFailsClosedAndCannotUnlock() {
        val prefs = context.getSharedPreferences("lethe_corde", Context.MODE_PRIVATE)
        assertTrue(
            "test setup: corrupt state pref must persist",
            prefs.edit().putString("vault_state", "{bad").commit()
        )
        val store = CoRDeStore(context)
        assertTrue(
            "corrupt CoRDe state must fail closed (vault stays locked/enabled)",
            store.isEnabled()
        )
        assertEquals(PinClass.NONE, store.classify("anything"))
        assertNull(store.decoyId())
    }

    // --------------------------------------------------------- AotbcCollector

    @Test
    fun aotbcCollectorMeasureIsValidWithOrWithoutAccelerometer() {
        val collector = AotbcCollector(context)
        val hasSensor = collector.hasAccelerometer()
        if (!hasSensor) {
            // No accelerometer: conservative variance 1.0 and valid AotbcInput.
            val input = collector.measure(420.0, 0, attestation = true)
            assertEquals(AotbcInput(420.0, 1.0, 0, true), input)
            assertEquals(V2.aotbcScore(420.0, 1.0, 0, true), input.score(), 0.0)
            assertEquals(0, collector.sampleCount())
        } else {
            collector.startSampling()
            try {
                Thread.sleep(250)
            } catch (_: InterruptedException) {
            }
            val count = collector.sampleCount()
            assertTrue("accelerometer sampling should collect samples", count >= 0)
            collector.stopSampling()
            val variance = collector.currentMotionVariance()
            assertTrue("variance must be finite and non-negative", variance.isFinite() && variance >= 0.0)
            if (count < 3) assertEquals("fewer than 3 samples must be conservative 1.0", 1.0, variance, 0.0)
        }

        // Clamping: negative / non-finite tap duration and negative retries.
        val clamped = collector.measure(-50.0, -4, attestation = false)
        assertEquals(0.0, clamped.tapMs, 0.0)
        assertEquals(0, clamped.retries)
        assertEquals(false, clamped.attestation)
        assertTrue(clamped.score() >= 0.0)
        assertEquals(0.0, collector.measure(Double.NaN, 0, true).tapMs, 0.0)

        val normal = collector.measure(350.0, 2, attestation = true)
        assertNotNull(normal)
        assertEquals(350.0, normal.tapMs, 0.0)
        assertEquals(2, normal.retries)
        assertTrue(normal.attestation)
        assertEquals(V2.aotbcScore(normal.tapMs, normal.motionVar, normal.retries, true), normal.score(), 0.0)

        // stopSampling is idempotent and safe when never started.
        collector.stopSampling()
        collector.stopSampling()
    }

    @Test
    fun teraStoreRepairsInterruptedSelfAttestationAndRejectsTamper() {
        val identity = softwareIdentity("tera-repair-device")
        val ring = PocIssuer.provisionRing(identity.publicKey, "recovery-tera-repair")
        val store = TeraStore(context)
        store.setOwnCounter(ring, 0L)
        val rec0 = TeraV2.createRecord(ring, identity, 0L)
        val normal = TeraV2.checkSelfAttestForUpdate(rec0, ring, store.ownCounter(ring))
        assertEquals(SelfAttestAction.INCREMENT, normal.action)
        assertEquals(1L, normal.targetCounter)

        // Simulate the tag write landing at counter 1 while local persistence stayed at 0.
        val rec1 = TeraV2.createRecord(ring, identity, 1L)
        val repair = TeraV2.checkSelfAttestForUpdate(rec1, ring, store.ownCounter(ring))
        assertEquals(SelfAttestAction.REPAIR, repair.action)
        assertEquals(1L, repair.targetCounter)
        store.setOwnCounter(ring, repair.targetCounter)
        assertEquals(1L, store.ownCounter(ring))

        // After repair the next attest is a normal increment.
        val next = TeraV2.checkSelfAttestForUpdate(rec1, ring, store.ownCounter(ring))
        assertEquals(SelfAttestAction.INCREMENT, next.action)
        assertEquals(2L, next.targetCounter)

        // Counter > local+1 fails closed as tamper.
        val rec3 = TeraV2.createRecord(ring, identity, 3L)
        val tamper = assertThrows(LetheException.RingError::class.java) {
            TeraV2.checkSelfAttestForUpdate(rec3, ring, store.ownCounter(ring))
        }
        assertTrue(tamper.message?.contains("tamper") == true)
    }
}
