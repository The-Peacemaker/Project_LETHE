package com.projectlethe.app

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.IssuerV2
import com.projectlethe.app.core.v2.V2
import com.projectlethe.app.data.AotbcCollector
import com.projectlethe.app.data.PocIssuer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets

/**
 * JVM tests for the data layer's pure pieces: BuildConfig-backed issuer
 * identity, factory ring provisioning, and the AOTBC variance helper.
 * Android-runtime stores (RingStore/TeraStore/CoRDeStore/NfcRing) are covered
 * by V2DataInstrumentationTest.
 */
class DataV2Test {
    private fun identity(label: String): SoftwareIdentity =
        SoftwareIdentity(label.toByteArray(StandardCharsets.UTF_8).let { bytes ->
            java.security.MessageDigest.getInstance("SHA-256").digest(bytes)
        })

    @Test
    fun buildConfigFieldsAndPocIssuerSelfCheck() {
        assertEquals(2, BuildConfig.LETHE_PROTOCOL_VERSION)
        assertEquals(V2.PROTOCOL_VERSION, BuildConfig.LETHE_PROTOCOL_VERSION)
        assertEquals(IssuerV2.PINNED_PUBLIC_KEY_HEX, BuildConfig.LETHE_ISSUER_PUBLIC_KEY_HEX)
        assertEquals(IssuerV2.PINNED_PUBLIC_KEY_HEX, PocIssuer.PUBLIC_KEY_HEX)
        // Debug unit tests are factory-enabled.
        assertTrue(BuildConfig.LETHE_FACTORY_MODE)
        assertTrue(PocIssuer.factoryMode)
        assertTrue(PocIssuer.selfCheck())
        assertEquals(32, PocIssuer.publicKey.size)
        assertEquals(32, PocIssuer.privateSeed.size)
    }

    @Test
    fun pinnedPublicKeyMatchesSeedDerivedAndTestConstants() {
        val derived = Crypto.ed25519PublicFromSeed(PocIssuer.privateSeed)
        assertArrayEquals(derived, PocIssuer.publicKey)
        assertEquals(
            "95543b1eac77561e58ce8a29290769bcc94342589cdc50acd7de7d733e8dd416",
            PocIssuer.publicKey.toHex()
        )
        assertTrue(derived.contentEquals(IssuerV2.testIssuerSeed.let { Crypto.ed25519PublicFromSeed(it) }))
        assertEquals(
            "5e1f6b2a9c4d8e7f0a3b1c2d4e5f60718293a4b5c6d7e8f90123456789abcdef",
            PocIssuer.privateSeed.toHex()
        )
    }

    @Test
    fun provisionRingVerifiesUnderPinnedIssuerPublicKey() {
        val id = identity("data-v2-device")
        val ring = PocIssuer.provisionRing(id.publicKey, "recovery-data-v2")
        assertArrayEquals(id.publicKey, ring.devicePub)
        assertTrue(ring.verify(PocIssuer.publicKey))
        assertTrue(ring.verify(IssuerV2.publicKey))
        assertEquals(128, ring.pack().size)

        val wrongIssuer = Crypto.ed25519PublicFromSeed(Crypto.randomBytes(32))
        assertFalse(ring.verify(wrongIssuer))

        val ownerId = ByteArray(16) { (it + 1).toByte() }
        val withOwner = PocIssuer.provisionRing(id.publicKey, "recovery-data-v2", ownerId)
        assertArrayEquals(ownerId, withOwner.ownerId)
        assertTrue(withOwner.verify(PocIssuer.publicKey))
    }

    @Test
    fun malformedAndForeignRingsAreRejected() {
        val id = identity("data-v2-device")
        val ring = PocIssuer.provisionRing(id.publicKey, "recovery-data-v2")
        val packed = ring.pack()

        // Tampered signature byte must fail issuer verification.
        val tampered = packed.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0x01).toByte()
        val tamperedRing = Ring.unpack(tampered)
        assertFalse(tamperedRing.verify(PocIssuer.publicKey))

        // Truncated blob cannot unpack.
        assertThrows(LetheException.RingError::class.java) { Ring.unpack(packed.copyOf(127)) }
        // Oversized blob beyond NTAG215 capacity cannot unpack.
        assertThrows(LetheException.RingError::class.java) { Ring.unpack(ByteArray(505)) }

        // Ring provisioned by a random (non-pinned) issuer must fail verification.
        val foreignSeed = Crypto.randomBytes(32)
        val foreign = Ring.provision(id.publicKey, "recovery-foreign", foreignSeed)
        assertFalse(foreign.verify(PocIssuer.publicKey))
        assertTrue(foreign.verify(Crypto.ed25519PublicFromSeed(foreignSeed)))

        // A ring for a different device key must not match this identity.
        val other = identity("data-v2-other")
        val otherRing = PocIssuer.provisionRing(other.publicKey, "recovery-other")
        assertTrue(otherRing.verify(PocIssuer.publicKey))
        assertFalse(otherRing.devicePub.contentEquals(id.publicKey))
    }

    @Test
    fun varianceMagnitudeIsConservativeForSmallOrInvalidSamples() {
        assertEquals(1.0, AotbcCollector.varianceMagnitude(emptyList()), 0.0)
        assertEquals(1.0, AotbcCollector.varianceMagnitude(listOf(9.81)), 0.0)
        assertEquals(1.0, AotbcCollector.varianceMagnitude(listOf(9.81, 9.82)), 0.0)
        assertEquals(1.0, AotbcCollector.varianceMagnitude(listOf(Double.NaN, 1.0, 2.0)), 0.0)
        assertEquals(
            1.0,
            AotbcCollector.varianceMagnitude(listOf(Double.POSITIVE_INFINITY, 1.0, 2.0)),
            0.0
        )
    }

    @Test
    fun varianceMagnitudeComputesPopulationVariance() {
        // Constant samples => zero variance (still motionless).
        assertEquals(0.0, AotbcCollector.varianceMagnitude(listOf(9.81, 9.81, 9.81)), 1e-12)
        // [0, 2, 4]: mean 2, population variance (4 + 0 + 4) / 3 = 8/3.
        assertEquals(8.0 / 3.0, AotbcCollector.varianceMagnitude(listOf(0.0, 2.0, 4.0)), 1e-12)
        // [1, 1, 4]: mean 2, variance (1 + 1 + 4) / 3 = 2.
        assertEquals(2.0, AotbcCollector.varianceMagnitude(listOf(1.0, 1.0, 4.0)), 1e-12)
        // Larger set: [2,4,4,4,5,5,7,9] mean 5, variance 4 (population).
        assertEquals(
            4.0,
            AotbcCollector.varianceMagnitude(listOf(2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0)),
            1e-12
        )
    }

    @Test
    fun buildConfigPublicKeyDecodesToExactPinnedKey() {
        val bytes = PocIssuer.PUBLIC_KEY_HEX.hexToBytes()
        assertEquals(32, bytes.size)
        assertArrayEquals(bytes, IssuerV2.pinnedPublicKey)
        assertNotNull(IssuerV2.verifyRing(PocIssuer.provisionRing(identity("verify").publicKey, "r")))
    }
}
