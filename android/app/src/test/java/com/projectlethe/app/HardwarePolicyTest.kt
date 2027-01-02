package com.projectlethe.app

import com.projectlethe.app.data.DeviceIdentity
import com.projectlethe.app.data.HardwarePolicy
import com.projectlethe.app.data.KeyMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM tests for the debug BuildConfig policy invariants and the pure
 * hardware-backed signing policy (D-HW / D-BIO / D-TRUSTANCHOR).
 *
 * Release BuildConfig values (production issuer pin, hardware required,
 * biometric required, empty seed) are enforced by the Gradle release guard in
 * app/build.gradle.kts and verified by inspecting the generated release
 * BuildConfig/APK; JVM unit tests compile against the debug variant only.
 */
class HardwarePolicyTest {
    private val documentedTestIssuerPub =
        "95543b1eac77561e58ce8a29290769bcc94342589cdc50acd7de7d733e8dd416"
    private val documentedTestIssuerSeed =
        "5e1f6b2a9c4d8e7f0a3b1c2d4e5f60718293a4b5c6d7e8f90123456789abcdef"

    @Test
    fun debugBuildConfigPolicyInvariants() {
        // Debug is factory-enabled and keeps the documented non-production test key.
        assertTrue(BuildConfig.LETHE_FACTORY_MODE)
        assertEquals(documentedTestIssuerPub, BuildConfig.LETHE_ISSUER_PUBLIC_KEY_HEX)
        assertEquals(documentedTestIssuerSeed, BuildConfig.LETHE_FACTORY_SEED_HEX)
        assertEquals(32, BuildConfig.LETHE_ISSUER_PUBLIC_KEY_HEX.chunked(2).size)
        assertTrue(BuildConfig.LETHE_ISSUER_PUBLIC_KEY_HEX.matches(Regex("^[0-9a-f]{64}$")))

        // Debug/POC never claims hardware-required or biometric-required.
        assertFalse(BuildConfig.LETHE_REQUIRE_HARDWARE_BACKED)
        assertFalse(BuildConfig.LETHE_BIOMETRIC_REQUIRED)
        assertFalse(HardwarePolicy.isHardwareRequired())
        assertTrue(HardwarePolicy.allowsWrappedSoftwareFallback())
    }

    @Test
    fun hardwareSecurityLevelsAcceptOnlyTeeAndStrongBox() {
        assertTrue(HardwarePolicy.isHardwareSecurityLevel(HardwarePolicy.LEVEL_TEE))
        assertTrue(HardwarePolicy.isHardwareSecurityLevel(HardwarePolicy.LEVEL_STRONGBOX))
        assertFalse(HardwarePolicy.isHardwareSecurityLevel(HardwarePolicy.LEVEL_SOFTWARE))
        assertFalse(HardwarePolicy.isHardwareSecurityLevel(HardwarePolicy.LEVEL_UNKNOWN))
        assertFalse(HardwarePolicy.isHardwareSecurityLevel(HardwarePolicy.LEVEL_SECURE_HARDWARE))
        assertFalse(HardwarePolicy.isHardwareSecurityLevel(HardwarePolicy.LEVEL_WRAPPED_SOFTWARE))
        assertFalse(HardwarePolicy.isHardwareSecurityLevel(""))
    }

    @Test
    fun hardwareBackedSigningRequiresKeystoreEd25519AndTeeOrStrongBox() {
        assertTrue(HardwarePolicy.isHardwareBackedSigning(KeyMode.KEYSTORE_ED25519, "tee"))
        assertTrue(HardwarePolicy.isHardwareBackedSigning(KeyMode.KEYSTORE_ED25519, "strongbox"))
        assertFalse(HardwarePolicy.isHardwareBackedSigning(KeyMode.KEYSTORE_ED25519, "software"))
        assertFalse(HardwarePolicy.isHardwareBackedSigning(KeyMode.KEYSTORE_ED25519, "unknown"))
        assertFalse(HardwarePolicy.isHardwareBackedSigning(KeyMode.KEYSTORE_ED25519, "secure-hardware"))
        // Wrapped software is never hardware-backed, even if a level were spoofed.
        assertFalse(HardwarePolicy.isHardwareBackedSigning(KeyMode.WRAPPED_SOFTWARE, "tee"))
        assertFalse(HardwarePolicy.isHardwareBackedSigning(KeyMode.WRAPPED_SOFTWARE, "wrapped-software"))
        assertFalse(HardwarePolicy.isHardwareBackedSigning(null, "tee"))
    }

    @Test
    fun acceptsIdentityHonoursRequireHardwarePolicy() {
        // Debug/POC (requireHardware = false) accepts any recorded identity.
        assertTrue(HardwarePolicy.acceptsIdentity(KeyMode.KEYSTORE_ED25519, "software", requireHardware = false))
        assertTrue(HardwarePolicy.acceptsIdentity(KeyMode.WRAPPED_SOFTWARE, "wrapped-software", requireHardware = false))

        // Hardware-required (release) accepts only Keystore Ed25519 at TEE/StrongBox.
        assertTrue(HardwarePolicy.acceptsIdentity(KeyMode.KEYSTORE_ED25519, "tee", requireHardware = true))
        assertTrue(HardwarePolicy.acceptsIdentity(KeyMode.KEYSTORE_ED25519, "strongbox", requireHardware = true))
        assertFalse(HardwarePolicy.acceptsIdentity(KeyMode.KEYSTORE_ED25519, "software", requireHardware = true))
        assertFalse(HardwarePolicy.acceptsIdentity(KeyMode.KEYSTORE_ED25519, "unknown", requireHardware = true))
        assertFalse(HardwarePolicy.acceptsIdentity(KeyMode.WRAPPED_SOFTWARE, "wrapped-software", requireHardware = true))
        assertFalse(HardwarePolicy.acceptsIdentity(KeyMode.WRAPPED_SOFTWARE, "strongbox", requireHardware = true))
        assertFalse(HardwarePolicy.acceptsIdentity(null, "tee", requireHardware = true))
    }

    @Test
    fun wrappedSoftwareFallbackOnlyDebug() {
        assertTrue(HardwarePolicy.allowsWrappedSoftwareFallback(requireHardware = false))
        assertFalse(HardwarePolicy.allowsWrappedSoftwareFallback(requireHardware = true))
    }

    @Test
    fun deviceIdentityHardwareBackedSigningLabelIncludesStrongBox() {
        fun identity(mode: KeyMode, level: String) = DeviceIdentity(
            name = "test",
            uidHex = "00",
            keyMode = mode,
            securityLevel = level,
            createdAt = 1L,
            publicKey = ByteArray(32),
            signerFn = { it }
        )

        assertTrue(identity(KeyMode.KEYSTORE_ED25519, "tee").hardwareBackedSigning)
        assertTrue(identity(KeyMode.KEYSTORE_ED25519, "strongbox").hardwareBackedSigning)
        assertFalse(identity(KeyMode.KEYSTORE_ED25519, "software").hardwareBackedSigning)
        assertFalse(identity(KeyMode.KEYSTORE_ED25519, "unknown").hardwareBackedSigning)
        assertFalse(identity(KeyMode.WRAPPED_SOFTWARE, "wrapped-software").hardwareBackedSigning)
    }

    @Test
    fun hardwareRequiredMessageIsActionableAndMentionsNoFallback() {
        val message = HardwarePolicy.hardwareRequiredMessage("probe key software")
        assertTrue(message.contains("Hardware-backed identity required"))
        assertTrue(message.contains("TEE or StrongBox"))
        assertTrue(message.contains("No wrapped-software fallback"))
        assertTrue(message.contains("probe key software"))
    }
}
