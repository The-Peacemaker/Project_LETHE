package com.projectlethe.app

import android.content.Context
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.data.BiometricGate
import com.projectlethe.app.data.HardwarePolicy
import com.projectlethe.app.data.IdentityStore
import com.projectlethe.app.data.KeyMode
import com.projectlethe.app.data.KeystoreCrypto
import com.projectlethe.app.data.KeystoreEd25519
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumentation coverage for the debug/POC hardware policy, StrongBox-first
 * Keystore Ed25519 generation, IdentityStore security-level recording, and
 * BiometricGate availability handling. No real biometric prompt is required:
 * debug builds have LETHE_BIOMETRIC_REQUIRED = false and the emulator usually
 * has no enrolled biometric.
 */
@RunWith(AndroidJUnit4::class)
class HardwarePolicyInstrumentationTest {
    private val context: Context get() = ApplicationProvider.getApplicationContext()
    private val knownLevels = setOf("tee", "strongbox", "software", "secure-hardware", "unknown")

    @Test
    fun debugBuildConfigPolicyIsPocNotHardwareRequired() {
        assertTrue(BuildConfig.LETHE_FACTORY_MODE)
        assertFalse(BuildConfig.LETHE_REQUIRE_HARDWARE_BACKED)
        assertFalse(BuildConfig.LETHE_BIOMETRIC_REQUIRED)
        assertEquals(64, BuildConfig.LETHE_ISSUER_PUBLIC_KEY_HEX.length)
    }

    @Test
    fun identityStoreDebugNormalPathRecordsSecurityLevel() {
        val store = IdentityStore(context)
        // Force a fresh identity through the debug path; reset is the only
        // supported rotation and restores a usable identity immediately.
        val identity = store.reset()
        assertEquals(32, identity.publicKey.size)
        assertTrue("debug identity creation must record a KeyInfo security level", identity.securityLevel.isNotBlank())

        val prefs = context.getSharedPreferences("lethe_identity", Context.MODE_PRIVATE)
        assertEquals(
            "persisted security_level must match the identity's recorded level",
            identity.securityLevel,
            prefs.getString("security_level", null)
        )

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && KeystoreEd25519.probe()) {
            assertEquals(
                "debug emulator/device with working Ed25519 probe should use Keystore mode",
                KeyMode.KEYSTORE_ED25519,
                identity.keyMode
            )
        }
        // hardwareBackedSigning is true ONLY for TEE/StrongBox Keystore Ed25519.
        val expectedHardware = identity.keyMode == KeyMode.KEYSTORE_ED25519 &&
            HardwarePolicy.isHardwareSecurityLevel(identity.securityLevel)
        assertEquals(expectedHardware, identity.hardwareBackedSigning)
        if (identity.securityLevel == "software" || identity.securityLevel == "unknown") {
            assertFalse("software/unknown Keystore keys must not be labelled hardware-backed", identity.hardwareBackedSigning)
        }

        val message = "hardware-policy-instrumentation".toByteArray()
        val signature = identity.sign(message)
        assertTrue(Crypto.ed25519Verify(identity.publicKey, message, signature))
    }

    @Test
    fun keystoreEd25519StrongBoxFirstGenerationReportsLevel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val alias = "lethe.test.hwpolicy.${System.nanoTime()}"
        KeystoreCrypto.deleteKey(alias)
        try {
            val pair = KeystoreEd25519.generate(alias)
            val raw = KeystoreEd25519.rawPublicKey(pair.public.encoded)
                ?: throw AssertionError("expected 32-byte Ed25519 raw key")
            val message = "strongbox-first".toByteArray()
            val signature = KeystoreEd25519.sign(pair.private, message)
            assertTrue(Crypto.ed25519Verify(raw, message, signature))
            val level = KeystoreCrypto.securityLevelOf(pair.private)
            assertTrue("unexpected KeyInfo security level '$level'", level in knownLevels)
            assertTrue(HardwarePolicy.isHardwareSecurityLevel(level) == (level == "tee" || level == "strongbox"))
        } finally {
            KeystoreCrypto.deleteKey(alias)
        }
    }

    @Test
    fun biometricGateAvailabilityHandlingDoesNotCrashWithoutEnrollment() {
        // Debug policy short-circuits; release requires a real prompt.
        assertFalse("debug build must not require biometrics", BiometricGate.isRequired())

        val authenticators = BiometricGate.allowedAuthenticators(context)
        assertTrue("at least one authenticator bit must be selected", authenticators != 0)

        val availability = BiometricGate.availability(context)
        val canAuth = BiometricGate.canAuthenticate(context)
        assertEquals(availability == 0, canAuth) // BiometricManager.BIOMETRIC_SUCCESS == 0

        // On a CI emulator with no enrolled biometric/device credential this is
        // expected to be unavailable; either way the check must not crash and
        // must fail closed (canAuthenticate=false when availability!=SUCCESS).
        if (availability != 0) {
            assertFalse("unavailable authenticators must fail closed", canAuth)
        }
    }
}
