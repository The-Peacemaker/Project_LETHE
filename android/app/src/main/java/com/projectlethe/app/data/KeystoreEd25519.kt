package com.projectlethe.app.data

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.projectlethe.app.core.Crypto
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * AndroidKeyStore Ed25519 support (API 33+ in AOSP; vendor support is probed).
 *
 * AOSP's Curve25519 path uses EC key generation with the curve name
 * "ed25519" and pure Ed25519 signing with DIGEST_NONE. We sign with the
 * Keystore private key and verify the raw 32-byte public key with BouncyCastle;
 * verification never goes through AndroidKeyStore.
 *
 * Key generation prefers StrongBox (`setIsStrongBoxBacked(true)`) when the
 * device exposes a StrongBox keystore, then transparently falls back to a
 * TEE/Keystore key if StrongBox cannot generate an Ed25519 key. Callers must
 * check the recorded [KeyInfo] security level ([ProbeResult.securityLevel])
 * before claiming hardware backing. No Keystore-level user-authentication flag
 * is set here; user presence is enforced app-level by [BiometricGate] so
 * existing signing flows remain usable until UI integration is complete.
 */
object KeystoreEd25519 {
    const val PROBE_ALIAS = "lethe.probe.ed25519.v1"

    private val SPKI_PREFIX = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    )

    /** Result of a generate/sign/raw-verify probe, including hardware backing. */
    data class ProbeResult(
        val works: Boolean,
        val securityLevel: String = HardwarePolicy.LEVEL_UNKNOWN,
        val strongBoxRequested: Boolean = false
    ) {
        val strongBoxUsed: Boolean
            get() = works && securityLevel == HardwarePolicy.LEVEL_STRONGBOX
        val hardwareBacked: Boolean
            get() = works && HardwarePolicy.isHardwareSecurityLevel(securityLevel)
    }

    fun rawPublicKey(encoded: ByteArray?): ByteArray? {
        if (encoded == null || encoded.size != SPKI_PREFIX.size + 32) return null
        if (!encoded.copyOfRange(0, SPKI_PREFIX.size).contentEquals(SPKI_PREFIX)) return null
        return encoded.copyOfRange(SPKI_PREFIX.size, encoded.size)
    }

    /**
     * Generate an AndroidKeyStore Ed25519 key pair, preferring StrongBox.
     * StrongBox is attempted first on API 28+; if the device has no StrongBox
     * or cannot generate Ed25519 there (StrongBoxUnavailableException or any
     * provider failure), the alias is cleared and generation is retried as a
     * regular Keystore/TEE key. The caller decides whether the resulting
     * security level is acceptable.
     */
    fun generate(alias: String): KeyPair = generate(alias, preferStrongBox = true)

    fun generate(alias: String, preferStrongBox: Boolean): KeyPair {
        check(Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            "AndroidKeyStore Ed25519 requires API 33+"
        }
        if (preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                return generateWith(alias, strongBox = true)
            } catch (_: Exception) {
                // StrongBox unavailable / unsupported for Ed25519 on this
                // device: remove any partial entry and retry without it.
                KeystoreCrypto.deleteKey(alias)
            }
        }
        return generateWith(alias, strongBox = false)
    }

    private fun generateWith(alias: String, strongBox: Boolean): KeyPair {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KeystoreCrypto.ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("ed25519"))
            .setDigests(KeyProperties.DIGEST_NONE)
        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        generator.initialize(builder.build())
        return generator.generateKeyPair()
    }

    fun sign(privateKey: PrivateKey, message: ByteArray): ByteArray {
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(privateKey)
        signer.update(message)
        return signer.sign()
    }

    /**
     * Throwaway probe: generate (StrongBox-first), sign a fixed message, verify
     * with the raw key via BouncyCastle, report the recorded KeyInfo security
     * level, delete the alias. A negative result is never treated as
     * hardware-backed support.
     */
    fun probeDetailed(): ProbeResult {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return ProbeResult(works = false)
        }
        return try {
            if (!KeystoreCrypto.deleteKey(PROBE_ALIAS)) return ProbeResult(works = false)
            val pair = generate(PROBE_ALIAS)
            val raw = rawPublicKey(pair.public.encoded) ?: return ProbeResult(works = false)
            val message = "lethe-keystore-probe".toByteArray(Charsets.UTF_8)
            val signature = sign(pair.private, message)
            val ok = signature.size == 64 && Crypto.ed25519Verify(raw, message, signature)
            val level = if (ok) KeystoreCrypto.securityLevelOf(pair.private) else HardwarePolicy.LEVEL_UNKNOWN
            ProbeResult(
                works = ok,
                securityLevel = level,
                strongBoxRequested = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
            )
        } catch (_: Exception) {
            ProbeResult(works = false)
        } finally {
            KeystoreCrypto.deleteKey(PROBE_ALIAS)
        }
    }

    /** Backward-compatible boolean probe (does not imply hardware backing). */
    fun probe(): Boolean = probeDetailed().works
}
