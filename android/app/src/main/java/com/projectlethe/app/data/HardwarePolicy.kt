package com.projectlethe.app.data

import com.projectlethe.app.BuildConfig

/**
 * Pure hardware-backed identity policy helpers (D-HW).
 *
 * The single source of truth for whether an identity may be labelled
 * hardware-backed is the AndroidKeyStore [KeyInfo] security level recorded on
 * the identity:
 *   - "tee"       -> hardware-backed (TEE)
 *   - "strongbox" -> hardware-backed (dedicated secure element)
 *   - "software", "secure-hardware" (pre-API 31 generic value), "unknown",
 *     "wrapped-software" -> NOT hardware-backed signing under this policy.
 *
 * Release builds set [BuildConfig.LETHE_REQUIRE_HARDWARE_BACKED] = true and
 * refuse to create or load a non-hardware identity. Debug/POC builds leave it
 * false so emulator runs may use a Keystore-software key or the explicitly
 * labelled wrapped-software fallback.
 */
object HardwarePolicy {
    const val LEVEL_TEE = "tee"
    const val LEVEL_STRONGBOX = "strongbox"
    const val LEVEL_SOFTWARE = "software"
    const val LEVEL_WRAPPED_SOFTWARE = "wrapped-software"
    const val LEVEL_UNKNOWN = "unknown"
    const val LEVEL_SECURE_HARDWARE = "secure-hardware"

    private val HARDWARE_LEVELS = setOf(LEVEL_TEE, LEVEL_STRONGBOX)

    /** True only for TEE or StrongBox reported KeyInfo security levels. */
    fun isHardwareSecurityLevel(securityLevel: String): Boolean =
        securityLevel in HARDWARE_LEVELS

    /** Hardware-backed signing requires a Keystore Ed25519 key at TEE/StrongBox. */
    fun isHardwareBackedSigning(keyMode: KeyMode?, securityLevel: String): Boolean =
        keyMode == KeyMode.KEYSTORE_ED25519 && isHardwareSecurityLevel(securityLevel)

    /** Whether the current build demands TEE/StrongBox keys and fails closed otherwise. */
    fun isHardwareRequired(): Boolean = BuildConfig.LETHE_REQUIRE_HARDWARE_BACKED

    /**
     * Whether an identity with [keyMode]/[securityLevel] satisfies the active
     * build policy. In debug (hardware not required) every mode is accepted;
     * in hardware-required builds only Keystore Ed25519 at TEE/StrongBox is.
     */
    fun acceptsIdentity(
        keyMode: KeyMode?,
        securityLevel: String,
        requireHardware: Boolean = isHardwareRequired()
    ): Boolean {
        if (!requireHardware) return true
        return keyMode == KeyMode.KEYSTORE_ED25519 && isHardwareSecurityLevel(securityLevel)
    }

    /** Wrapped-software fallback is a debug/POC-only affordance. */
    fun allowsWrappedSoftwareFallback(requireHardware: Boolean = isHardwareRequired()): Boolean =
        !requireHardware

    /** Actionable fail-closed message used by IdentityStore in hardware-required builds. */
    fun hardwareRequiredMessage(detail: String? = null): String {
        val base = "Hardware-backed identity required: AndroidKeyStore Ed25519 with TEE or StrongBox " +
            "is mandatory in this build (Android 13 / API 33+ device with hardware-backed Curve25519 support). " +
            "No wrapped-software fallback is allowed."
        return if (detail.isNullOrBlank()) base else "$base ($detail)"
    }
}
