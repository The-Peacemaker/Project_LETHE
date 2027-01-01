package com.projectlethe.app.data

import com.projectlethe.app.BuildConfig
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.hexToBytes

/**
 * Factory issuer split (PROTOCOL_V2.md §1.1).
 *
 * The 32-byte issuer public key is pinned via BuildConfig in every build.
 * Only factory builds (`LETHE_FACTORY_MODE = true`, debug) additionally carry
 * the documented, non-production test issuer seed so one test phone can
 * provision rings for the other. Release builds are verifier-only: no issuer
 * private key is compiled in, and rings must be imported from a
 * factory-provisioned 128-byte ring image.
 *
 * Object name kept as `PocIssuer` for source compatibility with existing code.
 */
object PocIssuer {
    /** Pinned 32-byte issuer public key hex (all builds). */
    const val PUBLIC_KEY_HEX: String = BuildConfig.LETHE_ISSUER_PUBLIC_KEY_HEX

    /** Factory provisioning is enabled only when the build flag is set and a seed is present. */
    val factoryMode: Boolean
        get() = BuildConfig.LETHE_FACTORY_MODE && BuildConfig.LETHE_FACTORY_SEED_HEX.isNotEmpty()

    /**
     * Factory issuer private seed. Throws in verifier-only builds — release
     * APKs must never contain an issuer private key.
     */
    val privateSeed: ByteArray
        get() {
            if (!factoryMode) {
                throw LetheException.RingError(
                    "Factory issuer private key is not available in verifier-only builds. Import a factory-provisioned 128-byte ring image instead."
                )
            }
            return try {
                BuildConfig.LETHE_FACTORY_SEED_HEX.hexToBytes().also {
                    if (it.size != 32) {
                        throw LetheException.RingError("Factory issuer seed must be 32 bytes")
                    }
                }
            } catch (e: LetheException.RingError) {
                throw e
            } catch (e: Exception) {
                throw LetheException.RingError("Factory issuer seed is malformed: ${e.message}", e)
            }
        }

    val publicKey: ByteArray
        get() = try {
            PUBLIC_KEY_HEX.hexToBytes()
        } catch (e: Exception) {
            throw LetheException.RingError("Pinned issuer public key is malformed: ${e.message}", e)
        }

    /**
     * Provision a ring for [devicePublicKey]. Factory builds only; verifier
     * builds throw [LetheException.RingError].
     */
    fun provisionRing(
        devicePublicKey: ByteArray,
        recoveryCode: String,
        ownerId: ByteArray? = null
    ): Ring {
        if (!factoryMode) {
            throw LetheException.RingError(
                "Ring provisioning is disabled in verifier-only builds (no factory issuer key). Import a factory-provisioned 128-byte ring image instead."
            )
        }
        val seed = privateSeed
        return try {
            if (ownerId == null) {
                Ring.provision(devicePublicKey, recoveryCode, seed)
            } else {
                Ring.provision(devicePublicKey, recoveryCode, seed, ownerId)
            }
        } finally {
            seed.fill(0)
        }
    }

    /**
     * Sanity check used by tests and startup diagnostics.
     * Factory mode: the loaded seed must derive the pinned public key.
     * Verifier mode: the pinned public key must decode to exactly 32 bytes.
     */
    fun selfCheck(): Boolean {
        return if (factoryMode) {
            try {
                val seed = privateSeed
                val derived = Crypto.ed25519PublicFromSeed(seed)
                derived.contentEquals(publicKey)
            } catch (_: Exception) {
                false
            }
        } else {
            try {
                publicKey.size == 32
            } catch (_: Exception) {
                false
            }
        }
    }
}
