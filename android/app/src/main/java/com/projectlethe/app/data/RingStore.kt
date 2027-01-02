package com.projectlethe.app.data

import android.content.Context
import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.toHex
import java.util.Base64

/**
 * Persists this device's issuer-attested 128-byte ring image.
 *
 * A ring is bound to one device public key. In factory builds (debug) a
 * missing ring is auto-provisioned by the factory issuer. In verifier-only
 * builds (release) provisioning is disabled: the user must import a
 * factory-provisioned ring image (256 hex chars or base64 of the 128-byte
 * ring), which is validated against the pinned issuer public key and this
 * device's public key before being persisted.
 */
class RingStore(
    context: Context,
    private val log: (String, String) -> Unit = { _, _ -> },
    /**
     * Optional revocation predicate (D-REVOKE). Returns true when the ring's
     * device key is revoked by the current signed revocation list; may throw
     * on corrupt/unavailable revocation state (callers fail closed).
     */
    private val revocationCheck: (Ring) -> Boolean = { false }
) {
    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    @Synchronized
    fun getOrCreate(identity: DeviceIdentity): Ring {
        if (prefs.contains(KEY_RING)) {
            loadValid(identity)?.let { ring ->
                if (revocationCheck(ring)) {
                    log("WARN", "Stored ring is revoked by the current signed revocation list; refusing to load it.")
                    throw LetheException.RingError(
                        "This device ring is revoked by the signed revocation list. Import a replacement ring provisioned by the offline authority (issuer recover) and the signed revocation list."
                    )
                }
                return ring
            }
            log("WARN", "Stored ring failed issuer/device-key verification; refusing to replace it automatically.")
            throw LetheException.RingError(
                "The stored ring is invalid or no longer matches this device key. It was not replaced automatically. Choose 'Provision new ring for this identity' to replace it explicitly, or import a valid factory-provisioned ring image."
            )
        }
        if (!PocIssuer.factoryMode) {
            throw LetheException.RingError(
                "No ring provisioned for this identity. Factory provisioning is disabled in verifier builds: import a factory-provisioned 128-byte ring image."
            )
        }
        return provisionFresh(identity, reason = "first launch")
    }

    @Synchronized
    fun reset(identity: DeviceIdentity): Ring {
        if (!PocIssuer.factoryMode) {
            throw LetheException.RingError(
                "Ring provisioning is disabled in verifier builds: import a factory-provisioned 128-byte ring image."
            )
        }
        return provisionFresh(identity, reason = "manual ring reset")
    }

    /**
     * Import a factory-provisioned ring image from 256 hex characters or
     * base64 (whitespace trimmed). The image must unpack as a ring, verify
     * under the pinned issuer public key, and match [identity]'s device key.
     * On success the ring is persisted for this identity and returned.
     */
    @Synchronized
    fun importRing(identity: DeviceIdentity, text: String): Ring {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) {
            throw LetheException.RingError("Ring image is empty. Paste 256 hex characters or base64 of the 128-byte ring.")
        }
        val raw = try {
            if (isHex(trimmed) && trimmed.length == Ring.PACKED_BYTES * 2) {
                trimmed.hexToBytes()
            } else {
                Base64.getDecoder().decode(trimmed)
            }
        } catch (e: Exception) {
            throw LetheException.RingError(
                "Ring image is neither 256 hex characters nor valid base64.",
                e
            )
        }
        val ring = try {
            Ring.unpack(raw)
        } catch (e: LetheException.RingError) {
            throw e
        } catch (e: Exception) {
            throw LetheException.RingError("Ring image is malformed: ${e.message}", e)
        }
        if (!ring.verify(PocIssuer.publicKey)) {
            throw LetheException.RingError("Ring issuer seal is invalid: not issued by the pinned LETHE issuer.")
        }
        if (!ring.devicePub.contentEquals(identity.publicKey)) {
            throw LetheException.RingError("Ring is bound to a different device key and cannot be imported for this identity.")
        }
        if (revocationCheck(ring)) {
            log("WARN", "Rejected import of a revoked ring image.")
            throw LetheException.RingError(
                "Ring import rejected: this ring is revoked by the current signed revocation list. Import a replacement ring provisioned by the offline authority."
            )
        }
        val committed = prefs.edit()
            .putString(KEY_RING, ring.pack().toHex())
            .putLong(KEY_CREATED, System.currentTimeMillis() / 1000L)
            .commit()
        if (!committed) {
            throw LetheException.RingError("Could not persist the imported ring")
        }
        log("INFO", "Ring imported: 128 B image verified under pinned issuer, owner ${ring.ownerId.toHex().take(16)}…")
        return ring
    }

    /**
     * Remove the stored ring image (used when rotating identity). The ring is
     * bound to the old device key anyway; clearing guarantees a verifier build
     * starts from the explicit import flow instead of a stale record.
     */
    @Synchronized
    fun clear() {
        if (!prefs.edit().remove(KEY_RING).remove(KEY_CREATED).commit()) {
            throw LetheException.StorageError("Could not clear the stored ring image")
        }
    }

    /** True iff a stored ring is present and passes local issuer/format validation. */
    @Synchronized
    fun hasRing(): Boolean {
        val hex = prefs.getString(KEY_RING, null) ?: return false
        return try {
            val ring = Ring.unpack(hex.hexToBytes())
            ring.verify(PocIssuer.publicKey)
        } catch (_: Exception) {
            false
        }
    }

    private fun loadValid(identity: DeviceIdentity): Ring? {
        val hex = prefs.getString(KEY_RING, null) ?: return null
        return try {
            val ring = Ring.unpack(hex.hexToBytes())
            if (!ring.verify(PocIssuer.publicKey)) return null
            if (!ring.devicePub.contentEquals(identity.publicKey)) return null
            ring
        } catch (_: Exception) {
            null
        }
    }

    private fun provisionFresh(identity: DeviceIdentity, reason: String): Ring {
        val recoveryCode = "lethe-poc-recovery-" + Crypto.randomBytes(8).joinToString("") { "%02x".format(it) }
        val ring = try {
            PocIssuer.provisionRing(identity.publicKey, recoveryCode)
        } catch (e: LetheException.RingError) {
            throw e
        } catch (e: Exception) {
            throw LetheException.RingError("ring provisioning failed: ${e.message}", e)
        }
        if (revocationCheck(ring)) {
            throw LetheException.RingError(
                "Ring provisioning rejected: the newly provisioned ring is revoked by the current signed revocation list."
            )
        }
        val committed = prefs.edit()
            .putString(KEY_RING, ring.pack().toHex())
            .putLong(KEY_CREATED, System.currentTimeMillis() / 1000L)
            .commit()
        if (!committed) {
            throw LetheException.RingError("could not persist the newly provisioned ring")
        }
        log("INFO", "Ring provisioned ($reason): 128 B of 504, issuer seal verified, owner ${ring.ownerId.toHex().take(16)}…")
        return ring
    }

    private fun isHex(text: String): Boolean = text.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    companion object {
        private const val PREFS = "lethe_ring"
        private const val KEY_RING = "ring_hex"
        private const val KEY_CREATED = "created_at"
    }
}
