package com.projectlethe.app.core

import org.json.JSONObject
import java.nio.charset.StandardCharsets

/**
 * Phase 8: Policy-Constrained Ciphertext Packaging (PCCP).
 *
 * Envelope canonical preimage (compact, sorted keys, ASCII-escaped):
 *   {"filename":..,"integrity_hash":..,"policy":{..},"sender_pub":"<hex>",}
 * Signature is "ed25519:" + hex(Ed25519(sender_sk, canon)).
 *
 * LETHE v1 caveats that the UI/docs must not hide: enforcement assumes a
 * cooperating viewer runtime; the reference envelope is signed under the
 * sender's generic identity key (not a key handed over by the handshake);
 * and v1 places the ciphertext hash in the signed envelope without binding the
 * handshake peer inside the canonical bytes. The Android integration pins
 * sender_pub to the handshake peer and checks integrity_hash against the
 * manifest before opening (see docs/SECURITY.md).
 */
data class Policy(
    val maxViews: Int = 1,
    val expiresAt: Long? = null,
    val recipient: String = "*",
    val destruction: String = "cryptographic_erasure",
    val note: String = ""
) {
    fun asMap(): Map<String, Any?> = linkedMapOf(
        "max_views" to maxViews,
        "expires_at" to expiresAt,
        "recipient" to recipient,
        "destruction" to destruction,
        "note" to note
    )

    companion object {
        fun fromMap(map: Map<String, Any?>): Policy {
            fun int(key: String): Int {
                val n = map[key] as? Number ?: throw LetheException.PolicyError("policy.$key must be a number")
                val d = n.toDouble()
                if (!d.isFinite() || d != Math.floor(d) || d < Int.MIN_VALUE || d > Int.MAX_VALUE) {
                    throw LetheException.PolicyError("policy.$key must be an integer")
                }
                return n.toInt()
            }
            val expiresRaw = map["expires_at"]
            val expires = when (expiresRaw) {
                null -> null
                is Number -> {
                    val d = expiresRaw.toDouble()
                    if (!d.isFinite() || d != Math.floor(d)) {
                        throw LetheException.PolicyError("policy.expires_at must be an integer or null")
                    }
                    expiresRaw.toLong()
                }
                else -> throw LetheException.PolicyError("policy.expires_at must be an integer or null")
            }
            return Policy(
                maxViews = int("max_views"),
                expiresAt = expires,
                recipient = map["recipient"] as? String
                    ?: throw LetheException.PolicyError("policy.recipient must be a string"),
                destruction = map["destruction"] as? String
                    ?: throw LetheException.PolicyError("policy.destruction must be a string"),
                note = map["note"] as? String
                    ?: throw LetheException.PolicyError("policy.note must be a string")
            )
        }
    }
}

class SignedEnvelope(
    val filename: String,
    val policy: Policy,
    val senderPub: ByteArray,
    val integrityHash: String?,
    val signature: String?
) {
    init {
        if (senderPub.size != Crypto.ED25519_KEY_BYTES) {
            throw LetheException.PolicyError("sender_pub must be 32 bytes")
        }
    }

    fun canonMap(): Map<String, Any?> = linkedMapOf(
        "filename" to filename,
        "policy" to policy.asMap(),
        "sender_pub" to senderPub.toHex(),
        "integrity_hash" to integrityHash
    )

    /** Compact, sorted-key JSON matching Python's json.dumps(..., sort_keys=True, separators=(",", ":")). */
    fun canon(): ByteArray =
        PythonJson.encode(canonMap(), sortKeys = true, compact = true).toByteArray(StandardCharsets.UTF_8)

    fun toDictMap(): Map<String, Any?> = linkedMapOf(
        "filename" to filename,
        "policy" to policy.asMap(),
        "sender_pub" to senderPub.toHex(),
        "integrity_hash" to integrityHash,
        "signature" to signature
    )

    fun toJson(): String = PythonJson.encode(toDictMap(), sortKeys = false, compact = true)

    fun toPrettyJson(): String = JSONObject(toJson()).toString(2)

    fun verifySignature(): Boolean {
        val sig = signature ?: return false
        val hash = integrityHash ?: return false
        if (hash.isEmpty() || !sig.startsWith(SIG_PREFIX)) return false
        return try {
            val raw = sig.substring(SIG_PREFIX.length).hexToBytes()
            if (raw.size != Crypto.ED25519_SIG_BYTES) return false
            Crypto.ed25519Verify(senderPub, canon(), raw)
        } catch (_: Exception) {
            false
        }
    }

    fun checkIntegrity(ciphertext: ByteArray): Boolean =
        checkIntegrityHash(ciphertext.sha256Hex())

    /** Compare the signed "sha256:<hex>" with a manifest hex string. */
    fun checkIntegrityHash(manifestHex: String): Boolean {
        val hash = integrityHash ?: return false
        if (!hash.startsWith(INTEGRITY_PREFIX)) return false
        val expected = hash.substring(INTEGRITY_PREFIX.length)
        return expected.length == 64 && expected.equals(manifestHex.trim(), ignoreCase = true)
    }

    companion object {
        const val INTEGRITY_PREFIX = "sha256:"
        const val SIG_PREFIX = "ed25519:"

        fun sealPackage(
            filename: String,
            policy: Policy,
            ciphertext: ByteArray,
            sender: Ed25519Signer
        ): SignedEnvelope = sealEnvelope(
            filename = filename,
            policy = policy,
            integrityHash = INTEGRITY_PREFIX + ciphertext.sha256Hex(),
            sender = sender
        )

        /** Seal a package from an already-computed ciphertext manifest. */
        fun sealFromManifest(
            filename: String,
            policy: Policy,
            manifestHex: String,
            sender: Ed25519Signer
        ): SignedEnvelope {
            if (manifestHex.length != 64) {
                throw LetheException.PolicyError("ciphertext manifest must be 64 hex characters")
            }
            return sealEnvelope(
                filename = filename,
                policy = policy,
                integrityHash = INTEGRITY_PREFIX + manifestHex.lowercase(),
                sender = sender
            )
        }

        fun sealEnvelope(
            filename: String,
            policy: Policy,
            integrityHash: String,
            sender: Ed25519Signer
        ): SignedEnvelope {
            val unsigned = SignedEnvelope(
                filename = filename,
                policy = policy,
                senderPub = sender.publicKey,
                integrityHash = integrityHash,
                signature = null
            )
            val sig = try {
                sender.sign(unsigned.canon())
            } catch (e: Exception) {
                throw LetheException.PolicyError("envelope signing failed: ${e.message}")
            }
            if (sig.size != Crypto.ED25519_SIG_BYTES) {
                throw LetheException.PolicyError("envelope signature has the wrong length")
            }
            return SignedEnvelope(
                filename = filename,
                policy = policy,
                senderPub = sender.publicKey,
                integrityHash = integrityHash,
                signature = SIG_PREFIX + sig.toHex()
            )
        }

        fun fromJson(json: String): SignedEnvelope {
            try {
                val obj = JSONObject(json)
                val filename = obj.getString("filename")
                val policyObj = obj.getJSONObject("policy")
                val policy = Policy.fromMap(policyObj.toPlainMap())
                val senderHex = obj.getString("sender_pub")
                val senderPub = senderHex.hexToBytes()
                val integrityHash = if (obj.isNull("integrity_hash")) null else obj.getString("integrity_hash")
                val signature = if (obj.isNull("signature")) null else obj.getString("signature")
                return SignedEnvelope(filename, policy, senderPub, integrityHash, signature)
            } catch (e: LetheException.PolicyError) {
                throw e
            } catch (e: Exception) {
                throw LetheException.PolicyError("envelope unreadable: ${e.message}")
            }
        }
    }
}

/**
 * Phase 8 gatekeeper. Every access is re-verified; policy edits invalidate the
 * signature before expiry / recipient / view checks run.
 */
fun enforcePolicy(env: SignedEnvelope, viewerId: String, now: Long): Unit {
    if (!env.verifySignature()) {
        throw LetheException.PolicyError("envelope signature invalid -- policy tampered")
    }
    val p = env.policy
    if (p.expiresAt != null && now > p.expiresAt) {
        throw LetheException.PolicyError("policy expired -- access denied by timestamp")
    }
    if (p.recipient != "*" && p.recipient != viewerId) {
        throw LetheException.PolicyError("recipient '$viewerId' not authorised -- access denied")
    }
    if (p.maxViews < 1) {
        throw LetheException.PolicyError("view limit exhausted -- access denied")
    }
}

