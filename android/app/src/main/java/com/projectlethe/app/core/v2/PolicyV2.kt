package com.projectlethe.app.core.v2

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ed25519Signer
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.constantTimeEquals
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.sha256Hex
import com.projectlethe.app.core.toHex
import org.json.JSONArray
import org.json.JSONObject
import java.math.BigDecimal
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.util.Locale
import kotlin.math.floor

/**
 * PCCP v2 policy object (§5).
 *
 * `not_before` and `expires_at` are nullable Unix seconds and are always
 * serialized (as JSON `null` when unset) in the canonical policy set.
 * `recipient_pub` is the cryptographic recipient binding: 64 lowercase hex
 * characters of the Ed25519 device public key, or `"*"` for any holder of the
 * session key.
 */
data class PolicyV2(
    val maxViews: Int = 1,
    val notBefore: Long? = null,
    val expiresAt: Long? = null,
    val recipient: String = "*",
    val recipientPub: String = "*",
    val destruction: String = "cryptographic_erasure",
    val note: String = ""
) {
    init {
        if (recipientPub != "*" && !isLowerHex(recipientPub, 64)) {
            throw LetheException.PolicyError(
                "policy.recipient_pub must be 64 lowercase hex characters or \"*\""
            )
        }
    }

    fun asMap(): Map<String, Any?> = linkedMapOf(
        "max_views" to maxViews,
        "not_before" to notBefore,
        "expires_at" to expiresAt,
        "recipient" to recipient,
        "recipient_pub" to recipientPub,
        "destruction" to destruction,
        "note" to note
    )

    fun toJson(): String = CanonicalJsonV2.encode(asMap())

    companion object {
        private val REQUIRED = listOf(
            "max_views", "not_before", "expires_at", "recipient",
            "recipient_pub", "destruction", "note"
        )

        fun fromMap(map: Map<String, Any?>): PolicyV2 {
            for (key in REQUIRED) {
                if (!map.containsKey(key)) throw LetheException.PolicyError("policy missing field: $key")
            }
            val maxViews = strictInt(map["max_views"], "policy.max_views")
            val notBefore = strictNullableLong(map["not_before"], "policy.not_before")
            val expiresAt = strictNullableLong(map["expires_at"], "policy.expires_at")
            val recipient = map["recipient"] as? String
                ?: throw LetheException.PolicyError("policy.recipient must be a string")
            val recipientPub = map["recipient_pub"] as? String
                ?: throw LetheException.PolicyError("policy.recipient_pub must be a string")
            val destruction = map["destruction"] as? String
                ?: throw LetheException.PolicyError("policy.destruction must be a string")
            val note = map["note"] as? String
                ?: throw LetheException.PolicyError("policy.note must be a string")
            return PolicyV2(
                maxViews = maxViews,
                notBefore = notBefore,
                expiresAt = expiresAt,
                recipient = recipient,
                recipientPub = recipientPub,
                destruction = destruction,
                note = note
            )
        }

        private fun strictInt(value: Any?, name: String): Int {
            val longValue = strictLong(value, name)
            if (longValue < Int.MIN_VALUE || longValue > Int.MAX_VALUE) {
                throw LetheException.PolicyError("$name must be a 32-bit integer")
            }
            return longValue.toInt()
        }

        private fun strictNullableLong(value: Any?, name: String): Long? {
            if (value == null) return null
            return strictLong(value, name)
        }

        private fun strictLong(value: Any?, name: String): Long {
            if (value !is Number) {
                throw LetheException.PolicyError("$name must be an integer")
            }
            return when (value) {
                is Int, is Long, is Short, is Byte -> value.toLong()
                is BigInteger -> try {
                    V2.bigIntegerToLongExact(value)
                } catch (e: Exception) {
                    throw LetheException.PolicyError("$name must be an integer")
                }
                is BigDecimal -> try {
                    V2.bigDecimalToLongExact(value)
                } catch (e: Exception) {
                    throw LetheException.PolicyError("$name must be an integer")
                }
                else -> {
                    val d = value.toDouble()
                    if (!d.isFinite() || d != floor(d) ||
                        d < Long.MIN_VALUE.toDouble() || d > Long.MAX_VALUE.toDouble()
                    ) {
                        throw LetheException.PolicyError("$name must be an integer")
                    }
                    d.toLong()
                }
            }
        }
    }
}

/**
 * PCCP v2 envelope (§5). The unsigned map is canonical compact sorted JSON
 * and is signed with `ASCII("LETHE:PCCP:v2") || 0x00 || UTF8(canonicalJson)`;
 * the transport JSON adds the `signature` field.
 */
data class EnvelopeV2(
    val filename: String,
    val senderPub: ByteArray,
    val sessionId: ByteArray,
    val policyDigest: ByteArray,
    val integrityHash: String,
    val manifestMac: String,
    val ciphertextSize: Long,
    val chunkCount: Int,
    val policy: PolicyV2,
    val policies: List<PolicyV2> = emptyList(),
    val signature: String? = null,
    val version: Int = V2.PROTOCOL_VERSION,
    /**
     * Optional signed key-schedule tag. Absent (null) for legacy v2
     * envelopes, whose canonical bytes are therefore unchanged; present and
     * signed when the package uses the v3 ratchet ("fske_ratchet_v3").
     */
    val schedule: String? = null
) {
    init {
        if (version != V2.PROTOCOL_VERSION) {
            throw LetheException.PolicyError("unsupported envelope version: $version")
        }
        if (!V3.isSupportedSchedule(schedule)) {
            throw LetheException.PolicyError("unsupported envelope schedule: $schedule")
        }
        if (senderPub.size != V2.KEY_BYTES) {
            throw LetheException.PolicyError("sender_pub must be 32 bytes")
        }
        if (sessionId.size != V2.SESSION_ID_BYTES) {
            throw LetheException.PolicyError("session_id must be 16 bytes")
        }
        if (policyDigest.size != 32) {
            throw LetheException.PolicyError("policy_digest must be 32 bytes")
        }
        if (!INTEGRITY_RE.matches(integrityHash)) {
            throw LetheException.PolicyError("integrity_hash must be sha256:<64 lowercase hex>")
        }
        if (!isLowerHex(manifestMac, 64)) {
            throw LetheException.PolicyError("manifest_mac must be 64 lowercase hex characters")
        }
        if (ciphertextSize < 0) {
            throw LetheException.PolicyError("ciphertext_size must not be negative")
        }
        if (chunkCount < 0) {
            throw LetheException.PolicyError("chunk_count must not be negative")
        }
        if (chunkCount == 0 && ciphertextSize != 0L) {
            throw LetheException.PolicyError("chunk_count 0 requires ciphertext_size 0")
        }
        if (signature != null && !SIG_RE.matches(signature)) {
            throw LetheException.PolicyError("signature must be ed25519:<128 lowercase hex>")
        }
    }

    fun unsignedMap(): Map<String, Any?> {
        val out = linkedMapOf<String, Any?>(
            "version" to V2.PROTOCOL_VERSION,
            "filename" to filename,
            "sender_pub" to senderPub.toHex(),
            "session_id" to sessionId.toHex(),
            "policy_digest" to policyDigest.toHex(),
            "integrity_hash" to integrityHash,
            "manifest_mac" to manifestMac,
            "ciphertext_size" to ciphertextSize,
            "chunk_count" to chunkCount,
            "policy" to policy.asMap(),
            "policies" to policies.map { it.asMap() }
        )
        // Legacy v2 envelopes carry no schedule field at all, keeping their
        // canonical bytes/signatures byte-identical to the v2 vectors.
        if (schedule != null) out["schedule"] = schedule
        return out
    }

    fun canonSigned(): ByteArray = V2.concat(
        V2.PCCP_BYTES,
        byteArrayOf(0),
        V2.utf8(CanonicalJsonV2.encode(unsignedMap()))
    )

    fun toTransportMap(): Map<String, Any?> {
        val out = LinkedHashMap<String, Any?>()
        out.putAll(unsignedMap())
        out["signature"] = signature
        return out
    }

    fun toJson(): String = CanonicalJsonV2.encode(toTransportMap())

    fun verifySignature(): Boolean {
        val sig = signature ?: return false
        if (!SIG_RE.matches(sig)) return false
        if (senderPub.size != V2.KEY_BYTES) return false
        return try {
            val raw = sig.removePrefix(SIG_PREFIX).hexToBytes()
            raw.size == V2.SIGNATURE_BYTES && Crypto.ed25519Verify(senderPub, canonSigned(), raw)
        } catch (_: Exception) {
            false
        }
    }

    fun checkIntegrity(ciphertext: ByteArray): Boolean {
        return try {
            val expected = INTEGRITY_PREFIX + ciphertext.sha256Hex()
            constantTimeEquals(
                expected.toByteArray(StandardCharsets.US_ASCII),
                integrityHash.toByteArray(StandardCharsets.US_ASCII)
            )
        } catch (_: Exception) {
            false
        }
    }

    fun checkIntegrityHash(hex: String): Boolean {
        if (!isLowerHex(hex, 64)) return false
        return checkIntegrityHexValue(hex)
    }

    private fun checkIntegrityHexValue(hex: String): Boolean =
        constantTimeEquals(
            hex.toByteArray(StandardCharsets.US_ASCII),
            integrityHash.removePrefix(INTEGRITY_PREFIX).toByteArray(StandardCharsets.US_ASCII)
        )

    /**
     * Recompute the v2 manifest MAC (§4) and compare constant-time with the
     * signed envelope value. The supplied size/chunk count must match the
     * signed envelope fields.
     */
    fun checkManifestMac(
        manifestKeyHex: String,
        ciphertextSize: Long,
        chunkCount: Int,
        ciphertextDigest: ByteArray
    ): Boolean {
        if (!isLowerHex(manifestKeyHex, 64)) return false
        return try {
            checkManifestMac(manifestKeyHex.hexToBytes(), ciphertextSize, chunkCount, ciphertextDigest)
        } catch (_: Exception) {
            false
        }
    }

    fun checkManifestMac(
        manifestKey: ByteArray,
        ciphertextSize: Long,
        chunkCount: Int,
        ciphertextDigest: ByteArray
    ): Boolean {
        if (manifestKey.size != V2.KEY_BYTES) return false
        if (ciphertextDigest.size != 32) return false
        if (ciphertextSize != this.ciphertextSize || chunkCount != this.chunkCount) return false
        return try {
            val expected = if (schedule == V3.SCHEDULE_RATCHET) {
                TransferV3.manifestMac(
                    manifestKey = manifestKey,
                    sessionId = sessionId,
                    ciphertextSize = ciphertextSize,
                    chunkCount = chunkCount,
                    ciphertextDigest = ciphertextDigest
                ).toHex()
            } else {
                TransferV2.manifestMac(
                    manifestKey = manifestKey,
                    sessionId = sessionId,
                    ciphertextSize = ciphertextSize,
                    chunkCount = chunkCount,
                    ciphertextDigest = ciphertextDigest
                ).toHex()
            }
            constantTimeEquals(
                expected.toByteArray(StandardCharsets.US_ASCII),
                manifestMac.toByteArray(StandardCharsets.US_ASCII)
            )
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        const val INTEGRITY_PREFIX = "sha256:"
        const val SIG_PREFIX = "ed25519:"
        private val INTEGRITY_RE = Regex("^sha256:[0-9a-f]{64}$")
        private val SIG_RE = Regex("^ed25519:[0-9a-f]{128}$")
    }
}

/** PCCP v2 codec, signature/integrity/manifest checks and policy enforcement (§5). */
object PccpV2 {
    const val INTEGRITY_PREFIX = EnvelopeV2.INTEGRITY_PREFIX
    const val SIG_PREFIX = EnvelopeV2.SIG_PREFIX

    /**
     * `policyDigest32 = SHA256(ASCII("LETHE:v2:policy") ||
     * UTF8(CanonicalJson({"policy": policy, "policies": policies})))`.
     */
    fun policyDigest(policy: PolicyV2, policies: List<PolicyV2> = emptyList()): ByteArray {
        val policySet = linkedMapOf<String, Any?>(
            "policy" to policy.asMap(),
            "policies" to policies.map { it.asMap() }
        )
        val json = CanonicalJsonV2.encode(policySet)
        return V2.concat(V2.POLICY_BYTES, V2.utf8(json)).sha256()
    }

    fun policyDigestHex(policy: PolicyV2, policies: List<PolicyV2> = emptyList()): String =
        policyDigest(policy, policies).toHex()

    fun seal(
        filename: String,
        policy: PolicyV2,
        sender: Ed25519Signer,
        sessionId: ByteArray,
        ciphertextDigest: ByteArray,
        ciphertextSize: Long,
        chunkCount: Int,
        manifestMac: String,
        policies: List<PolicyV2> = emptyList(),
        schedule: String? = null
    ): EnvelopeV2 {
        if (!V3.isSupportedSchedule(schedule)) {
            throw LetheException.PolicyError("unsupported key schedule: $schedule")
        }
        if (sender.publicKey.size != V2.KEY_BYTES) {
            throw LetheException.PolicyError("sender public key must be 32 bytes")
        }
        if (sessionId.size != V2.SESSION_ID_BYTES) {
            throw LetheException.PolicyError("session_id must be 16 bytes")
        }
        if (ciphertextDigest.size != 32) {
            throw LetheException.PolicyError("ciphertext digest must be 32 bytes")
        }
        if (ciphertextSize < 0) throw LetheException.PolicyError("ciphertext_size must not be negative")
        if (chunkCount < 0) throw LetheException.PolicyError("chunk_count must not be negative")
        if (chunkCount == 0 && ciphertextSize != 0L) {
            throw LetheException.PolicyError("chunk_count 0 requires ciphertext_size 0")
        }
        if (!isLowerHex(manifestMac, 64)) {
            throw LetheException.PolicyError("manifest_mac must be 64 lowercase hex characters")
        }
        val digest = policyDigest(policy, policies)
        val unsigned = EnvelopeV2(
            filename = filename,
            senderPub = sender.publicKey.copyOf(),
            sessionId = sessionId.copyOf(),
            policyDigest = digest,
            integrityHash = INTEGRITY_PREFIX + ciphertextDigest.toHex(),
            manifestMac = manifestMac,
            ciphertextSize = ciphertextSize,
            chunkCount = chunkCount,
            policy = policy,
            policies = policies.toList(),
            signature = null,
            schedule = schedule
        )
        val signature = try {
            sender.sign(unsigned.canonSigned())
        } catch (e: Exception) {
            throw LetheException.PolicyError("envelope signing failed: ${e.message}")
        }
        if (signature.size != V2.SIGNATURE_BYTES) {
            throw LetheException.PolicyError("envelope signature has the wrong length")
        }
        return unsigned.copy(signature = SIG_PREFIX + signature.toHex())
    }

    fun seal(
        filename: String,
        policy: PolicyV2,
        policyList: List<PolicyV2>,
        sender: Ed25519Signer,
        sessionId: ByteArray,
        ciphertextDigest: ByteArray,
        ciphertextSize: Long,
        chunkCount: Int,
        manifestMac: String,
        schedule: String? = null
    ): EnvelopeV2 = seal(
        filename = filename,
        policy = policy,
        sender = sender,
        sessionId = sessionId,
        ciphertextDigest = ciphertextDigest,
        ciphertextSize = ciphertextSize,
        chunkCount = chunkCount,
        manifestMac = manifestMac,
        policies = policyList,
        schedule = schedule
    )

    fun fromJson(json: String): EnvelopeV2 {
        try {
            return fromJsonObject(JSONObject(json))
        } catch (e: LetheException.PolicyError) {
            throw e
        } catch (e: Exception) {
            throw LetheException.PolicyError("envelope unreadable: ${e.message}")
        }
    }

    private fun fromJsonObject(obj: JSONObject): EnvelopeV2 {
        val required = listOf(
            "version", "filename", "sender_pub", "session_id", "policy_digest",
            "integrity_hash", "manifest_mac", "ciphertext_size", "chunk_count",
            "policy", "policies", "signature"
        )
        for (key in required) {
            if (!obj.has(key)) throw LetheException.PolicyError("envelope missing field: $key")
        }
        val version = strictInt(obj.opt("version"), "version")
        if (version != V2.PROTOCOL_VERSION) {
            throw LetheException.PolicyError("unsupported envelope version: $version")
        }
        val filename = obj.opt("filename") as? String
            ?: throw LetheException.PolicyError("filename must be a string")
        val senderPub = parseHex(obj.opt("sender_pub"), 64, "sender_pub")
        val sessionId = parseHex(obj.opt("session_id"), 32, "session_id")
        val policyDigest = parseHex(obj.opt("policy_digest"), 64, "policy_digest")
        val integrityHash = obj.opt("integrity_hash") as? String
            ?: throw LetheException.PolicyError("integrity_hash must be a string")
        if (!Regex("^sha256:[0-9a-f]{64}$").matches(integrityHash)) {
            throw LetheException.PolicyError("integrity_hash malformed")
        }
        val manifestMac = obj.opt("manifest_mac") as? String
            ?: throw LetheException.PolicyError("manifest_mac must be a string")
        if (!isLowerHex(manifestMac, 64)) {
            throw LetheException.PolicyError("manifest_mac malformed")
        }
        val ciphertextSize = strictLong(obj.opt("ciphertext_size"), "ciphertext_size")
        if (ciphertextSize < 0) throw LetheException.PolicyError("ciphertext_size must not be negative")
        val chunkCount = strictInt(obj.opt("chunk_count"), "chunk_count")
        if (chunkCount < 0) throw LetheException.PolicyError("chunk_count must not be negative")

        val policyObj = obj.opt("policy") as? JSONObject
            ?: throw LetheException.PolicyError("policy must be a JSON object")
        val policy = PolicyV2.fromMap(jsonObjectToMap(policyObj))
        val policiesArray = obj.opt("policies") as? JSONArray
            ?: throw LetheException.PolicyError("policies must be a JSON array")
        val policies = ArrayList<PolicyV2>(policiesArray.length())
        for (i in 0 until policiesArray.length()) {
            val item = policiesArray.opt(i) as? JSONObject
                ?: throw LetheException.PolicyError("policies[$i] must be a JSON object")
            policies += PolicyV2.fromMap(jsonObjectToMap(item))
        }
        val signature = obj.opt("signature") as? String
            ?: throw LetheException.PolicyError("signature must be a string")
        if (!Regex("^ed25519:[0-9a-f]{128}$").matches(signature)) {
            throw LetheException.PolicyError("signature malformed")
        }
        val schedule: String? = if (obj.has("schedule")) {
            val raw = obj.opt("schedule")
            val parsed = raw as? String
                ?: throw LetheException.PolicyError("schedule must be a string when present")
            if (!V3.isSupportedSchedule(parsed) || parsed == null) {
                throw LetheException.PolicyError("unsupported envelope schedule: $parsed")
            }
            parsed
        } else {
            null
        }
        return EnvelopeV2(
            filename = filename,
            senderPub = senderPub,
            sessionId = sessionId,
            policyDigest = policyDigest,
            integrityHash = integrityHash,
            manifestMac = manifestMac,
            ciphertextSize = ciphertextSize,
            chunkCount = chunkCount,
            policy = policy,
            policies = policies,
            signature = signature,
            version = version,
            schedule = schedule
        )
    }

    fun verifySignature(env: EnvelopeV2): Boolean = env.verifySignature()

    fun checkIntegrity(env: EnvelopeV2, ciphertext: ByteArray): Boolean = env.checkIntegrity(ciphertext)

    fun checkManifestMac(
        env: EnvelopeV2,
        manifestKeyHex: String,
        ciphertextSize: Long,
        chunkCount: Int,
        ciphertextDigest: ByteArray
    ): Boolean = env.checkManifestMac(manifestKeyHex, ciphertextSize, chunkCount, ciphertextDigest)

    fun checkManifestMac(
        env: EnvelopeV2,
        manifestKey: ByteArray,
        ciphertextSize: Long,
        chunkCount: Int,
        ciphertextDigest: ByteArray
    ): Boolean = env.checkManifestMac(manifestKey, ciphertextSize, chunkCount, ciphertextDigest)

    /**
     * Select the first matching policy: primary `policy` first, then
     * `policies` in order. A concrete `recipient_pub` must equal the viewer
     * device public key hex; `"*"` requires the label to match or be `"*"`.
     */
    fun selectPolicy(env: EnvelopeV2, viewerLabel: String, viewerPub: ByteArray?): PolicyV2? =
        selectPolicy(env, viewerLabel, viewerPub?.toHex())

    fun selectPolicy(env: EnvelopeV2, viewerLabel: String, viewerPubHex: String?): PolicyV2? {
        val pubHex = if (viewerPubHex == null) null else normalizeHex64(viewerPubHex, "viewer public key")
        val candidates = ArrayList<PolicyV2>(1 + env.policies.size)
        candidates += env.policy
        candidates += env.policies
        for (p in candidates) {
            val matched = if (p.recipientPub == "*") {
                p.recipient == "*" || p.recipient == viewerLabel
            } else {
                pubHex != null && p.recipientPub == pubHex
            }
            if (matched) return p
        }
        return null
    }

    /**
     * Enforce the v2 policy gate (§5) in normative order:
     * signature -> session binding -> policy selection -> max_views ->
     * time-lock -> expiry -> destruction mode.
     */
    fun enforcePolicy(
        env: EnvelopeV2,
        viewerLabel: String,
        viewerPub: ByteArray?,
        now: Long,
        sessionId: ByteArray? = null
    ): PolicyV2 {
        if (!env.verifySignature()) {
            throw LetheException.PolicyError("envelope signature invalid -- policy tampered")
        }
        // Bind the enforced policy objects to the signed policy_digest that is
        // also mixed into every frame AAD. A validly signed envelope can still
        // carry a policy_digest from a different policy set; reject that here.
        val recomputedPolicyDigest = policyDigest(env.policy, env.policies)
        if (!constantTimeEquals(recomputedPolicyDigest, env.policyDigest)) {
            throw LetheException.PolicyError(
                "policy digest does not match envelope policy set -- policy/AAD binding broken"
            )
        }
        if (sessionId != null) {
            if (sessionId.size != V2.SESSION_ID_BYTES || !constantTimeEquals(env.sessionId, sessionId)) {
                throw LetheException.PolicyError("session binding mismatch -- cross-wired transfer")
            }
        }
        val policy = selectPolicy(env, viewerLabel, viewerPub?.toHex())
            ?: throw LetheException.PolicyError(
                "recipient binding error -- no policy for '$viewerLabel'"
            )
        if (policy.maxViews < 1) {
            throw LetheException.PolicyError("view limit exhausted -- access denied")
        }
        val notBefore = policy.notBefore
        if (notBefore != null && now < notBefore) {
            throw LetheException.PolicyError("policy not yet valid (time-locked)")
        }
        val expiresAt = policy.expiresAt
        if (expiresAt != null && now > expiresAt) {
            throw LetheException.PolicyError("policy expired -- access denied by timestamp")
        }
        if (policy.destruction != "cryptographic_erasure") {
            throw LetheException.PolicyError(
                "unsupported destruction mode '${policy.destruction}' -- access denied"
            )
        }
        return policy
    }

    fun enforcePolicy(
        env: EnvelopeV2,
        viewerLabel: String,
        viewerPubHex: String?,
        now: Long,
        sessionIdHex: String?
    ): PolicyV2 {
        val viewerPub = if (viewerPubHex == null) {
            null
        } else {
            normalizeHex64(viewerPubHex, "viewer public key").hexToBytes()
        }
        val sessionId = if (sessionIdHex == null) {
            null
        } else {
            if (!isLowerHex(sessionIdHex, 32)) {
                throw LetheException.PolicyError("session_id must be 32 lowercase hex characters")
            }
            sessionIdHex.hexToBytes()
        }
        return enforcePolicy(env, viewerLabel, viewerPub, now, sessionId)
    }

    private fun normalizeHex64(text: String, name: String): String {
        if (!isLowerHex(text, 64)) {
            throw LetheException.PolicyError("$name must be 64 lowercase hex characters")
        }
        return text.lowercase(Locale.ROOT)
    }

    private fun parseHex(value: Any?, length: Int, name: String): ByteArray {
        val text = value as? String ?: throw LetheException.PolicyError("$name must be a string")
        if (!isLowerHex(text, length)) {
            throw LetheException.PolicyError("$name must be $length lowercase hex characters")
        }
        return try {
            text.hexToBytes()
        } catch (e: Exception) {
            throw LetheException.PolicyError("$name malformed hex: ${e.message}")
        }
    }

    private fun strictInt(value: Any?, name: String): Int {
        val longValue = strictLong(value, name)
        if (longValue < Int.MIN_VALUE || longValue > Int.MAX_VALUE) {
            throw LetheException.PolicyError("$name must be a 32-bit integer")
        }
        return longValue.toInt()
    }

    private fun strictLong(value: Any?, name: String): Long {
        if (value !is Number) {
            throw LetheException.PolicyError("$name must be an integer")
        }
        return when (value) {
            is Int, is Long, is Short, is Byte -> value.toLong()
            is BigInteger -> try {
                V2.bigIntegerToLongExact(value)
            } catch (e: Exception) {
                throw LetheException.PolicyError("$name must be an integer")
            }
            is BigDecimal -> try {
                V2.bigDecimalToLongExact(value)
            } catch (e: Exception) {
                throw LetheException.PolicyError("$name must be an integer")
            }
            else -> {
                val d = value.toDouble()
                if (!d.isFinite() || d != floor(d) ||
                    d < Long.MIN_VALUE.toDouble() || d > Long.MAX_VALUE.toDouble()
                ) {
                    throw LetheException.PolicyError("$name must be an integer")
                }
                d.toLong()
            }
        }
    }
}

/** Top-level normative alias for §5 enforcement. */
fun enforcePolicyV2(
    env: EnvelopeV2,
    viewerLabel: String,
    viewerPub: ByteArray?,
    now: Long,
    sessionId: ByteArray? = null
): PolicyV2 = PccpV2.enforcePolicy(env, viewerLabel, viewerPub, now, sessionId)
