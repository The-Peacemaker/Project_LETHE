package com.projectlethe.app.core.v2

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.constantTimeEquals
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.wipe
import org.json.JSONObject
import java.math.BigInteger

/**
 * LETHE v3 signed revocation list core (D-REVOKE), mirroring
 * tools/revocation.py byte-for-byte.
 *
 * Transport JSON object (canonical JSON of the unsigned map is signed):
 * {
 *   "version": 1,
 *   "type": "LETHE_REVOCATION_LIST_V1",
 *   "issuer_pub": "<64 lowercase hex>",
 *   "epoch": <int >= 1>,
 *   "issued_at": <int >= 0>,
 *   "entries": [
 *     {"owner_id":"<32 hex>","device_pub":"<64 hex>",
 *      "revoked_at":<int >= 0>,"reason":"lost"|"compromised"|"recovered"}
 *   ],
 *   "signature": "ed25519:<128 lowercase hex>"
 * }
 *
 * Entries are sorted by (device_pub, owner_id) ascending; device_pub values
 * are unique. Signed preimage:
 *   ASCII("LETHE:REVOKE:v1") || 0x00 || UTF8(canonical unsigned JSON)
 * where canonical JSON is CPython `json.dumps(obj, sort_keys=True,
 * separators=(",", ":"), ensure_ascii=True)` (same as [CanonicalJsonV2]).
 *
 * Revocation matching: a ring/device is revoked iff an entry has the same
 * device_pub. owner_id alone is only an operator/audit query because a
 * recovered replacement ring keeps the same owner_id with a fresh device key.
 *
 * Offline limit: a revoked ring is rejected only by verifiers that hold the
 * current signed list (epoch/issuer checked). Update policy: strictly higher
 * epoch is accepted, identical epoch+hash is a no-op, lower epoch is a
 * rollback rejection, and same epoch with a different signed list is a fork
 * rejection.
 */
open class RevocationError(message: String, cause: Throwable? = null) : Exception(message, cause)
class RevocationFormatError(message: String, cause: Throwable? = null) : RevocationError(message, cause)
class RevocationSignatureError(message: String, cause: Throwable? = null) : RevocationError(message, cause)
class RevocationIssuerError(message: String, cause: Throwable? = null) : RevocationError(message, cause)
open class RevocationEpochError(message: String, cause: Throwable? = null) : RevocationError(message, cause)
class RevocationForkError(message: String, cause: Throwable? = null) : RevocationEpochError(message, cause)

/** One revocation entry. Equality/hashCode are content-based for ByteArrays. */
class RevocationEntry(
    val ownerId: ByteArray,
    val devicePub: ByteArray,
    val revokedAt: Long,
    val reason: String
) {
    init {
        if (ownerId.size != RevocationV3.OWNER_BYTES) {
            throw RevocationFormatError("owner_id must be ${RevocationV3.OWNER_BYTES} bytes")
        }
        if (devicePub.size != RevocationV3.PUB_BYTES) {
            throw RevocationFormatError("device_pub must be ${RevocationV3.PUB_BYTES} bytes")
        }
        if (revokedAt < 0) throw RevocationFormatError("revoked_at must be >= 0")
        if (reason !in RevocationV3.REASONS) {
            throw RevocationFormatError("reason must be one of ${RevocationV3.REASONS.joinToString(", ")}")
        }
    }

    fun toMap(): Map<String, Any?> = linkedMapOf(
        "owner_id" to ownerId.toHex(),
        "device_pub" to devicePub.toHex(),
        "revoked_at" to revokedAt,
        "reason" to reason
    )

    override fun equals(other: Any?): Boolean =
        other is RevocationEntry &&
            ownerId.contentEquals(other.ownerId) &&
            devicePub.contentEquals(other.devicePub) &&
            revokedAt == other.revokedAt &&
            reason == other.reason

    override fun hashCode(): Int {
        var r = ownerId.contentHashCode()
        r = 31 * r + devicePub.contentHashCode()
        r = 31 * r + revokedAt.hashCode()
        r = 31 * r + reason.hashCode()
        return r
    }

    companion object {
        internal val ORDER: Comparator<RevocationEntry> = Comparator { a, b ->
            val c = a.devicePub.toHex().compareTo(b.devicePub.toHex())
            if (c != 0) c else a.ownerId.toHex().compareTo(b.ownerId.toHex())
        }

        fun fromMap(obj: Any?): RevocationEntry {
            val map = obj as? Map<*, *>
                ?: throw RevocationFormatError("revocation entry must be an object")
            val keys = HashSet<String>()
            for (k in map.keys) {
                keys.add(
                    k as? String
                        ?: throw RevocationFormatError("revocation entry keys must be strings")
                )
            }
            if (keys != RevocationV3.ENTRY_KEYS) {
                throw RevocationFormatError(
                    "revocation entry must have exactly keys ${RevocationV3.ENTRY_KEYS.sorted().joinToString(", ")}"
                )
            }
            val owner = RevocationV3.parseHexField(map["owner_id"], "owner_id", 32)
            val device = RevocationV3.parseHexField(map["device_pub"], "device_pub", 64)
            val revokedAt = RevocationV3.requireInt(map["revoked_at"], "revoked_at", 0)
            val reason = RevocationV3.requireString(map["reason"], "reason")
            if (reason !in RevocationV3.REASONS) {
                throw RevocationFormatError("reason must be one of ${RevocationV3.REASONS.joinToString(", ")}")
            }
            return RevocationEntry(owner, device, revokedAt, reason)
        }
    }
}

object RevocationV3 {
    const val VERSION = 1
    const val TYPE = "LETHE_REVOCATION_LIST_V1"
    const val DOMAIN = "LETHE:REVOKE:v1"
    const val SIGNATURE_PREFIX = "ed25519:"
    val REASONS = setOf("lost", "compromised", "recovered")

    const val OWNER_BYTES = 16
    const val PUB_BYTES = 32
    const val SIG_BYTES = 64

    internal val TOP_KEYS = setOf("version", "type", "issuer_pub", "epoch", "issued_at", "entries", "signature")
    internal val ENTRY_KEYS = setOf("owner_id", "device_pub", "revoked_at", "reason")
    private val SIGNATURE_RE = Regex("^ed25519:([0-9a-f]{128})$")
    private val HEX32_RE = Regex("^[0-9a-f]{32}$")

    val DOMAIN_BYTES: ByteArray get() = V2.ascii(DOMAIN)

    fun issuerPubFromSeed(seed: ByteArray): ByteArray {
        if (seed.size != 32) throw RevocationError("issuer Ed25519 seed must be 32 bytes")
        return Crypto.ed25519PublicFromSeed(seed)
    }

    internal fun requireString(value: Any?, name: String): String =
        value as? String ?: throw RevocationFormatError("$name must be a string")

    internal fun requireInt(value: Any?, name: String, minimum: Long = 0L): Long {
        val n = value as? Long
            ?: (value as? Int)?.toLong()
            ?: throw RevocationFormatError("$name must be an integer")
        if (n < minimum) throw RevocationFormatError("$name must be >= $minimum")
        return n
    }

    internal fun parseHexField(value: Any?, name: String, hexLen: Int): ByteArray {
        val text = requireString(value, name)
        if (text.length != hexLen || !text.all { it in '0'..'9' || it in 'a'..'f' }) {
            throw RevocationFormatError(
                "$name must be ${hexLen / 2} bytes of lowercase hex ($hexLen chars)"
            )
        }
        return text.hexToBytes()
    }

    private fun requireHexBytes(value: ByteArray?, name: String, nbytes: Int): ByteArray {
        if (value == null) throw RevocationFormatError("$name must be bytes")
        if (value.size != nbytes) throw RevocationFormatError("$name must be $nbytes bytes")
        return value
    }

    private fun parseEntries(raw: Any?): List<RevocationEntry> {
        val list = raw as? List<*>
            ?: throw RevocationFormatError("entries must be an array")
        val entries = list.map { RevocationEntry.fromMap(it) }
        val sorted = entries.sortedWith(RevocationEntry.ORDER)
        for (i in entries.indices) {
            if (entries[i] != sorted[i]) {
                throw RevocationFormatError("revocation entries must be sorted by (device_pub, owner_id)")
            }
        }
        val seen = HashSet<String>()
        for (entry in entries) {
            val hex = entry.devicePub.toHex()
            if (!seen.add(hex)) {
                throw RevocationFormatError("duplicate revocation entry for device_pub $hex")
            }
        }
        return entries
    }

    /**
     * Strictly parse and (by default) verify a transport JSON list. Rejects
     * duplicate JSON keys, NaN/Infinity, unknown/missing fields, wrong
     * types/ranges, unsorted or duplicate entries, malformed signatures, and
     * optionally checks issuer pin and rollback against [previous].
     */
    fun parse(
        data: String,
        expectedIssuerPub: ByteArray? = null,
        previous: RevocationList? = null,
        verify: Boolean = true
    ): RevocationList {
        val parsed = try {
            StrictRevocationJsonParser(data).parse()
        } catch (e: RevocationFormatError) {
            throw e
        } catch (e: Exception) {
            throw RevocationFormatError("invalid JSON: ${e.message}", e)
        }
        val obj = parsed as? Map<*, *>
            ?: throw RevocationFormatError("revocation list must be a JSON object")
        val keys = HashSet<String>()
        for (k in obj.keys) {
            keys.add(
                k as? String
                    ?: throw RevocationFormatError("revocation list keys must be strings")
            )
        }
        if (keys != TOP_KEYS) {
            throw RevocationFormatError(
                "revocation list must have exactly keys ${TOP_KEYS.sorted().joinToString(", ")}"
            )
        }
        val version = requireInt(obj["version"], "version", 1)
        if (version != VERSION.toLong()) {
            throw RevocationFormatError("unsupported revocation version: $version")
        }
        val listType = requireString(obj["type"], "type")
        if (listType != TYPE) throw RevocationFormatError("unsupported revocation type: '$listType'")
        val issuerPub = parseHexField(obj["issuer_pub"], "issuer_pub", 64)
        val epoch = requireInt(obj["epoch"], "epoch", 1)
        val issuedAt = requireInt(obj["issued_at"], "issued_at", 0)
        val entries = parseEntries(obj["entries"])
        val sigText = requireString(obj["signature"], "signature")
        val match = SIGNATURE_RE.matchEntire(sigText)
            ?: throw RevocationSignatureError(
                "signature must be 'ed25519:' followed by 128 lowercase hex chars"
            )
        val signature = match.groupValues[1].hexToBytes()
        val result = RevocationList(
            issuerPub = issuerPub,
            epoch = epoch,
            issuedAt = issuedAt,
            entries = entries,
            signature = signature,
            version = version.toInt(),
            listType = listType
        )
        if (expectedIssuerPub != null) {
            requireHexBytes(expectedIssuerPub, "issuer_pub", PUB_BYTES)
            if (!constantTimeEquals(result.issuerPub, expectedIssuerPub)) {
                throw RevocationIssuerError("revocation list issuer_pub does not match expected issuer")
            }
        }
        if (verify) result.verify(expectedIssuerPub)
        if (previous != null) {
            if (!constantTimeEquals(result.issuerPub, previous.issuerPub)) {
                throw RevocationIssuerError("revocation list issuer does not match previous list issuer")
            }
            if (result.epoch <= previous.epoch) {
                throw RevocationEpochError(
                    "non-monotonic epoch: new ${result.epoch} <= previous ${previous.epoch}"
                )
            }
        }
        return result
    }

    /** Sign a fresh revocation list with deterministic Ed25519. */
    fun build(
        issuerSeed: ByteArray,
        entries: List<RevocationEntry>,
        epoch: Long,
        issuedAt: Long,
        issuerPub: ByteArray? = null
    ): RevocationList {
        if (issuerSeed.size != 32) throw RevocationError("issuer Ed25519 seed must be 32 bytes")
        val derived = issuerPubFromSeed(issuerSeed)
        if (issuerPub != null) {
            requireHexBytes(issuerPub, "issuer_pub", PUB_BYTES)
            if (!constantTimeEquals(derived, issuerPub)) {
                throw RevocationIssuerError("signing seed does not match issuer_pub")
            }
        }
        val ordered = sortUniqueEntries(entries)
        if (epoch < 1) throw RevocationFormatError("epoch must be >= 1")
        if (issuedAt < 0) throw RevocationFormatError("issued_at must be >= 0")
        val unsigned = RevocationList(
            issuerPub = derived,
            epoch = epoch,
            issuedAt = issuedAt,
            entries = ordered,
            signature = ByteArray(SIG_BYTES)
        )
        val signature = Crypto.ed25519Sign(issuerSeed, unsigned.signingPreimage())
        val result = RevocationList(
            issuerPub = derived,
            epoch = epoch,
            issuedAt = issuedAt,
            entries = ordered,
            signature = signature
        )
        result.verify(derived)
        return result
    }

    private fun sortUniqueEntries(entries: List<RevocationEntry>): List<RevocationEntry> {
        val sorted = entries.sortedWith(RevocationEntry.ORDER)
        val seen = HashSet<String>()
        for (entry in sorted) {
            val hex = entry.devicePub.toHex()
            if (!seen.add(hex)) {
                throw RevocationFormatError("duplicate revocation entry for device_pub $hex")
            }
        }
        return sorted
    }

    private fun mergeEntryMaps(
        previousEntries: List<RevocationEntry>,
        additions: List<RevocationEntry>
    ): List<RevocationEntry> {
        val byDevice = LinkedHashMap<String, RevocationEntry>()
        for (entry in previousEntries) {
            byDevice[entry.devicePub.toHex()] = entry
        }
        for (entry in additions) {
            val key = entry.devicePub.toHex()
            val existing = byDevice[key]
            if (existing != null) {
                if (!existing.ownerId.contentEquals(entry.ownerId)) {
                    throw RevocationFormatError("owner_id conflict for already-revoked device_pub $key")
                }
                byDevice[key] = RevocationEntry(
                    ownerId = existing.ownerId.copyOf(),
                    devicePub = existing.devicePub.copyOf(),
                    revokedAt = minOf(existing.revokedAt, entry.revokedAt),
                    reason = entry.reason
                )
            } else {
                byDevice[key] = entry
            }
        }
        return byDevice.values.sortedWith(RevocationEntry.ORDER)
    }

    /**
     * Append/update entries onto [previous] and sign at a monotonic epoch.
     * Epoch omitted -> 1 without previous, previous.epoch+1 otherwise.
     * Explicit epochs must be strictly greater than previous.epoch.
     */
    fun merge(
        previous: RevocationList?,
        issuerSeed: ByteArray,
        entries: List<RevocationEntry>,
        epoch: Long? = null,
        issuedAt: Long? = null
    ): RevocationList {
        if (issuerSeed.size != 32) throw RevocationError("issuer Ed25519 seed must be 32 bytes")
        val derived = issuerPubFromSeed(issuerSeed)
        val effectiveIssuedAt = issuedAt ?: (System.currentTimeMillis() / 1000L)
        if (effectiveIssuedAt < 0) throw RevocationFormatError("issued_at must be >= 0")
        val effectiveEpoch: Long
        val merged: List<RevocationEntry>
        if (previous != null) {
            previous.verify(derived)
            if (epoch == null) {
                effectiveEpoch = previous.epoch + 1
            } else {
                if (epoch < 1) throw RevocationFormatError("epoch must be >= 1")
                if (epoch <= previous.epoch) {
                    throw RevocationEpochError(
                        "non-monotonic epoch: new $epoch <= previous ${previous.epoch}"
                    )
                }
                effectiveEpoch = epoch
            }
            merged = mergeEntryMaps(previous.entries, entries)
        } else {
            effectiveEpoch = epoch ?: 1L
            if (effectiveEpoch < 1) throw RevocationFormatError("epoch must be >= 1")
            merged = mergeEntryMaps(emptyList(), entries)
        }
        return build(issuerSeed, merged, effectiveEpoch, effectiveIssuedAt, derived)
    }

    fun append(
        previous: RevocationList?,
        issuerSeed: ByteArray,
        ownerId: ByteArray,
        devicePub: ByteArray,
        reason: String,
        revokedAt: Long,
        epoch: Long? = null,
        issuedAt: Long? = null
    ): RevocationList {
        val entry = RevocationEntry(ownerId, devicePub, revokedAt, reason)
        return merge(previous, issuerSeed, listOf(entry), epoch, issuedAt)
    }

    /**
     * Classify a candidate list against the stored one: "newer" (accept) or
     * "identical" (same epoch + same signed-list hash). Throws
     * RevocationIssuerError on issuer mismatch, RevocationEpochError on
     * rollback and RevocationForkError on same epoch with a different list.
     */
    fun checkUpdate(
        new: RevocationList,
        previous: RevocationList?,
        expectedIssuerPub: ByteArray? = null
    ): String {
        new.verify(expectedIssuerPub)
        if (previous == null) return "newer"
        previous.verify(expectedIssuerPub)
        if (!constantTimeEquals(new.issuerPub, previous.issuerPub)) {
            throw RevocationIssuerError("revocation list issuer mismatch")
        }
        if (new.epoch < previous.epoch) {
            throw RevocationEpochError(
                "rollback rejected: new epoch ${new.epoch} < stored ${previous.epoch}"
            )
        }
        if (new.epoch == previous.epoch) {
            return if (new.listHash() == previous.listHash()) {
                "identical"
            } else {
                throw RevocationForkError("fork rejected: epoch ${new.epoch} has two different signed lists")
            }
        }
        return "newer"
    }

    /** Convenience: verify + parse with the pinned issuer from [expectedIssuerPub]. */
    fun parseVerified(data: String, expectedIssuerPub: ByteArray): RevocationList =
        parse(data, expectedIssuerPub = expectedIssuerPub)
}

/** Parsed, verified signed revocation list. */
class RevocationList(
    val issuerPub: ByteArray,
    val epoch: Long,
    val issuedAt: Long,
    val entries: List<RevocationEntry>,
    val signature: ByteArray,
    val version: Int = RevocationV3.VERSION,
    val listType: String = RevocationV3.TYPE
) {
    init {
        if (issuerPub.size != RevocationV3.PUB_BYTES) {
            throw RevocationFormatError("issuer_pub must be 32 bytes")
        }
        if (version != RevocationV3.VERSION) {
            throw RevocationFormatError("unsupported revocation version: $version")
        }
        if (listType != RevocationV3.TYPE) {
            throw RevocationFormatError("unsupported revocation type: '$listType'")
        }
        if (epoch < 1) throw RevocationFormatError("epoch must be >= 1")
        if (issuedAt < 0) throw RevocationFormatError("issued_at must be >= 0")
        if (signature.size != RevocationV3.SIG_BYTES) {
            throw RevocationFormatError("signature must be 64 bytes")
        }
        val sorted = entries.sortedWith(RevocationEntry.ORDER)
        for (i in entries.indices) {
            if (entries[i] != sorted[i]) {
                throw RevocationFormatError("revocation entries must be sorted by (device_pub, owner_id)")
            }
        }
        val seen = HashSet<String>()
        for (entry in entries) {
            val hex = entry.devicePub.toHex()
            if (!seen.add(hex)) {
                throw RevocationFormatError("duplicate revocation entry for device_pub $hex")
            }
        }
    }

    fun unsignedMap(): Map<String, Any?> = linkedMapOf(
        "version" to version,
        "type" to listType,
        "issuer_pub" to issuerPub.toHex(),
        "epoch" to epoch,
        "issued_at" to issuedAt,
        "entries" to entries.map { it.toMap() }
    )

    fun canonicalUnsignedJson(): String = CanonicalJsonV2.encode(unsignedMap())

    fun signingPreimage(): ByteArray = V2.concat(
        RevocationV3.DOMAIN_BYTES,
        byteArrayOf(0),
        V2.utf8(canonicalUnsignedJson())
    )

    fun toTransportMap(): Map<String, Any?> {
        val out = LinkedHashMap<String, Any?>(unsignedMap())
        out["signature"] = RevocationV3.SIGNATURE_PREFIX + signature.toHex()
        return out
    }

    fun canonicalTransportJson(): String = CanonicalJsonV2.encode(toTransportMap())

    /** Readable transport JSON; verification re-canonicalises so layout is free. */
    fun toPrettyJson(): String = JSONObject(toTransportMap()).toString(2) + "\n"

    /** SHA-256 (hex) of the canonical transport JSON (signature included). */
    fun listHash(): String = canonicalTransportJson().toByteArray(Charsets.UTF_8).sha256().toHex()

    /**
     * Verify the Ed25519 signature and optional pinned issuer key. Throws
     * RevocationIssuerError or RevocationSignatureError.
     */
    fun verify(expectedIssuerPub: ByteArray? = null) {
        if (expectedIssuerPub != null) {
            if (expectedIssuerPub.size != RevocationV3.PUB_BYTES) {
                throw RevocationFormatError("issuer_pub must be 32 bytes")
            }
            if (!constantTimeEquals(issuerPub, expectedIssuerPub)) {
                throw RevocationIssuerError("revocation list issuer_pub does not match expected issuer")
            }
        }
        if (!Crypto.ed25519Verify(issuerPub, signingPreimage(), signature)) {
            throw RevocationSignatureError("revocation list signature is invalid")
        }
    }

    fun isValid(expectedIssuerPub: ByteArray? = null): Boolean = try {
        verify(expectedIssuerPub)
        true
    } catch (_: RevocationError) {
        false
    }

    fun isRevoked(ring: Ring): Boolean = isRevoked(devicePub = ring.devicePub)

    /**
     * True if the device key is revoked. device_pub is authoritative; owner_id
     * is only consulted when no device key / ring is supplied.
     */
    fun isRevoked(devicePub: ByteArray? = null, ownerId: ByteArray? = null): Boolean {
        if (devicePub != null) {
            if (devicePub.size != RevocationV3.PUB_BYTES) {
                throw RevocationFormatError("device_pub must be 32 bytes")
            }
            return entries.any { it.devicePub.contentEquals(devicePub) }
        }
        val owner = ownerId ?: throw RevocationFormatError("provide ring, device_pub or owner_id")
        if (owner.size != RevocationV3.OWNER_BYTES) {
            throw RevocationFormatError("owner_id must be 16 bytes")
        }
        return entries.any { it.ownerId.contentEquals(owner) }
    }

    fun isOwnerRevoked(ownerId: ByteArray): Boolean {
        if (ownerId.size != RevocationV3.OWNER_BYTES) {
            throw RevocationFormatError("owner_id must be 16 bytes")
        }
        return entries.any { it.ownerId.contentEquals(ownerId) }
    }

    fun entryForDevice(devicePub: ByteArray): RevocationEntry? {
        if (devicePub.size != RevocationV3.PUB_BYTES) {
            throw RevocationFormatError("device_pub must be 32 bytes")
        }
        return entries.firstOrNull { it.devicePub.contentEquals(devicePub) }
    }
}

/**
 * Minimal strict JSON parser for revocation lists: rejects duplicate object
 * keys, NaN/Infinity, trailing data, non-integer number tokens for integer
 * fields (returned as Double so range/type checks reject them), and invalid
 * escapes. Objects become LinkedHashMap<String, Any?>; arrays List<Any?>;
 * integer tokens Long; strings String; true/false Boolean; null null.
 */
internal class StrictRevocationJsonParser(private val text: String) {
    private var pos = 0

    fun parse(): Any? {
        skipWs()
        val value = parseValue()
        skipWs()
        if (pos != text.length) fail("trailing data after JSON value")
        return value
    }

    private fun fail(message: String): Nothing =
        throw RevocationFormatError("invalid JSON: $message at offset $pos")

    private fun skipWs() {
        while (pos < text.length) {
            val c = text[pos]
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') pos++ else break
        }
    }

    private fun parseValue(): Any? {
        skipWs()
        if (pos >= text.length) fail("unexpected end of input")
        return when (val c = text[pos]) {
            '{' -> parseObject()
            '[' -> parseArray()
            '"' -> parseString()
            't' -> parseLiteral("true", true)
            'f' -> parseLiteral("false", false)
            'n' -> parseLiteral("null", null)
            else -> if (c == '-' || c in '0'..'9') parseNumber() else fail("unexpected character '$c'")
        }
    }

    private fun parseLiteral(token: String, value: Any?): Any? {
        if (!text.startsWith(token, pos)) fail("invalid literal")
        pos += token.length
        return value
    }

    private fun parseObject(): Map<String, Any?> {
        pos++ // '{'
        val out = LinkedHashMap<String, Any?>()
        skipWs()
        if (pos < text.length && text[pos] == '}') {
            pos++
            return out
        }
        while (true) {
            skipWs()
            if (pos >= text.length || text[pos] != '"') fail("expected object key string")
            val key = parseString()
            skipWs()
            if (pos >= text.length || text[pos] != ':') fail("expected ':' after object key")
            pos++
            val value = parseValue()
            if (out.containsKey(key)) fail("duplicate JSON key: '$key'")
            out[key] = value
            skipWs()
            if (pos >= text.length) fail("unterminated object")
            when (text[pos]) {
                ',' -> pos++
                '}' -> {
                    pos++
                    return out
                }
                else -> fail("expected ',' or '}' in object")
            }
        }
    }

    private fun parseArray(): List<Any?> {
        pos++ // '['
        val out = ArrayList<Any?>()
        skipWs()
        if (pos < text.length && text[pos] == ']') {
            pos++
            return out
        }
        while (true) {
            out.add(parseValue())
            skipWs()
            if (pos >= text.length) fail("unterminated array")
            when (text[pos]) {
                ',' -> pos++
                ']' -> {
                    pos++
                    return out
                }
                else -> fail("expected ',' or ']' in array")
            }
        }
    }

    private fun parseString(): String {
        if (pos >= text.length || text[pos] != '"') fail("expected string")
        pos++
        val sb = StringBuilder()
        while (pos < text.length) {
            val c = text[pos++]
            when {
                c == '"' -> return sb.toString()
                c == '\\' -> {
                    if (pos >= text.length) fail("unterminated escape")
                    when (val esc = text[pos++]) {
                        '"' -> sb.append('"')
                        '\\' -> sb.append('\\')
                        '/' -> sb.append('/')
                        'b' -> sb.append('\b')
                        'f' -> sb.append('\u000C')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        'u' -> {
                            if (pos + 4 > text.length) fail("invalid unicode escape")
                            val hex = text.substring(pos, pos + 4)
                            if (!hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
                                fail("invalid unicode escape")
                            }
                            sb.append(BigInteger(hex, 16).toInt().toChar())
                            pos += 4
                        }
                        else -> fail("invalid escape '\\$esc'")
                    }
                }
                c.code < 0x20 -> fail("control character in string")
                else -> sb.append(c)
            }
        }
        fail("unterminated string")
    }

    private fun parseNumber(): Any {
        val start = pos
        if (text[pos] == '-') pos++
        if (pos >= text.length) fail("invalid number")
        if (text[pos] == '0') {
            pos++
        } else if (text[pos] in '1'..'9') {
            while (pos < text.length && text[pos] in '0'..'9') pos++
        } else {
            fail("invalid number")
        }
        var isFloat = false
        if (pos < text.length && text[pos] == '.') {
            isFloat = true
            pos++
            if (pos >= text.length || text[pos] !in '0'..'9') fail("invalid fraction")
            while (pos < text.length && text[pos] in '0'..'9') pos++
        }
        if (pos < text.length && (text[pos] == 'e' || text[pos] == 'E')) {
            isFloat = true
            pos++
            if (pos < text.length && (text[pos] == '+' || text[pos] == '-')) pos++
            if (pos >= text.length || text[pos] !in '0'..'9') fail("invalid exponent")
            while (pos < text.length && text[pos] in '0'..'9') pos++
        }
        val token = text.substring(start, pos)
        if (isFloat) {
            val d = token.toDoubleOrNull() ?: fail("invalid number")
            if (!d.isFinite()) fail("non-finite number")
            return d
        }
        return token.toLongOrNull() ?: fail("integer out of range")
    }
}
