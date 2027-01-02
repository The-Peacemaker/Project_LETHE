package com.projectlethe.app.core.v2

import com.projectlethe.app.core.LetheException
import org.json.JSONArray
import org.json.JSONObject
import java.math.BigDecimal
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.util.Locale
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.min

/**
 * LETHE v2 protocol constants and small byte-level helpers.
 *
 * Everything here follows docs/PROTOCOL_V2.md byte-for-byte. All integers
 * are big-endian unless stated otherwise and `LP(x) = BE32(len(x)) || x`.
 */
object V2 {
    const val PROTOCOL_VERSION = 2
    const val AOTBC_MIN = 0.7
    const val TP_WINDOW = 60L
    const val CHUNK = 65536
    const val GCM_NONCE = 12
    const val GCM_TAG = 16
    const val KEY_BYTES = 32
    const val SESSION_ID_BYTES = 16
    const val NONCE_BYTES = 16
    const val CHALLENGE_BYTES = 32
    const val SIGNATURE_BYTES = 64

    // Domain separation strings (exact bytes).
    const val TAP = "LETHE-TAP-v2"
    const val RESPONSE = "LETHE-RESPONSE-v2"
    const val MASTER = "LETHE:v2:master"
    const val MANIFEST = "LETHE:v2:manifest"
    const val RECEIPT = "LETHE:v2:receipt"
    const val FSKE = "LETHE:v2:FSKE"
    const val AAD = "LETHE:v2:AAD"
    const val POLICY = "LETHE:v2:policy"
    const val PCCP = "LETHE:PCCP:v2"
    const val TERA = "LETHE:TERA:v2"
    const val TERA_MIME = "application/vnd.lethe.tera"
    const val RING_MIME = "application/vnd.lethe.ring"

    val TAP_BYTES: ByteArray get() = ascii(TAP)
    val RESPONSE_BYTES: ByteArray get() = ascii(RESPONSE)
    val MASTER_BYTES: ByteArray get() = ascii(MASTER)
    val MANIFEST_BYTES: ByteArray get() = ascii(MANIFEST)
    val RECEIPT_BYTES: ByteArray get() = ascii(RECEIPT)
    val FSKE_BYTES: ByteArray get() = ascii(FSKE)
    val AAD_BYTES: ByteArray get() = ascii(AAD)
    val POLICY_BYTES: ByteArray get() = ascii(POLICY)
    val PCCP_BYTES: ByteArray get() = ascii(PCCP)
    val TERA_BYTES: ByteArray get() = ascii(TERA)

    fun ascii(text: String): ByteArray = text.toByteArray(StandardCharsets.US_ASCII)
    fun utf8(text: String): ByteArray = text.toByteArray(StandardCharsets.UTF_8)

    /** `round3(x) = floor(x*1000.0 + 0.5) / 1000.0` from PROTOCOL_V2.md §2.2. */
    /** minSdk-26-safe exact BigInteger -> Long conversion (BigInteger.longValueExact is API 31+). */
fun bigIntegerToLongExact(value: BigInteger): Long {
    if (value.bitLength() > 63) throw ArithmeticException("BigInteger out of Long range")
    return value.toLong()
}

/** minSdk-26-safe exact BigDecimal -> Long conversion. */
fun bigDecimalToLongExact(value: BigDecimal): Long = bigIntegerToLongExact(value.toBigIntegerExact())

fun round3(x: Double): Double {
        if (!x.isFinite()) throw LetheException.TapError("round3 requires a finite value")
        return floor(x * 1000.0 + 0.5) / 1000.0
    }

    fun clamp(x: Double, a: Double, b: Double): Double = min(max(x, a), b)

    fun lp(data: ByteArray): ByteArray {
        val out = ByteArray(4 + data.size)
        writeBe32(out, 0, data.size)
        System.arraycopy(data, 0, out, 4, data.size)
        return out
    }

    fun be32(value: Int): ByteArray = ByteArray(4).also { writeBe32(it, 0, value) }

    fun be64(value: Long): ByteArray = ByteArray(8).also { writeBe64(it, 0, value) }

    fun writeBe32(target: ByteArray, offset: Int, value: Int) {
        target[offset] = (value ushr 24).toByte()
        target[offset + 1] = (value ushr 16).toByte()
        target[offset + 2] = (value ushr 8).toByte()
        target[offset + 3] = value.toByte()
    }

    fun writeBe64(target: ByteArray, offset: Int, value: Long) {
        target[offset] = (value ushr 56).toByte()
        target[offset + 1] = (value ushr 48).toByte()
        target[offset + 2] = (value ushr 40).toByte()
        target[offset + 3] = (value ushr 32).toByte()
        target[offset + 4] = (value ushr 24).toByte()
        target[offset + 5] = (value ushr 16).toByte()
        target[offset + 6] = (value ushr 8).toByte()
        target[offset + 7] = value.toByte()
    }

    fun readBe32(source: ByteArray, offset: Int): Int {
        return ((source[offset].toInt() and 0xFF) shl 24) or
            ((source[offset + 1].toInt() and 0xFF) shl 16) or
            ((source[offset + 2].toInt() and 0xFF) shl 8) or
            (source[offset + 3].toInt() and 0xFF)
    }

    fun readBe64(source: ByteArray, offset: Int): Long {
        var value = 0L
        for (i in 0 until 8) {
            value = (value shl 8) or (source[offset + i].toLong() and 0xFFL)
        }
        return value
    }

    /**
     * Measured AOTBC score (§2.2). Invalid inputs fail closed with TapError.
     * The score is an admission gate only and is never an HKDF input.
     */
    fun aotbcScore(tapMs: Double, motionVar: Double, retries: Int, attestation: Boolean): Double {
        if (!tapMs.isFinite() || tapMs < 0.0) {
            throw LetheException.TapError("aotbc.tap_ms must be finite and >= 0")
        }
        if (!motionVar.isFinite() || motionVar < 0.0) {
            throw LetheException.TapError("aotbc.motion_var must be finite and >= 0")
        }
        if (retries < 0) {
            throw LetheException.TapError("aotbc.retries must be >= 0")
        }
        val sDur = if (tapMs >= 80.0 && tapMs <= 1500.0) {
            1.0
        } else {
            val dist = when {
                tapMs < 80.0 -> 80.0 - tapMs
                tapMs > 1500.0 -> tapMs - 1500.0
                else -> 0.0
            }
            max(0.0, 1.0 - dist / 3000.0)
        }
        val sMot = 1.0 / (1.0 + 4.0 * motionVar)
        val sRet = max(0.0, 1.0 - 0.15 * retries)
        val sAtt = if (attestation) 1.0 else 0.0
        return round3(0.20 * sDur + 0.20 * sMot + 0.20 * sRet + 0.40 * sAtt)
    }

    /** Concatenate byte arrays into a fresh array. */
    fun concat(vararg parts: ByteArray): ByteArray {
        var total = 0
        for (p in parts) total += p.size
        val out = ByteArray(total)
        var offset = 0
        for (p in parts) {
            System.arraycopy(p, 0, out, offset, p.size)
            offset += p.size
        }
        return out
    }
}

/** Inputs of the measured admission score (§2.2). */
data class AotbcInput(
    val tapMs: Double,
    val motionVar: Double,
    val retries: Int,
    val attestation: Boolean
) {
    fun score(): Double = V2.aotbcScore(tapMs, motionVar, retries, attestation)

    /**
     * Hard fail-closed admission gates independent of the numeric score.
     * The weighted score alone lets one weak component through (for example a
     * high retry count still scores above 0.7); these bounds reject
     * out-of-range measurements before the threshold check.
     */
    fun requireAdmissionGates() {
        if (!attestation) {
            throw LetheException.TapError("AOTBC fail-closed: attestation must be true for admission")
        }
        if (!tapMs.isFinite() || tapMs < MIN_TAP_MS || tapMs > MAX_TAP_MS) {
            throw LetheException.TapError(
                "AOTBC fail-closed: tap_ms $tapMs outside allowed range [$MIN_TAP_MS, $MAX_TAP_MS] ms"
            )
        }
        if (!motionVar.isFinite() || motionVar < 0.0 || motionVar > MAX_MOTION_VAR) {
            throw LetheException.TapError(
                "AOTBC fail-closed: motion_var $motionVar outside allowed range [0.0, $MAX_MOTION_VAR]"
            )
        }
        if (retries < 0 || retries > MAX_RETRIES) {
            throw LetheException.TapError(
                "AOTBC fail-closed: retries $retries outside allowed range [0, $MAX_RETRIES]"
            )
        }
    }

    fun asMap(): Map<String, Any?> = linkedMapOf(
        "tap_ms" to tapMs,
        "motion_var" to motionVar,
        "retries" to retries,
        "attestation" to attestation
    )

    companion object {
        const val MIN_TAP_MS = 50.0
        const val MAX_TAP_MS = 5000.0
        const val MAX_MOTION_VAR = 0.5
        const val MAX_RETRIES = 3
        private val KEYS = setOf("tap_ms", "motion_var", "retries", "attestation")

        /** Strictly parse a transport `meta.aotbc` object; wrong types/ranges fail closed. */
        fun fromMap(map: Map<String, Any?>): AotbcInput {
            for (key in map.keys) {
                if (key !in KEYS) throw LetheException.TapError("unknown meta.aotbc field: $key")
            }
            for (key in KEYS) {
                if (!map.containsKey(key)) throw LetheException.TapError("meta.aotbc missing field: $key")
            }
            val tapMs = number(map["tap_ms"], "tap_ms")
            val motionVar = number(map["motion_var"], "motion_var")
            if (tapMs < 0.0) throw LetheException.TapError("meta.aotbc.tap_ms must be >= 0")
            if (motionVar < 0.0) throw LetheException.TapError("meta.aotbc.motion_var must be >= 0")

            val retriesRaw = map["retries"]
            if (retriesRaw !is Number) {
                throw LetheException.TapError("meta.aotbc.retries must be an integer")
            }
            val retriesDouble = retriesRaw.toDouble()
            if (!retriesDouble.isFinite() || retriesDouble != floor(retriesDouble) ||
                retriesDouble < 0.0 || retriesDouble > Int.MAX_VALUE.toDouble()
            ) {
                throw LetheException.TapError("meta.aotbc.retries must be a non-negative integer")
            }
            val attestation = map["attestation"] as? Boolean
                ?: throw LetheException.TapError("meta.aotbc.attestation must be a boolean")
            return AotbcInput(tapMs, motionVar, retriesDouble.toInt(), attestation)
        }

        private fun number(value: Any?, name: String): Double {
            if (value !is Number) {
                throw LetheException.TapError("meta.aotbc.$name must be a number")
            }
            val d = value.toDouble()
            if (!d.isFinite()) throw LetheException.TapError("meta.aotbc.$name must be finite")
            return d
        }
    }
}

/**
 * Canonical JSON encoder for v2 signed preimages:
 * `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`
 * as produced by CPython. Nulls, integral doubles (`1.0`), non-ASCII escaping
 * and sorted object keys are rendered identically to the Python reference.
 *
 * Kept inside the v2 package so v1's PythonJson is never modified.
 */
object CanonicalJsonV2 {
    fun encode(value: Any?, sortKeys: Boolean = true): String {
        val sb = StringBuilder()
        write(sb, value, sortKeys)
        return sb.toString()
    }

    private fun write(sb: StringBuilder, value: Any?, sortKeys: Boolean) {
        when (value) {
            null -> sb.append("null")
            is String -> writeString(sb, value)
            is Boolean -> sb.append(if (value) "true" else "false")
            is Int, is Long, is Short, is Byte, is BigInteger -> sb.append(value.toString())
            is Double -> sb.append(formatDouble(value))
            is Float -> sb.append(formatDouble(value.toDouble()))
            is BigDecimal -> sb.append(formatDouble(value.toDouble()))
            is Map<*, *> -> {
                val entries = value.entries.map { entry ->
                    val key = entry.key as? String
                        ?: throw IllegalArgumentException("JSON object keys must be strings")
                    key to entry.value
                }.let { list ->
                    if (sortKeys) list.sortedWith { a, b -> compareCodePoints(a.first, b.first) } else list
                }
                sb.append('{')
                entries.forEachIndexed { index, (key, v) ->
                    if (index > 0) sb.append(',')
                    writeString(sb, key)
                    sb.append(':')
                    write(sb, v, sortKeys)
                }
                sb.append('}')
            }
            is List<*> -> {
                sb.append('[')
                value.forEachIndexed { index, item ->
                    if (index > 0) sb.append(',')
                    write(sb, item, sortKeys)
                }
                sb.append(']')
            }
            is Array<*> -> write(sb, value.toList(), sortKeys)
            else -> throw IllegalArgumentException("unsupported JSON value type: ${value::class.java.name}")
        }
    }

    private fun compareCodePoints(a: String, b: String): Int {
        var i = 0
        var j = 0
        while (i < a.length && j < b.length) {
            val ca = a.codePointAt(i)
            val cb = b.codePointAt(j)
            if (ca != cb) return ca.compareTo(cb)
            i += Character.charCount(ca)
            j += Character.charCount(cb)
        }
        return (a.length - i).compareTo(b.length - j)
    }

    private fun writeString(sb: StringBuilder, s: String) {
        sb.append('"')
        for (c in s) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    val code = c.code
                    if (code in 0x20..0x7E) {
                        sb.append(c)
                    } else {
                        sb.append("\\u")
                        sb.append(code.toString(16).padStart(4, '0'))
                    }
                }
            }
        }
        sb.append('"')
    }

    /**
     * Format a finite Double the way CPython's `repr(float)` does for JSON:
     * shortest round-trip digits, fixed notation for exponents in [-4, 16),
     * scientific notation with a signed at-least-two-digit exponent otherwise,
     * and a trailing `.0` for integral values in fixed notation.
     */
    private fun formatDouble(value: Double): String {
        if (!value.isFinite()) throw IllegalArgumentException("non-finite float is not valid JSON")
        val raw = java.lang.Double.toString(value)
        val negative = raw.startsWith("-")
        val bd = BigDecimal(raw).stripTrailingZeros()
        val digits = bd.unscaledValue().abs().toString()
        val scale = bd.scale()
        val exponent = digits.length - scale - 1
        val sign = if (negative) "-" else ""
        if (exponent < -4 || exponent >= 16) {
            val mantissa = if (digits.length == 1) {
                digits
            } else {
                digits[0] + "." + digits.substring(1)
            }
            val expText = String.format(Locale.ROOT, "%+03d", exponent)
            return "$sign${mantissa}e$expText"
        }
        val fixed = when {
            scale <= 0 -> digits + "0".repeat(-scale) + ".0"
            digits.length > scale -> digits.substring(0, digits.length - scale) + "." + digits.substring(digits.length - scale)
            else -> "0." + "0".repeat(scale - digits.length) + digits
        }
        return sign + fixed
    }
}

// ---------------------------------------------------------------------------
// Small strict JSON/hex helpers shared by the v2 codecs (internal to module).
// ---------------------------------------------------------------------------

internal fun jsonObjectToMap(obj: JSONObject): Map<String, Any?> {
    val out = LinkedHashMap<String, Any?>()
    val iterator = obj.keys()
    while (iterator.hasNext()) {
        val key = iterator.next()
        out[key] = plainJson(obj.opt(key))
    }
    return out
}

internal fun jsonArrayToList(array: JSONArray): List<Any?> =
    (0 until array.length()).map { plainJson(array.opt(it)) }

internal fun plainJson(value: Any?): Any? = when (value) {
    null, JSONObject.NULL -> null
    is JSONObject -> jsonObjectToMap(value)
    is JSONArray -> jsonArrayToList(value)
    is Number, is String, is Boolean -> value
    else -> value.toString()
}

internal fun isLowerHex(text: String, length: Int): Boolean =
    text.length == length && text.all { it in '0'..'9' || it in 'a'..'f' }
