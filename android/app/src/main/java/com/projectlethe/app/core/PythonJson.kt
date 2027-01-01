package com.projectlethe.app.core

import java.math.BigDecimal
import java.math.BigInteger

/**
 * Byte-compatible JSON encoder for the protocol's Python reference formats.
 *
 * LETHE signs JSON produced by Python's `json.dumps`:
 *  - Tap metadata: `json.dumps(meta, sort_keys=True)` -> ASCII escaped, keys
 *    sorted, default separators (", " and ": ").
 *  - PCCP canonical preimage: `json.dumps(obj, sort_keys=True,
 *    separators=(",", ":"))` -> compact, keys sorted.
 *
 * Only JSON-shaped values are accepted. The protocol uses strings, integers,
 * booleans, null and `trust_score` (rounded to three decimals). Non-ASCII
 * strings are escaped exactly like Python's ensure_ascii=True output.
 */
object PythonJson {
    fun encode(value: Any?, sortKeys: Boolean = true, compact: Boolean = false): String {
        val sb = StringBuilder()
        write(sb, value, sortKeys, compact)
        return sb.toString()
    }

    private fun write(sb: StringBuilder, value: Any?, sortKeys: Boolean, compact: Boolean) {
        when (value) {
            null -> sb.append("null")
            is String -> writeString(sb, value)
            is Boolean -> sb.append(if (value) "true" else "false")
            is Int, is Long, is Short, is Byte, is BigInteger -> sb.append(value.toString())
            is Double -> sb.append(formatFloat(value))
            is Float -> sb.append(formatFloat(value.toDouble()))
            is BigDecimal -> sb.append(value.toPlainString())
            is Map<*, *> -> {
                val itemSep = if (compact) "," else ", "
                val keySep = if (compact) ":" else ": "
                val entries = value.entries.map { entry ->
                    val key = entry.key as? String
                        ?: throw IllegalArgumentException("JSON object keys must be strings")
                    key to entry.value
                }.let { list ->
                    if (sortKeys) list.sortedBy { it.first } else list
                }
                sb.append('{')
                entries.forEachIndexed { index, (key, v) ->
                    if (index > 0) sb.append(itemSep)
                    writeString(sb, key)
                    sb.append(keySep)
                    write(sb, v, sortKeys, compact)
                }
                sb.append('}')
            }
            is List<*> -> {
                val itemSep = if (compact) "," else ", "
                sb.append('[')
                value.forEachIndexed { index, item ->
                    if (index > 0) sb.append(itemSep)
                    write(sb, item, sortKeys, compact)
                }
                sb.append(']')
            }
            is Array<*> -> write(sb, value.toList(), sortKeys, compact)
            else -> throw IllegalArgumentException(
                "unsupported JSON value type: ${value::class.java.name}"
            )
        }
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
     * Python's repr for floats is a shortest round-trip representation. The
     * protocol's signed floats are `trust_score` values rounded to 3 decimal
     * places in [0, 1], for which JVM Double.toString matches Python. We still
     * normalise a trailing `.0` so integral doubles serialize as `1.0`.
     */
    private fun formatFloat(value: Double): String {
        if (value.isNaN()) return "NaN"
        if (value == Double.POSITIVE_INFINITY) return "Infinity"
        if (value == Double.NEGATIVE_INFINITY) return "-Infinity"
        val text = java.lang.Double.toString(value)
        // Keep JVM style; every signed float in LETHE v1 is in the range
        // 0.0..1.0 with at most three decimal places, where it agrees with
        // CPython's repr. This guard makes the limitation explicit.
        if (text.contains('E') || text.contains('e')) {
            val plain = BigDecimal(text).stripTrailingZeros().toPlainString()
            return if (plain.contains('.')) plain else "$plain.0"
        }
        return text
    }

    /**
     * Round a trust score the way the reference's `round(value, 3)` does for
     * values in the admission range. HALF_EVEN mirrors Python's rounding.
     */
    fun roundTrustScore(value: Double): Double {
        if (!value.isFinite()) throw IllegalArgumentException("trust score must be finite")
        return BigDecimal(value).setScale(3, java.math.RoundingMode.HALF_EVEN).toDouble()
    }
}

