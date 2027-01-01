package com.projectlethe.app.core

import org.json.JSONArray
import org.json.JSONObject

/**
 * org.json -> plain Kotlin maps/lists, so the protocol's canonical encoder
 * (not org.json's key ordering) decides the signed bytes.
 */
internal fun JSONObject.toPlainMap(): Map<String, Any?> {
    val out = LinkedHashMap<String, Any?>()
    val iterator = keys()
    while (iterator.hasNext()) {
        val key = iterator.next()
        out[key] = plainValue(opt(key))
    }
    return out
}

internal fun JSONArray.toPlainList(): List<Any?> =
    (0 until length()).map { plainValue(opt(it)) }

private fun plainValue(value: Any?): Any? = when (value) {
    null, JSONObject.NULL -> null
    is JSONObject -> value.toPlainMap()
    is JSONArray -> value.toPlainList()
    is Number, is String, is Boolean -> value
    else -> value.toString()
}

