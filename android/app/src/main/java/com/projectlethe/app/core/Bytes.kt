package com.projectlethe.app.core

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Small byte helpers shared by the protocol core. */
internal val secureRandom = SecureRandom()

fun ByteArray.toHex(): String {
    val out = CharArray(size * 2)
    for (i in indices) {
        val v = this[i].toInt() and 0xFF
        out[i * 2] = HEX[v ushr 4]
        out[i * 2 + 1] = HEX[v and 0x0F]
    }
    return String(out)
}

private val HEX = "0123456789abcdef".toCharArray()

fun String.hexToBytes(): ByteArray {
    if (length % 2 != 0) throw IllegalArgumentException("hex string must have an even length")
    val out = ByteArray(length / 2)
    for (i in out.indices) {
        val hi = Character.digit(this[i * 2], 16)
        val lo = Character.digit(this[i * 2 + 1], 16)
        if (hi < 0 || lo < 0) throw IllegalArgumentException("invalid hex character")
        out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
}

fun ByteArray.toBase64(): String = Base64.getEncoder().encodeToString(this)

fun String.base64ToBytes(): ByteArray = Base64.getDecoder().decode(this)

fun ByteArray.sha256(): ByteArray = MessageDigest.getInstance("SHA-256").digest(this)

fun ByteArray.sha256Hex(): String = sha256().toHex()

/** HMAC-SHA256 over a label/payload; used for the session-key-authenticated flight receipt. */
fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(key, "HmacSHA256"))
    return mac.doFinal(data)
}

fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

/** Best-effort wipe of a mutable buffer. JVM/GC copies cannot be controlled. */
fun wipe(vararg buffers: ByteArray?) {
    for (b in buffers) {
        if (b != null) b.fill(0)
    }
}
