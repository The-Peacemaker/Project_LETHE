package com.projectlethe.app.selftest

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.KeySlot
import com.projectlethe.app.core.LetheDevice
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.Transfer
import com.projectlethe.app.core.TransferStats
import com.projectlethe.app.core.toHex
import com.projectlethe.app.data.PocIssuer
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.file.Files

/** One deterministic check result, shared by JVM unit tests and Developer mode. */
data class CheckResult(
    val id: Int,
    val name: String,
    val passed: Boolean,
    val detail: String,
    val durationMs: Long
)

data class SuiteResult(
    val title: String,
    val results: List<CheckResult>
) {
    val passed: Int get() = results.count { it.passed }
    val failed: Int get() = results.count { !it.passed }
    val total: Int get() = results.size
    val ok: Boolean get() = failed == 0 && results.isNotEmpty()
}

internal fun newDevice(
    name: String,
    clock: () -> Long = { System.currentTimeMillis() / 1000L },
    seed: ByteArray = Crypto.generateEd25519Seed()
): LetheDevice {
    val identity = SoftwareIdentity(seed)
    val ring = PocIssuer.provisionRing(identity.publicKey, "recovery-$name")
    return LetheDevice(name, identity, ring, PocIssuer.publicKey, clock)
}

internal fun validMeta(
    sender: String,
    receiver: String = "bob",
    trust: Double = 1.0,
    ts: Long = System.currentTimeMillis() / 1000L,
    sessionHex: String = Crypto.randomBytes(16).toHex()
): Map<String, Any?> = linkedMapOf(
    "receiver" to receiver,
    "sender" to sender,
    "session" to sessionHex,
    "ts" to ts,
    "trust_score" to trust
)

internal fun nowSeconds(): Long = System.currentTimeMillis() / 1000L

internal fun seededIdentity(seedHex: String): SoftwareIdentity =
    SoftwareIdentity(seedHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray())

internal fun ringFor(identity: SoftwareIdentity, recoveryCode: String = "recovery-test"): Ring =
    PocIssuer.provisionRing(identity.publicKey, recoveryCode)

internal fun withTempDir(workDir: File, prefix: String, block: (File) -> Unit) {
    workDir.mkdirs()
    val dir = Files.createTempDirectory(workDir.toPath(), "$prefix-").toFile()
    try {
        block(dir)
    } finally {
        dir.deleteRecursively()
    }
}

internal fun deleteTree(file: File) {
    if (file.exists()) file.deleteRecursively()
}

internal data class SealedBytes(val ciphertext: ByteArray, val stats: TransferStats)

internal fun sealBytes(key: ByteArray, plaintext: ByteArray): SealedBytes {
    val out = ByteArrayOutputStream()
    val stats = Transfer(key).seal(ByteArrayInputStream(plaintext), out)
    return SealedBytes(out.toByteArray(), stats)
}

internal fun newSlot(
    dir: File,
    key: ByteArray,
    maxViews: Long,
    expiresAt: Long? = null,
    created: Long = nowSeconds(),
    clock: () -> Long = { nowSeconds() }
): Pair<KeySlot, File> {
    dir.mkdirs()
    val file = File(dir, "slot")
    val slot = KeySlot(
        created = created,
        maxViews = maxViews,
        expiresAt = expiresAt,
        key = key,
        persist = { file.writeBytes(it) },
        onDestroy = {
            file.writeBytes(ByteArray(64))
            file.delete()
        },
        clock = clock
    )
    return slot to file
}

internal fun expectThrows(
    label: String,
    expected: Class<out Throwable>? = null,
    block: () -> Unit
) {
    try {
        block()
    } catch (t: Throwable) {
        if (expected != null && !expected.isInstance(t)) {
            throw AssertionError("$label rejected with unexpected ${t::class.java.simpleName}: ${t.message}")
        }
        return
    }
    throw AssertionError("$label was accepted")
}

internal fun assertTrue(condition: Boolean, message: String) {
    if (!condition) throw AssertionError(message)
}

internal fun requireContains(message: String?, needle: String, label: String) {
    if (message == null || !message.contains(needle)) {
        throw AssertionError("$label: expected message containing '$needle', got '${message ?: "<null>"}'")
    }
}

internal fun failClosed(block: () -> Unit): String {
    try {
        block()
    } catch (e: LetheException) {
        return e.message ?: e::class.java.simpleName
    }
    throw AssertionError("operation was accepted instead of failing closed")
}
