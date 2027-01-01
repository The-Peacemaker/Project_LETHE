package com.projectlethe.app.core

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Phase 9: the self-wiping key slot.
 *
 * Reference binary layout (68 bytes for a 32-byte key):
 *   header = >QIQQII: magic, created, views, max_views, expires_at, key_len
 *   blob   = header(36) || key(32)
 *
 * Semantics follow the paper's v1 reference exactly: tryView() grants and
 * increments while live and under budget; the next over-budget (or expired)
 * attempt destroys the key, zeroes the slot, and raises AccessError with the
 * famous line. Destruction is therefore lazy in this core class. The Android
 * app calls destroyIfConsumed() immediately after delivering the final
 * permitted view, which is an app-layer eager-erasure choice documented in
 * docs/SECURITY.md.
 */
class KeySlot(
    val created: Long,
    val maxViews: Long,
    val expiresAt: Long?,
    key: ByteArray,
    initialViews: Long = 0L,
    private val persist: (ByteArray) -> Unit = {},
    private val onDestroy: () -> Unit = {},
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L }
) {
    private var keyBytes: ByteArray = key.copyOf()
    private var destroyConfirmed: Boolean = false
    var views: Long = initialViews
        private set

    init {
        if (this.keyBytes.size != 32) {
            throw LetheException.AccessError("key slot requires a 32-byte key")
        }
        if (maxViews < 0) {
            throw LetheException.AccessError("key slot max_views must not be negative")
        }
        persist(toBlob())
    }

    /** True while a 32-byte, non-zero key is still held. */
    val live: Boolean
        get() = keyBytes.size == 32 && keyBytes.any { it != 0.toByte() }

    val isExhausted: Boolean get() = views >= maxViews

    val viewsRemaining: Long get() = (maxViews - views).coerceAtLeast(0L)

    fun snapshot(): KeySlotSnapshot = KeySlotSnapshot(
        created = created,
        views = views,
        maxViews = maxViews,
        expiresAt = expiresAt,
        live = live,
        keyLength = keyBytes.size
    )

    /** Serialize the reference KeySlot blob. Contains the raw key. */
    fun toBlob(): ByteArray {
        val buffer = ByteBuffer.allocate(HEADER_BYTES + keyBytes.size).order(ByteOrder.BIG_ENDIAN)
        buffer.putLong(MAGIC)
        buffer.putInt((created and 0xFFFFFFFFL).toInt())
        buffer.putLong(views)
        buffer.putLong(maxViews)
        buffer.putInt(((expiresAt ?: 0L) and 0xFFFFFFFFL).toInt())
        buffer.putInt(keyBytes.size)
        if (keyBytes.isNotEmpty()) buffer.put(keyBytes)
        return buffer.array()
    }

    /**
     * Consume one view. On an expired or exhausted slot the key is destroyed
     * before AccessError is raised. Never returns the key after destruction.
     */
    @Synchronized
    fun tryView(nowOverride: Long? = null): ByteArray {
        if (!live) {
            if (!destroyConfirmed && !destroy()) {
                throw LetheException.StorageError(
                    "key destruction could not be confirmed; retry cleanup before treating the slot as destroyed"
                )
            }
            throw LetheException.AccessError(ACCESS_DENIED)
        }
        val now = nowOverride ?: clock()
        if (expiresAt != null && now > expiresAt) {
            if (!destroy()) {
                throw LetheException.StorageError(
                    "policy expired, but key destruction could not be confirmed; slot left for retry"
                )
            }
            throw LetheException.AccessError("policy expired -- $ACCESS_DENIED")
        }
        if (views >= maxViews) {
            if (!destroy()) {
                throw LetheException.StorageError(
                    "view budget exhausted, but key destruction could not be confirmed; slot left for retry"
                )
            }
            throw LetheException.AccessError(ACCESS_DENIED)
        }
        views += 1
        persist(toBlob())
        return keyBytes.copyOf()
    }

    /**
     * App-layer eager policy: call after a successful view delivery. If the
     * budget is exhausted (or expiry has passed), destroy immediately instead
     * of waiting for the next tryView() attempt. Core tryView() remains lazy.
     */
    @Synchronized
    fun destroyIfConsumed(nowOverride: Long? = null): Boolean {
        if (destroyConfirmed) return true
        if (!live) return destroy()
        val now = nowOverride ?: clock()
        val expired = expiresAt != null && now > expiresAt
        return if (views >= maxViews || expired) destroy() else true
    }

    /**
     * Wipe the in-memory key, then hand off to the host to overwrite/unlink
     * its persisted copy. Returns true only if the host reports that persisted
     * key destruction was confirmed. A false result means callers must NOT
     * claim the key was destroyed; the slot remains for retry.
     */
    @Synchronized
    fun destroy(): Boolean {
        if (destroyConfirmed) return true
        if (keyBytes.isNotEmpty()) {
            wipe(keyBytes)
            keyBytes = ByteArray(0)
        }
        return try {
            onDestroy()
            destroyConfirmed = true
            true
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        const val MAGIC = 0x4C45544845L // "LETHE" in an unsigned 64-bit field
        const val HEADER_BYTES = 36
        const val KEY_BYTES = 32
        const val TOTAL_BYTES = HEADER_BYTES + KEY_BYTES

        /**
         * Load a reference KeySlot blob. Bad magic, wrong key length or a
         * truncated blob fail closed with AccessError.
         */
        fun load(
            blob: ByteArray,
            persist: (ByteArray) -> Unit = {},
            onDestroy: () -> Unit = {},
            clock: () -> Long = { System.currentTimeMillis() / 1000L }
        ): KeySlot {
            if (blob.size < HEADER_BYTES) {
                throw LetheException.AccessError("key slot corrupted -- refusing to open")
            }
            val buffer = ByteBuffer.wrap(blob).order(ByteOrder.BIG_ENDIAN)
            val magic = buffer.long
            if (magic != MAGIC) {
                throw LetheException.AccessError("key slot corrupted -- refusing to open")
            }
            val created = Integer.toUnsignedLong(buffer.int)
            val views = buffer.long
            val maxViews = buffer.long
            val expiresRaw = Integer.toUnsignedLong(buffer.int)
            val keyLen = buffer.int
            if (keyLen != KEY_BYTES || blob.size < HEADER_BYTES + keyLen) {
                throw LetheException.AccessError("key slot corrupted -- refusing to open")
            }
            val key = blob.copyOfRange(HEADER_BYTES, HEADER_BYTES + keyLen)
            return KeySlot(
                created = created,
                maxViews = maxViews,
                expiresAt = if (expiresRaw == 0L) null else expiresRaw,
                key = key,
                initialViews = views,
                persist = persist,
                onDestroy = onDestroy,
                clock = clock
            )
        }
    }
}

data class KeySlotSnapshot(
    val created: Long,
    val views: Long,
    val maxViews: Long,
    val expiresAt: Long?,
    val live: Boolean,
    val keyLength: Int
)
