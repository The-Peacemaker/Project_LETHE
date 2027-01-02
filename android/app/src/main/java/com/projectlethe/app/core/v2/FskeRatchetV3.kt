package com.projectlethe.app.core.v2

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.X25519KeyPair
import com.projectlethe.app.core.constantTimeEquals
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.hmacSha256
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.wipe
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

/**
 * LETHE v3 Forward-Secure Session Key Evolution (FSKE) ratchet constants.
 *
 * The v2 schedule (`V2.MASTER`/`MANIFEST`/`RECEIPT`/`FSKE`) is untouched and
 * remains the legacy wire/vector format. v3 is a new, explicitly negotiated
 * schedule (`fske_ratchet_v3`) authenticated in the signed PCCP envelope; a v3
 * envelope/package can never be confused with a legacy v2 one.
 *
 * Exact v3 schedule (all HKDF-SHA256, salt = sessionId unless noted):
 *
 *   master       = HKDF(shared, sessionId, "LETHE:v2:master", 32)     # transient
 *   chainRoot    = HKDF(master, sessionId,
 *                       "LETHE:v3:FSKE:root" || BE32(totalChunks), 32)
 *   manifestKey  = HKDF(chainRoot, sessionId, "LETHE:v3:manifest", 32)
 *   receiptKey   = HKDF(master, sessionId,
 *                       "LETHE:v3:receipt" || BE32(1), 32)            # dir 1 r2s
 *
 * Per chunk i in 0..N-1 (chain state K_0 = chainRoot):
 *
 *   chunkKey_i   = HKDF(K_i, sessionId,
 *                       "LETHE:v3:FSKE:chunk" || BE32(i) ||
 *                       BE32(totalChunks) || BE32(0), 32)             # dir 0 s2r
 *   K_{i+1}      = HKDF(K_i, sessionId,
 *                       "LETHE:v3:FSKE:next" || BE32(i+1) ||
 *                       BE32(totalChunks), 32)
 *
 * K_i and chunkKey_i are wiped after each chunk; after the final chunk K_N is
 * wiped as well. The v3 chunk AAD uses `LETHE:v3:AAD` and the v3 frame starts
 * with version byte 0x03. v3 manifest/receipt MACs use v3 domains.
 *
 * Persistence / honest security property: the v3 KeySlot stores `chainRoot`
 * (never the master key). Deriving `manifestKey` from `chainRoot` lets the
 * vault verify/open a package with only the slot key. Every permitted view
 * re-derives the chain from the persisted chainRoot and wipes chain state and
 * per-chunk keys as it streams, so multi-view policies keep working, but a
 * compromise of the stored chainRoot before the final view exposes all chunks
 * of that package (standard one-way-ratchet limitation). After chunk i has
 * been processed, compromise of the live chain state K_{i+1} does not reveal
 * chunks 0..i. This is best-effort JVM memory wiping, not a hardware guarantee.
 */
object V3 {
    const val SCHEDULE_RATCHET = "fske_ratchet_v3"

    const val FRAME_VERSION = 0x03
    const val DIR_SENDER_TO_RECEIVER = 0
    const val DIR_RECEIVER_TO_SENDER = 1

    // Domain separation strings (exact bytes).
    /** v3 intentionally reuses the v2 master derivation domain from the shared secret. */
    const val MASTER = "LETHE:v2:master"
    const val FSKE_ROOT = "LETHE:v3:FSKE:root"
    const val FSKE_CHUNK = "LETHE:v3:FSKE:chunk"
    const val FSKE_NEXT = "LETHE:v3:FSKE:next"
    const val MANIFEST = "LETHE:v3:manifest"
    const val RECEIPT = "LETHE:v3:receipt"
    const val AAD = "LETHE:v3:AAD"

    // AOTBC extra verification round (D-AOTBC).
    const val EXTRA = "LETHE-EXTRA-v3"
    const val EXTRA_TRANSCRIPT = "LETHE:v3:extra-transcript"
    const val EXTRA_MASTER = "LETHE:v3:master"
    const val TAP_EXTRA_TAG = "tap_extra"
    const val EXTRA_VERSION = 3
    const val MAX_EXTRA_ROUNDS = 2
    const val EXTRA_MIN = V2.AOTBC_MIN

    val MASTER_BYTES: ByteArray get() = V2.ascii(MASTER)
    val FSKE_ROOT_BYTES: ByteArray get() = V2.ascii(FSKE_ROOT)
    val FSKE_CHUNK_BYTES: ByteArray get() = V2.ascii(FSKE_CHUNK)
    val FSKE_NEXT_BYTES: ByteArray get() = V2.ascii(FSKE_NEXT)
    val MANIFEST_BYTES: ByteArray get() = V2.ascii(MANIFEST)
    val RECEIPT_BYTES: ByteArray get() = V2.ascii(RECEIPT)
    val AAD_BYTES: ByteArray get() = V2.ascii(AAD)
    val EXTRA_BYTES: ByteArray get() = V2.ascii(EXTRA)
    val EXTRA_TRANSCRIPT_BYTES: ByteArray get() = V2.ascii(EXTRA_TRANSCRIPT)
    val EXTRA_MASTER_BYTES: ByteArray get() = V2.ascii(EXTRA_MASTER)

    fun isSupportedSchedule(schedule: String?): Boolean =
        schedule == null || schedule == SCHEDULE_RATCHET

    fun requireSupportedSchedule(schedule: String?) {
        if (!isSupportedSchedule(schedule)) {
            throw LetheException.PolicyError("unsupported key schedule: $schedule")
        }
    }

    /**
     * Master-key HKDF info. Without an extra round this is the unchanged
     * `LETHE:v2:master` domain used by the existing v3 vectors. When an
     * AOTBC extra round was required the 32-byte extra transcript hash is
     * bound: `LETHE:v3:master || extraHash(32)`.
     */
    fun masterInfo(extraHash: ByteArray?): ByteArray {
        if (extraHash == null) return V2.MASTER_BYTES
        if (extraHash.size != 32) {
            throw LetheException.CryptoError("extra transcript hash must be 32 bytes")
        }
        return V2.concat(EXTRA_MASTER_BYTES, extraHash)
    }

    /**
     * Ordered transcript hash over accepted TapExtra canonical bytes:
     * `SHA256("LETHE:v3:extra-transcript" || 0x00 || BE32(count) || LP(canon_i)...)`.
     * Callers must supply all tap1-owner extras in round order first, then all
     * tap2-owner extras in round order, so both sides derive identical bytes.
     */
    fun extraTranscriptHash(canonExtras: List<ByteArray>): ByteArray {
        if (canonExtras.isEmpty()) {
            throw LetheException.TapError("at least one canon extra message is required")
        }
        val out = ByteArrayOutputStream()
        out.write(EXTRA_TRANSCRIPT_BYTES)
        out.write(0)
        out.write(V2.be32(canonExtras.size))
        for (canon in canonExtras) {
            if (canon.isEmpty()) throw LetheException.TapError("canon extra message must not be empty")
            out.write(V2.lp(canon))
        }
        return out.toByteArray().sha256()
    }
}

/**
 * v3 session key set. Deliberately holds no master key: only the transient
 * derivation keeps master, and the chain root, manifest key and directional
 * receipt key are retained for the live session.
 */
data class SessionKeysV3(
    val chainRoot: ByteArray,
    val manifestKey: ByteArray,
    val receiptKey: ByteArray,
    val sessionId: ByteArray,
    val totalChunks: Int
) {
    init {
        if (chainRoot.size != V2.KEY_BYTES) throw LetheException.CryptoError("chainRoot must be 32 bytes")
        if (manifestKey.size != V2.KEY_BYTES) throw LetheException.CryptoError("manifestKey must be 32 bytes")
        if (receiptKey.size != V2.KEY_BYTES) throw LetheException.CryptoError("receiptKey must be 32 bytes")
        if (sessionId.size != V2.SESSION_ID_BYTES) throw LetheException.CryptoError("sessionId must be 16 bytes")
        if (totalChunks < 0) throw LetheException.CryptoError("totalChunks must not be negative")
        if (chainRoot.all { it == 0.toByte() }) throw LetheException.CryptoError("chainRoot must not be all zero")
        if (receiptKey.all { it == 0.toByte() }) throw LetheException.CryptoError("receiptKey must not be all zero")
    }

    fun wiped(): Boolean {
        wipe(chainRoot, manifestKey, receiptKey, sessionId)
        return isWiped
    }

    val isWiped: Boolean
        get() = chainRoot.all { it == 0.toByte() } &&
            manifestKey.all { it == 0.toByte() } &&
            receiptKey.all { it == 0.toByte() } &&
            sessionId.all { it == 0.toByte() }
}

object KeysV3 {
    private fun requireSession(sessionId: ByteArray) {
        if (sessionId.size != V2.SESSION_ID_BYTES) {
            throw LetheException.CryptoError("session id must be 16 bytes")
        }
    }

    private fun requireTotal(totalChunks: Int) {
        if (totalChunks < 0) throw LetheException.CryptoError("totalChunks must not be negative")
    }

    private fun requireKey(key: ByteArray, name: String) {
        if (key.size != V2.KEY_BYTES) throw LetheException.CryptoError("$name must be 32 bytes")
    }

    /** chainRoot = HKDF(master, sessionId, "LETHE:v3:FSKE:root" || BE32(total), 32). */
    fun chainRoot(masterKey: ByteArray, sessionId: ByteArray, totalChunks: Int): ByteArray {
        requireKey(masterKey, "masterKey")
        requireSession(sessionId)
        requireTotal(totalChunks)
        val info = V2.concat(V3.FSKE_ROOT_BYTES, V2.be32(totalChunks))
        return try {
            Crypto.hkdfSha256(masterKey, sessionId, info, V2.KEY_BYTES)
        } finally {
            wipe(info)
        }
    }

    /** manifestKey = HKDF(chainRoot, sessionId, "LETHE:v3:manifest", 32). */
    fun manifestKey(chainRoot: ByteArray, sessionId: ByteArray): ByteArray {
        requireKey(chainRoot, "chainRoot")
        requireSession(sessionId)
        return Crypto.hkdfSha256(chainRoot, sessionId, V3.MANIFEST_BYTES, V2.KEY_BYTES)
    }

    /** Directional r2s receipt key = HKDF(master, sessionId, "LETHE:v3:receipt" || BE32(1), 32). */
    fun receiptKey(masterKey: ByteArray, sessionId: ByteArray): ByteArray {
        requireKey(masterKey, "masterKey")
        requireSession(sessionId)
        val info = V2.concat(V3.RECEIPT_BYTES, V2.be32(V3.DIR_RECEIVER_TO_SENDER))
        return try {
            Crypto.hkdfSha256(masterKey, sessionId, info, V2.KEY_BYTES)
        } finally {
            wipe(info)
        }
    }

    /**
     * Derive the complete v3 session key set from the transient master key.
     * The caller remains responsible for wiping [masterKey].
     */
    fun deriveFromMaster(masterKey: ByteArray, sessionId: ByteArray, totalChunks: Int): SessionKeysV3 {
        requireKey(masterKey, "masterKey")
        requireSession(sessionId)
        requireTotal(totalChunks)
        val root = chainRoot(masterKey, sessionId, totalChunks)
        val manifest = manifestKey(root, sessionId)
        val receipt = receiptKey(masterKey, sessionId)
        return SessionKeysV3(root, manifest, receipt, sessionId.copyOf(), totalChunks)
    }

    /** v3 transient master key (v2 domain when no extra round; v3 master + transcript hash otherwise). */
    fun masterKey(shared: ByteArray, sessionId: ByteArray, extraHash: ByteArray? = null): ByteArray {
        requireKey(shared, "shared secret")
        requireSession(sessionId)
        return Crypto.hkdfSha256(shared, sessionId, V3.masterInfo(extraHash), V2.KEY_BYTES)
    }

    /** v3 schedule from a 32-byte X25519 shared secret; wipes the transient master. */
    fun derive(
        shared: ByteArray,
        sessionId: ByteArray,
        totalChunks: Int,
        extraHash: ByteArray? = null
    ): SessionKeysV3 {
        requireKey(shared, "shared secret")
        requireSession(sessionId)
        requireTotal(totalChunks)
        val master = masterKey(shared, sessionId, extraHash)
        return try {
            deriveFromMaster(master, sessionId, totalChunks)
        } finally {
            wipe(master)
        }
    }

    /** Convenience: X25519 agreement then v3 derivation, wiping shared. */
    fun derive(
        ephemeral: X25519KeyPair,
        peerPublicKey: ByteArray,
        sessionId: ByteArray,
        totalChunks: Int,
        extraHash: ByteArray? = null
    ): SessionKeysV3 {
        val shared = Crypto.x25519Shared(ephemeral.privateKey, peerPublicKey)
        return try {
            derive(shared, sessionId, totalChunks, extraHash)
        } finally {
            wipe(shared)
        }
    }

    /** Direction-specific chunk key under chain state K_i (direction 0 = sender->receiver). */
    fun chunkKey(
        chainState: ByteArray,
        sessionId: ByteArray,
        index: Int,
        totalChunks: Int,
        direction: Int = V3.DIR_SENDER_TO_RECEIVER
    ): ByteArray {
        requireKey(chainState, "chain state")
        requireSession(sessionId)
        if (totalChunks < 0) throw LetheException.CryptoError("totalChunks must not be negative")
        if (index < 0 || index >= totalChunks) {
            throw LetheException.CryptoError("chunk index $index out of range for totalChunks $totalChunks")
        }
        if (direction != V3.DIR_SENDER_TO_RECEIVER && direction != V3.DIR_RECEIVER_TO_SENDER) {
            throw LetheException.CryptoError("unsupported direction $direction")
        }
        val info = V2.concat(
            V3.FSKE_CHUNK_BYTES,
            V2.be32(index),
            V2.be32(totalChunks),
            V2.be32(direction)
        )
        return try {
            Crypto.hkdfSha256(chainState, sessionId, info, V2.KEY_BYTES)
        } finally {
            wipe(info)
        }
    }

    /** One-way ratchet step: K_next = HKDF(K, sessionId, "next" || BE32(nextIndex) || BE32(total)). */
    fun nextChainState(chainState: ByteArray, sessionId: ByteArray, nextIndex: Int, totalChunks: Int): ByteArray {
        requireKey(chainState, "chain state")
        requireSession(sessionId)
        if (totalChunks < 0) throw LetheException.CryptoError("totalChunks must not be negative")
        if (nextIndex < 0 || nextIndex > totalChunks) {
            throw LetheException.CryptoError("next chain index $nextIndex out of range for totalChunks $totalChunks")
        }
        val info = V2.concat(V3.FSKE_NEXT_BYTES, V2.be32(nextIndex), V2.be32(totalChunks))
        return try {
            Crypto.hkdfSha256(chainState, sessionId, info, V2.KEY_BYTES)
        } finally {
            wipe(info)
        }
    }

    /** Test/vector helper: K_0..K_N (length totalChunks + 1). Caller must wipe. */
    fun chainStates(chainRoot: ByteArray, sessionId: ByteArray, totalChunks: Int): List<ByteArray> {
        requireKey(chainRoot, "chainRoot")
        requireSession(sessionId)
        requireTotal(totalChunks)
        val states = ArrayList<ByteArray>(totalChunks + 1)
        var state = chainRoot.copyOf()
        states += state.copyOf()
        try {
            for (i in 0 until totalChunks) {
                val next = nextChainState(state, sessionId, i + 1, totalChunks)
                wipe(state)
                state = next
                states += state.copyOf()
            }
            return states
        } finally {
            wipe(state)
        }
    }
}

/**
 * Streaming one-way FSKE ratchet. Owns an internal chain state buffer; each
 * call to [sealNext]/[openNext] derives one direction-specific chunk key,
 * wipes it, advances the chain, and wipes the previous chain state. After the
 * final chunk (or [finalize]/[close]) the internal state is zeroed and further
 * calls fail.
 */
class FskeRatchetV3 private constructor(
    initialChainState: ByteArray,
    sessionId: ByteArray,
    val totalChunks: Int,
    val direction: Int
) : AutoCloseable {
    private val salt: ByteArray = sessionId.copyOf()
    private var state: ByteArray = initialChainState.copyOf()
    var index: Int = 0
        private set
    private var finalized: Boolean = totalChunks == 0
    private var closed: Boolean = false

    // Test observability for wipe behavior (no key material retained).
    internal var lastChunkKeyWiped: Boolean = true
        private set
    internal var lastOldStateWiped: Boolean = true
        private set
    internal var chunkKeysWiped: Int = 0
        private set

    init {
        if (initialChainState.size != V2.KEY_BYTES) throw LetheException.CryptoError("chain state must be 32 bytes")
        if (sessionId.size != V2.SESSION_ID_BYTES) throw LetheException.CryptoError("session id must be 16 bytes")
        if (totalChunks < 0) throw LetheException.CryptoError("totalChunks must not be negative")
        if (direction != V3.DIR_SENDER_TO_RECEIVER && direction != V3.DIR_RECEIVER_TO_SENDER) {
            throw LetheException.CryptoError("unsupported direction $direction")
        }
        if (totalChunks == 0) {
            wipe(state)
        }
    }

    /** Current chain state snapshot copy for tests/vector checks. Caller must wipe. */
    internal fun stateCopy(): ByteArray = state.copyOf()

    val isFinalized: Boolean get() = finalized

    /** True once the final chunk was processed/closed and the chain state is zeroed. */
    val isWiped: Boolean get() = finalized && state.all { it == 0.toByte() }

    val remaining: Int get() = (totalChunks - index).coerceAtLeast(0)

    fun nonceFor(chunkIndex: Int = index): ByteArray = TransferV3.chunkNonce(salt, chunkIndex)

    private fun requireActive() {
        if (closed) throw LetheException.TransferError("ratchet already closed and wiped")
        if (finalized || index >= totalChunks) {
            throw LetheException.TransferError("ratchet exhausted -- no chunk state remains")
        }
    }

    fun sealNext(plaintext: ByteArray, aad: ByteArray): ByteArray {
        requireActive()
        val chunkKey = KeysV3.chunkKey(state, salt, index, totalChunks, direction)
        val nonce = nonceFor(index)
        val sealed: ByteArray
        try {
            sealed = try {
                Crypto.aesGcmSeal(chunkKey, nonce, plaintext, aad)
            } catch (e: LetheException.CryptoError) {
                throw LetheException.TransferError("AES-GCM encryption failed", e)
            }
        } catch (e: Throwable) {
            // Fail closed: wipe all ratchet state on any failure.
            wipe(chunkKey)
            lastChunkKeyWiped = chunkKey.all { it == 0.toByte() }
            chunkKeysWiped += 1
            finalize()
            throw e
        }
        wipe(chunkKey)
        lastChunkKeyWiped = chunkKey.all { it == 0.toByte() }
        chunkKeysWiped += 1
        advance()
        return sealed
    }

    fun openNext(sealed: ByteArray, aad: ByteArray): ByteArray {
        requireActive()
        val chunkKey = KeysV3.chunkKey(state, salt, index, totalChunks, direction)
        val nonce = nonceFor(index)
        val plaintext: ByteArray
        try {
            plaintext = try {
                Crypto.aesGcmOpen(chunkKey, nonce, sealed, aad)
            } catch (e: LetheException.CryptoError) {
                throw LetheException.TransferError("chunk tag failed -- file was tampered in flight", e)
            }
        } catch (e: Throwable) {
            wipe(chunkKey)
            lastChunkKeyWiped = chunkKey.all { it == 0.toByte() }
            chunkKeysWiped += 1
            finalize()
            throw e
        }
        wipe(chunkKey)
        lastChunkKeyWiped = chunkKey.all { it == 0.toByte() }
        chunkKeysWiped += 1
        advance()
        return plaintext
    }

    private fun advance() {
        val oldState = state
        val nextIndex = index + 1
        val next = try {
            KeysV3.nextChainState(oldState, salt, nextIndex, totalChunks)
        } catch (e: Throwable) {
            wipe(oldState)
            lastOldStateWiped = oldState.all { it == 0.toByte() }
            finalize()
            throw e
        } finally {
            wipe(oldState)
            lastOldStateWiped = oldState.all { it == 0.toByte() }
        }
        state = next
        index = nextIndex
        if (index >= totalChunks) {
            // Final chunk: wipe K_N immediately; no live chain state remains.
            wipe(state)
            finalized = true
        }
    }

    /** Wipe the remaining chain state (idempotent). Safe to call on error paths. */
    fun finalize() {
        if (!finalized) wipe(state)
        finalized = true
    }

    override fun close() {
        finalize()
        wipe(salt)
        closed = true
    }

    companion object {
        fun forSeal(chainRoot: ByteArray, sessionId: ByteArray, totalChunks: Int): FskeRatchetV3 =
            FskeRatchetV3(chainRoot, sessionId, totalChunks, V3.DIR_SENDER_TO_RECEIVER)

        fun forOpen(chainRoot: ByteArray, sessionId: ByteArray, totalChunks: Int): FskeRatchetV3 =
            FskeRatchetV3(chainRoot, sessionId, totalChunks, V3.DIR_SENDER_TO_RECEIVER)

        fun forDirection(chainRoot: ByteArray, sessionId: ByteArray, totalChunks: Int, direction: Int): FskeRatchetV3 =
            FskeRatchetV3(chainRoot, sessionId, totalChunks, direction)
    }
}

/**
 * LETHE v3 sealed flight: same outer frame shape as v2 but with version byte
 * 0x03, v3 ratchet chunk keys, v3 AAD/domain tags, v3 manifest/receipt MAC
 * domains. Frame: `0x03 || nonce_i(12) || BE32(len(sealed_i)) || sealed_i`.
 */
object TransferV3 {
    const val FRAME_OVERHEAD = 1 + V2.GCM_NONCE + 4 + V2.GCM_TAG
    private val HEX64_RE = Regex("^[0-9a-f]{64}$")

    fun chunkNonce(sessionId: ByteArray, index: Int): ByteArray {
        validateSession(sessionId)
        if (index < 0) throw LetheException.TransferError("chunk index must not be negative")
        return V2.concat(
            sessionId.copyOfRange(0, 4),
            V2.be32(index),
            V2.be32(V3.DIR_SENDER_TO_RECEIVER)
        )
    }

    fun chunkAad(
        sessionId: ByteArray,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        filenameHash: ByteArray,
        index: Int,
        totalChunks: Int
    ): ByteArray {
        validateSession(sessionId)
        validatePub(senderPub, "senderPub")
        validatePub(receiverPub, "receiverPub")
        validatePolicyDigest(policyDigest)
        if (filenameHash.size != 32) throw LetheException.TransferError("filenameHash must be 32 bytes")
        if (index < 0 || totalChunks < 0 || index >= totalChunks) {
            throw LetheException.TransferError("invalid chunk index $index for total $totalChunks")
        }
        return V2.concat(
            V3.AAD_BYTES,
            sessionId,
            senderPub,
            receiverPub,
            policyDigest,
            filenameHash,
            V2.be32(index),
            V2.be32(totalChunks),
            V2.be32(V3.DIR_SENDER_TO_RECEIVER)
        )
    }

    fun filenameHash(filename: String): ByteArray = V2.utf8(filename).sha256()

    /** v3 manifest MAC: HMAC(manifestKey, "LETHE:v3:manifest" || ...). */
    fun manifestMac(
        manifestKey: ByteArray,
        sessionId: ByteArray,
        ciphertextSize: Long,
        chunkCount: Int,
        ciphertextDigest: ByteArray
    ): ByteArray {
        validateKey(manifestKey, "manifestKey")
        validateSession(sessionId)
        if (ciphertextSize < 0) throw LetheException.TransferError("ciphertextSize must not be negative")
        if (chunkCount < 0) throw LetheException.TransferError("chunkCount must not be negative")
        if (ciphertextDigest.size != 32) throw LetheException.TransferError("ciphertext digest must be 32 bytes")
        val data = V2.concat(
            V3.MANIFEST_BYTES,
            sessionId,
            V2.be64(ciphertextSize),
            V2.be32(chunkCount),
            ciphertextDigest
        )
        return hmacSha256(manifestKey, data)
    }

    fun manifestMacHex(
        manifestKey: ByteArray,
        sessionId: ByteArray,
        ciphertextSize: Long,
        chunkCount: Int,
        ciphertextDigest: ByteArray
    ): String = manifestMac(manifestKey, sessionId, ciphertextSize, chunkCount, ciphertextDigest).toHex()

    /** v3 directional r2s receipt MAC: HMAC(receiptKey, "LETHE:v3:receipt" || BE32(1) || ...). */
    fun receiptMac(
        receiptKey: ByteArray,
        sessionId: ByteArray,
        manifestMacHex: String,
        ciphertextSize: Long
    ): ByteArray {
        validateKey(receiptKey, "receiptKey")
        validateSession(sessionId)
        if (!HEX64_RE.matches(manifestMacHex)) {
            throw LetheException.TransferError("manifestMacHex must be 64 lowercase hex characters")
        }
        if (ciphertextSize < 0) throw LetheException.TransferError("ciphertextSize must not be negative")
        val data = V2.concat(
            V3.RECEIPT_BYTES,
            V2.be32(V3.DIR_RECEIVER_TO_SENDER),
            sessionId,
            V2.utf8(manifestMacHex),
            V2.be64(ciphertextSize)
        )
        return hmacSha256(receiptKey, data)
    }

    fun receiptMacHex(
        receiptKey: ByteArray,
        sessionId: ByteArray,
        manifestMacHex: String,
        ciphertextSize: Long
    ): String = receiptMac(receiptKey, sessionId, manifestMacHex, ciphertextSize).toHex()

    fun verifyReceiptMac(
        receiptKey: ByteArray,
        sessionId: ByteArray,
        manifestMacHex: String,
        ciphertextSize: Long,
        macHex: String
    ): Boolean {
        return try {
            if (!HEX64_RE.matches(manifestMacHex)) return false
            if (macHex.length != 64 || !macHex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return false
            val expected = receiptMac(receiptKey, sessionId, manifestMacHex, ciphertextSize)
            val provided = macHex.hexToBytes()
            provided.size == 32 && constantTimeEquals(expected, provided)
        } catch (_: Exception) {
            false
        }
    }

    /** Number of v3 chunks for a plaintext size (empty plaintext => 0 chunks). */
    fun chunkCountForBytes(size: Long): Int {
        if (size < 0) throw LetheException.TransferError("plaintext size must not be negative")
        if (size == 0L) return 0
        val chunks = (size + V2.CHUNK - 1L) / V2.CHUNK
        if (chunks > Int.MAX_VALUE.toLong()) throw LetheException.TransferError("plaintext too large for a v3 flight")
        return chunks.toInt()
    }

    // ------------------------------------------------------------ sealBytes

    fun sealBytes(
        chainRoot: ByteArray,
        manifestKey: ByteArray,
        sessionId: ByteArray,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        plaintext: ByteArray
    ): SealedFlightV2 {
        validateKey(chainRoot, "chainRoot")
        validateKey(manifestKey, "manifestKey")
        validateFlightArgs(sessionId, senderPub, receiverPub, policyDigest)
        requireManifestBinding(chainRoot, manifestKey, sessionId)
        val started = System.nanoTime()
        val totalChunks = chunkCountForBytes(plaintext.size.toLong())
        val fHash = filenameHash(filename)
        val out = ByteArrayOutputStream(plaintext.size + totalChunks * FRAME_OVERHEAD)
        val digest = MessageDigest.getInstance("SHA-256")
        val ratchet = FskeRatchetV3.forSeal(chainRoot, sessionId, totalChunks)
        try {
            for (index in 0 until totalChunks) {
                val start = index * V2.CHUNK
                val end = minOf(start + V2.CHUNK, plaintext.size)
                val chunk = plaintext.copyOfRange(start, end)
                try {
                    val nonce = chunkNonce(sessionId, index)
                    val aad = chunkAad(sessionId, senderPub, receiverPub, policyDigest, fHash, index, totalChunks)
                    val sealed = ratchet.sealNext(chunk, aad)
                    val frame = buildFrame(nonce, sealed)
                    out.write(frame)
                    digest.update(frame)
                } finally {
                    wipe(chunk)
                }
            }
            ratchet.finalize()
            if (!ratchet.isWiped) throw LetheException.TransferError("ratchet state was not wiped after final chunk")
        } finally {
            ratchet.finalize()
            ratchet.close()
        }
        val ciphertext = out.toByteArray()
        val digestBytes = digest.digest()
        val macHex = manifestMac(manifestKey, sessionId, ciphertext.size.toLong(), totalChunks, digestBytes).toHex()
        return SealedFlightV2(
            ciphertext,
            FlightV2Stats(
                chunkCount = totalChunks,
                plaintextBytes = plaintext.size.toLong(),
                ciphertextBytes = ciphertext.size.toLong(),
                ciphertextDigestHex = digestBytes.toHex(),
                manifestMacHex = macHex,
                elapsedMs = (System.nanoTime() - started) / 1_000_000L
            )
        )
    }

    fun sealBytes(
        keys: SessionKeysV3,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        plaintext: ByteArray
    ): SealedFlightV2 = sealBytes(
        keys.chainRoot, keys.manifestKey, keys.sessionId, filename,
        senderPub, receiverPub, policyDigest, plaintext
    )

    // ------------------------------------------------------------ openBytes

    fun openBytes(
        chainRoot: ByteArray,
        manifestKey: ByteArray,
        sessionId: ByteArray,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        ciphertext: ByteArray,
        expectedCiphertextSize: Long,
        expectedChunkCount: Int,
        expectedCiphertextDigest: ByteArray,
        expectedManifestMacHex: String
    ): ByteArray {
        validateKey(chainRoot, "chainRoot")
        validateKey(manifestKey, "manifestKey")
        validateFlightArgs(sessionId, senderPub, receiverPub, policyDigest)
        requireManifestBinding(chainRoot, manifestKey, sessionId)
        checkCiphertextExpectations(
            ciphertext, expectedCiphertextSize, expectedChunkCount,
            expectedCiphertextDigest, manifestKey, sessionId, expectedManifestMacHex
        )
        val out = ByteArrayOutputStream()
        parseFlightStream(
            ByteArrayInputStream(ciphertext),
            out,
            chainRoot,
            sessionId,
            filenameHash(filename),
            senderPub,
            receiverPub,
            policyDigest,
            expectedChunkCount
        )
        return out.toByteArray()
    }

    fun openBytes(
        keys: SessionKeysV3,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        ciphertext: ByteArray,
        stats: FlightV2Stats
    ): ByteArray {
        val digest = decodeDigestHex(stats.ciphertextDigestHex)
        return openBytes(
            keys.chainRoot, keys.manifestKey, keys.sessionId, filename,
            senderPub, receiverPub, policyDigest, ciphertext,
            stats.ciphertextBytes, stats.chunkCount, digest, stats.manifestMacHex
        )
    }

    fun openBytes(
        keys: SessionKeysV3,
        env: EnvelopeV2,
        receiverPub: ByteArray,
        ciphertext: ByteArray
    ): ByteArray {
        if (env.schedule != V3.SCHEDULE_RATCHET) {
            throw LetheException.TransferError("envelope is not a v3 ratchet flight")
        }
        validateKey(keys.chainRoot, "chainRoot")
        validateKey(keys.manifestKey, "manifestKey")
        validatePub(receiverPub, "receiverPub")
        if (!constantTimeEquals(keys.sessionId, env.sessionId)) {
            throw LetheException.TransferError("session binding mismatch -- cross-wired transfer")
        }
        if (!env.verifySignature()) {
            throw LetheException.TransferError("envelope signature invalid -- policy tampered")
        }
        if (ciphertext.size.toLong() != env.ciphertextSize) {
            throw LetheException.TransferError("ciphertext size mismatch")
        }
        val digest = ciphertext.sha256()
        if (!env.checkIntegrity(ciphertext)) {
            throw LetheException.TransferError("ciphertext digest mismatch -- envelope integrity failed")
        }
        if (!env.checkManifestMac(keys.manifestKey, env.ciphertextSize, env.chunkCount, digest)) {
            throw LetheException.TransferError("manifest MAC invalid -- flight rejected")
        }
        if (env.chunkCount != keys.totalChunks) {
            throw LetheException.TransferError("chunk count mismatch -- v3 chain root bound to another totalChunks")
        }
        return openBytes(
            keys.chainRoot, keys.manifestKey, keys.sessionId, env.filename,
            env.senderPub, receiverPub, env.policyDigest, ciphertext,
            env.ciphertextSize, env.chunkCount, digest, env.manifestMac
        )
    }

    // --------------------------------------------------------- verifyStaged

    fun verifyStaged(
        chainRoot: ByteArray,
        manifestKey: ByteArray,
        sessionId: ByteArray,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        ciphertext: ByteArray,
        expectedCiphertextSize: Long,
        expectedChunkCount: Int,
        expectedCiphertextDigest: ByteArray,
        expectedManifestMacHex: String
    ): FlightV2Stats {
        validateKey(chainRoot, "chainRoot")
        validateKey(manifestKey, "manifestKey")
        validateFlightArgs(sessionId, senderPub, receiverPub, policyDigest)
        requireManifestBinding(chainRoot, manifestKey, sessionId)
        val started = System.nanoTime()
        checkCiphertextExpectations(
            ciphertext, expectedCiphertextSize, expectedChunkCount,
            expectedCiphertextDigest, manifestKey, sessionId, expectedManifestMacHex
        )
        val discard = object : OutputStream() {
            override fun write(b: Int) {}
            override fun write(b: ByteArray, off: Int, len: Int) {}
        }
        val plaintextBytes = parseFlightStream(
            ByteArrayInputStream(ciphertext),
            discard,
            chainRoot,
            sessionId,
            filenameHash(filename),
            senderPub,
            receiverPub,
            policyDigest,
            expectedChunkCount
        )
        return FlightV2Stats(
            chunkCount = expectedChunkCount,
            plaintextBytes = plaintextBytes,
            ciphertextBytes = expectedCiphertextSize,
            ciphertextDigestHex = expectedCiphertextDigest.toHex(),
            manifestMacHex = expectedManifestMacHex,
            elapsedMs = (System.nanoTime() - started) / 1_000_000L
        )
    }

    fun verifyStaged(
        keys: SessionKeysV3,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        ciphertext: ByteArray,
        stats: FlightV2Stats
    ): FlightV2Stats {
        val digest = decodeDigestHex(stats.ciphertextDigestHex)
        return verifyStaged(
            keys.chainRoot, keys.manifestKey, keys.sessionId, filename,
            senderPub, receiverPub, policyDigest, ciphertext,
            stats.ciphertextBytes, stats.chunkCount, digest, stats.manifestMacHex
        )
    }

    fun verifyStaged(
        chainRoot: ByteArray,
        manifestKey: ByteArray,
        env: EnvelopeV2,
        receiverPub: ByteArray,
        ciphertext: File
    ): FlightV2Stats {
        if (env.schedule != V3.SCHEDULE_RATCHET) {
            throw LetheException.TransferError("envelope is not a v3 ratchet flight")
        }
        validateKey(chainRoot, "chainRoot")
        validateKey(manifestKey, "manifestKey")
        validatePub(receiverPub, "receiverPub")
        requireManifestBinding(chainRoot, manifestKey, env.sessionId)
        if (!ciphertext.isFile) throw LetheException.TransferError("sealed file is missing")
        if (!env.verifySignature()) {
            throw LetheException.TransferError("envelope signature invalid -- policy tampered")
        }
        if (ciphertext.length() != env.ciphertextSize) {
            throw LetheException.TransferError("ciphertext size mismatch")
        }
        val started = System.nanoTime()
        val digest = try {
            sha256File(ciphertext)
        } catch (e: IOException) {
            throw LetheException.TransferError("cannot read sealed file: ${e.message}", e)
        }
        if (!env.checkIntegrityHash(digest.toHex())) {
            throw LetheException.TransferError("ciphertext digest mismatch -- envelope integrity failed")
        }
        if (!env.checkManifestMac(manifestKey, env.ciphertextSize, env.chunkCount, digest)) {
            throw LetheException.TransferError("manifest MAC invalid -- flight rejected")
        }
        val discard = object : OutputStream() {
            override fun write(b: Int) {}
            override fun write(b: ByteArray, off: Int, len: Int) {}
        }
        val plaintextBytes = try {
            FileInputStream(ciphertext).use { input ->
                parseFlightStream(
                    input,
                    discard,
                    chainRoot,
                    env.sessionId,
                    filenameHash(env.filename),
                    env.senderPub,
                    receiverPub,
                    env.policyDigest,
                    env.chunkCount
                )
            }
        } catch (e: IOException) {
            throw LetheException.TransferError("cannot read sealed file: ${e.message}", e)
        }
        return FlightV2Stats(
            chunkCount = env.chunkCount,
            plaintextBytes = plaintextBytes,
            ciphertextBytes = env.ciphertextSize,
            ciphertextDigestHex = digest.toHex(),
            manifestMacHex = env.manifestMac,
            elapsedMs = (System.nanoTime() - started) / 1_000_000L
        )
    }

    fun verifyStaged(
        keys: SessionKeysV3,
        env: EnvelopeV2,
        receiverPub: ByteArray,
        ciphertext: ByteArray
    ): FlightV2Stats {
        if (env.schedule != V3.SCHEDULE_RATCHET) {
            throw LetheException.TransferError("envelope is not a v3 ratchet flight")
        }
        validateKey(keys.chainRoot, "chainRoot")
        validateKey(keys.manifestKey, "manifestKey")
        validatePub(receiverPub, "receiverPub")
        if (!constantTimeEquals(keys.sessionId, env.sessionId)) {
            throw LetheException.TransferError("session binding mismatch -- cross-wired transfer")
        }
        if (!env.verifySignature()) {
            throw LetheException.TransferError("envelope signature invalid -- policy tampered")
        }
        if (ciphertext.size.toLong() != env.ciphertextSize) {
            throw LetheException.TransferError("ciphertext size mismatch")
        }
        val digest = ciphertext.sha256()
        if (!env.checkIntegrity(ciphertext)) {
            throw LetheException.TransferError("ciphertext digest mismatch -- envelope integrity failed")
        }
        if (!env.checkManifestMac(keys.manifestKey, env.ciphertextSize, env.chunkCount, digest)) {
            throw LetheException.TransferError("manifest MAC invalid -- flight rejected")
        }
        if (env.chunkCount != keys.totalChunks) {
            throw LetheException.TransferError("chunk count mismatch -- v3 chain root bound to another totalChunks")
        }
        return verifyStaged(
            keys.chainRoot, keys.manifestKey, keys.sessionId, env.filename,
            env.senderPub, receiverPub, env.policyDigest, ciphertext,
            env.ciphertextSize, env.chunkCount, digest, env.manifestMac
        )
    }

    // ------------------------------------------------------------- sealFile

    fun sealFile(
        chainRoot: ByteArray,
        manifestKey: ByteArray,
        sessionId: ByteArray,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        source: File,
        destination: File
    ): FlightV2Stats {
        validateKey(chainRoot, "chainRoot")
        validateKey(manifestKey, "manifestKey")
        validateFlightArgs(sessionId, senderPub, receiverPub, policyDigest)
        requireManifestBinding(chainRoot, manifestKey, sessionId)
        if (!source.isFile) throw LetheException.TransferError("plaintext source file is missing")
        val temp = tempSibling(destination)
        val started = System.nanoTime()
        var ratchet: FskeRatchetV3? = null
        try {
            val stats = FileInputStream(source).use { input ->
                FileOutputStream(temp).use { output ->
                    val plaintextBytes = source.length()
                    val totalChunks = chunkCountForBytes(plaintextBytes)
                    val fHash = filenameHash(filename)
                    val digest = MessageDigest.getInstance("SHA-256")
                    val buffer = ByteArray(V2.CHUNK)
                    var ciphertextBytes = 0L
                    val r = FskeRatchetV3.forSeal(chainRoot, sessionId, totalChunks)
                    ratchet = r
                    try {
                        var index = 0
                        while (index < totalChunks) {
                            val remaining = plaintextBytes - index.toLong() * V2.CHUNK
                            val expected = minOf(V2.CHUNK.toLong(), remaining).toInt()
                            val read = readFullyUpTo(input, buffer, expected)
                            if (read != expected) {
                                throw LetheException.TransferError("plaintext source changed during sealing")
                            }
                            val chunk = if (read == V2.CHUNK) buffer else buffer.copyOf(read)
                            try {
                                val nonce = chunkNonce(sessionId, index)
                                val aad = chunkAad(sessionId, senderPub, receiverPub, policyDigest, fHash, index, totalChunks)
                                val sealed = r.sealNext(chunk, aad)
                                val frame = buildFrame(nonce, sealed)
                                output.write(frame)
                                digest.update(frame)
                                ciphertextBytes += frame.size
                            } finally {
                                if (chunk !== buffer) wipe(chunk)
                            }
                            index++
                        }
                        if (input.read() != -1) {
                            throw LetheException.TransferError("plaintext source changed during sealing")
                        }
                        r.finalize()
                        if (!r.isWiped) throw LetheException.TransferError("ratchet state was not wiped after final chunk")
                        output.flush()
                    } finally {
                        wipe(buffer)
                        r.finalize()
                        r.close()
                    }
                    val digestBytes = digest.digest()
                    val macHex = manifestMac(
                        manifestKey, sessionId, ciphertextBytes, totalChunks, digestBytes
                    ).toHex()
                    FlightV2Stats(
                        chunkCount = totalChunks,
                        plaintextBytes = plaintextBytes,
                        ciphertextBytes = ciphertextBytes,
                        ciphertextDigestHex = digestBytes.toHex(),
                        manifestMacHex = macHex,
                        elapsedMs = (System.nanoTime() - started) / 1_000_000L
                    )
                }
            }
            replace(temp, destination)
            return stats
        } catch (e: LetheException.TransferError) {
            temp.delete()
            throw e
        } catch (e: IOException) {
            temp.delete()
            throw LetheException.TransferError("cannot seal file: ${e.message}", e)
        } catch (e: LetheException) {
            temp.delete()
            throw e
        } catch (e: Exception) {
            temp.delete()
            throw LetheException.TransferError("flight sealing failed: ${e.message}", e)
        } finally {
            runCatching { ratchet?.finalize(); ratchet?.close() }
        }
    }

    fun sealFile(
        keys: SessionKeysV3,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        source: File,
        destination: File
    ): FlightV2Stats = sealFile(
        keys.chainRoot, keys.manifestKey, keys.sessionId, filename,
        senderPub, receiverPub, policyDigest, source, destination
    )

    // ------------------------------------------------------------- openFile

    fun openFile(
        chainRoot: ByteArray,
        manifestKey: ByteArray,
        sessionId: ByteArray,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        ciphertext: File,
        destination: File,
        expectedCiphertextSize: Long,
        expectedChunkCount: Int,
        expectedCiphertextDigest: ByteArray,
        expectedManifestMacHex: String
    ): FlightV2Stats {
        validateKey(chainRoot, "chainRoot")
        validateKey(manifestKey, "manifestKey")
        validateFlightArgs(sessionId, senderPub, receiverPub, policyDigest)
        requireManifestBinding(chainRoot, manifestKey, sessionId)
        if (!ciphertext.isFile) throw LetheException.TransferError("sealed file is missing")
        if (expectedChunkCount < 0) throw LetheException.TransferError("expected chunk count must not be negative")
        if (expectedCiphertextDigest.size != 32) {
            throw LetheException.TransferError("expected ciphertext digest must be 32 bytes")
        }
        if (!HEX64_RE.matches(expectedManifestMacHex)) {
            throw LetheException.TransferError("expected manifest MAC must be 64 lowercase hex characters")
        }
        if (ciphertext.length() != expectedCiphertextSize) {
            throw LetheException.TransferError("ciphertext size mismatch")
        }
        val actualDigest = try {
            sha256File(ciphertext)
        } catch (e: IOException) {
            throw LetheException.TransferError("cannot hash sealed file: ${e.message}", e)
        }
        if (!constantTimeEquals(actualDigest, expectedCiphertextDigest)) {
            throw LetheException.TransferError("ciphertext digest mismatch")
        }
        verifyManifestMac(
            manifestKey, sessionId, expectedCiphertextSize, expectedChunkCount,
            expectedCiphertextDigest, expectedManifestMacHex
        )
        destination.parentFile?.mkdirs()
        val temp = tempSibling(destination)
        val started = System.nanoTime()
        try {
            val stats = FileInputStream(ciphertext).use { input ->
                FileOutputStream(temp).use { output ->
                    val plaintextBytes = parseFlightStream(
                        input,
                        output,
                        chainRoot,
                        sessionId,
                        filenameHash(filename),
                        senderPub,
                        receiverPub,
                        policyDigest,
                        expectedChunkCount
                    )
                    output.flush()
                    FlightV2Stats(
                        chunkCount = expectedChunkCount,
                        plaintextBytes = plaintextBytes,
                        ciphertextBytes = expectedCiphertextSize,
                        ciphertextDigestHex = expectedCiphertextDigest.toHex(),
                        manifestMacHex = expectedManifestMacHex,
                        elapsedMs = (System.nanoTime() - started) / 1_000_000L
                    )
                }
            }
            replace(temp, destination)
            return stats
        } catch (e: LetheException.TransferError) {
            temp.delete()
            throw e
        } catch (e: IOException) {
            temp.delete()
            throw LetheException.TransferError("cannot open file: ${e.message}", e)
        } catch (e: LetheException) {
            temp.delete()
            throw e
        } catch (e: Exception) {
            temp.delete()
            throw LetheException.TransferError("flight opening failed: ${e.message}", e)
        }
    }

    fun openFile(
        keys: SessionKeysV3,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        ciphertext: File,
        destination: File,
        stats: FlightV2Stats
    ): FlightV2Stats {
        val digest = decodeDigestHex(stats.ciphertextDigestHex)
        return openFile(
            keys.chainRoot, keys.manifestKey, keys.sessionId, filename,
            senderPub, receiverPub, policyDigest, ciphertext, destination,
            stats.ciphertextBytes, stats.chunkCount, digest, stats.manifestMacHex
        )
    }

    fun openFile(
        keys: SessionKeysV3,
        env: EnvelopeV2,
        receiverPub: ByteArray,
        ciphertext: File,
        destination: File
    ): FlightV2Stats {
        if (env.schedule != V3.SCHEDULE_RATCHET) {
            throw LetheException.TransferError("envelope is not a v3 ratchet flight")
        }
        validateKey(keys.chainRoot, "chainRoot")
        validateKey(keys.manifestKey, "manifestKey")
        validatePub(receiverPub, "receiverPub")
        if (!ciphertext.isFile) throw LetheException.TransferError("sealed file is missing")
        if (!constantTimeEquals(keys.sessionId, env.sessionId)) {
            throw LetheException.TransferError("session binding mismatch -- cross-wired transfer")
        }
        if (!env.verifySignature()) {
            throw LetheException.TransferError("envelope signature invalid -- policy tampered")
        }
        if (ciphertext.length() != env.ciphertextSize) {
            throw LetheException.TransferError("ciphertext size mismatch")
        }
        val digest = try {
            sha256File(ciphertext)
        } catch (e: IOException) {
            throw LetheException.TransferError("cannot hash sealed file: ${e.message}", e)
        }
        if (!env.checkIntegrityHash(digest.toHex())) {
            throw LetheException.TransferError("ciphertext digest mismatch -- envelope integrity failed")
        }
        if (!env.checkManifestMac(keys.manifestKey, env.ciphertextSize, env.chunkCount, digest)) {
            throw LetheException.TransferError("manifest MAC invalid -- flight rejected")
        }
        if (env.chunkCount != keys.totalChunks) {
            throw LetheException.TransferError("chunk count mismatch -- v3 chain root bound to another totalChunks")
        }
        return openFile(
            keys.chainRoot, keys.manifestKey, keys.sessionId, env.filename,
            env.senderPub, receiverPub, env.policyDigest, ciphertext, destination,
            env.ciphertextSize, env.chunkCount, digest, env.manifestMac
        )
    }

    // ------------------------------------------------------------ internals

    private fun buildFrame(nonce: ByteArray, sealed: ByteArray): ByteArray {
        val frame = ByteArray(1 + V2.GCM_NONCE + 4 + sealed.size)
        frame[0] = V3.FRAME_VERSION.toByte()
        System.arraycopy(nonce, 0, frame, 1, V2.GCM_NONCE)
        V2.writeBe32(frame, 1 + V2.GCM_NONCE, sealed.size)
        System.arraycopy(sealed, 0, frame, 1 + V2.GCM_NONCE + 4, sealed.size)
        return frame
    }

    private fun parseFlightStream(
        input: InputStream,
        output: OutputStream,
        chainRoot: ByteArray,
        sessionId: ByteArray,
        filenameHash: ByteArray,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        expectedChunkCount: Int
    ): Long {
        if (expectedChunkCount < 0) throw LetheException.TransferError("expected chunk count must not be negative")
        var frameIndex = 0
        var plaintextBytes = 0L
        val ratchet = FskeRatchetV3.forOpen(chainRoot, sessionId, expectedChunkCount)
        try {
            while (true) {
                val versionByte = input.read()
                if (versionByte == -1) break
                if (frameIndex >= expectedChunkCount) {
                    throw LetheException.TransferError("trailing bytes after final frame")
                }
                if (versionByte != V3.FRAME_VERSION) {
                    throw LetheException.TransferError("unsupported frame version: $versionByte for v3 flight")
                }
                val nonce = readExactly(input, V2.GCM_NONCE, "truncated frame nonce")
                val expectedNonce = chunkNonce(sessionId, frameIndex)
                if (!constantTimeEquals(nonce, expectedNonce)) {
                    throw LetheException.TransferError(
                        "chunk nonce mismatch at frame $frameIndex -- replayed or reordered frame"
                    )
                }
                val lenBytes = readExactly(input, 4, "truncated frame header")
                val sealedLen = V2.readBe32(lenBytes, 0)
                if (sealedLen < V2.GCM_TAG || sealedLen > V2.CHUNK + V2.GCM_TAG) {
                    throw LetheException.TransferError("invalid frame body length: $sealedLen")
                }
                val body = readExactly(input, sealedLen, "truncated frame body")
                val aad = chunkAad(
                    sessionId, senderPub, receiverPub, policyDigest,
                    filenameHash, frameIndex, expectedChunkCount
                )
                val plaintext = ratchet.openNext(body, aad)
                try {
                    val isLast = frameIndex == expectedChunkCount - 1
                    if (isLast) {
                        if (plaintext.isEmpty() || plaintext.size > V2.CHUNK) {
                            throw LetheException.TransferError("invalid final chunk length: ${plaintext.size}")
                        }
                    } else if (plaintext.size != V2.CHUNK) {
                        throw LetheException.TransferError(
                            "non-final chunk must be ${V2.CHUNK} bytes, got ${plaintext.size}"
                        )
                    }
                    output.write(plaintext)
                    plaintextBytes += plaintext.size
                    frameIndex += 1
                } finally {
                    wipe(plaintext)
                }
            }
            if (frameIndex != expectedChunkCount) {
                throw LetheException.TransferError(
                    "truncated flight -- expected $expectedChunkCount frames, got $frameIndex"
                )
            }
            if (!ratchet.isWiped) {
                throw LetheException.TransferError("ratchet state was not wiped after final chunk")
            }
            output.flush()
            return plaintextBytes
        } catch (e: LetheException.TransferError) {
            throw e
        } catch (e: IOException) {
            throw LetheException.TransferError("flight I/O failed: ${e.message}", e)
        } catch (e: Exception) {
            throw LetheException.TransferError("flight opening failed: ${e.message}", e)
        } finally {
            ratchet.finalize()
            ratchet.close()
        }
    }

    private fun checkCiphertextExpectations(
        ciphertext: ByteArray,
        expectedCiphertextSize: Long,
        expectedChunkCount: Int,
        expectedCiphertextDigest: ByteArray,
        manifestKey: ByteArray,
        sessionId: ByteArray,
        expectedManifestMacHex: String
    ) {
        if (expectedChunkCount < 0) {
            throw LetheException.TransferError("expected chunk count must not be negative")
        }
        if (expectedCiphertextSize != ciphertext.size.toLong()) {
            throw LetheException.TransferError("ciphertext size mismatch")
        }
        if (expectedCiphertextDigest.size != 32) {
            throw LetheException.TransferError("expected ciphertext digest must be 32 bytes")
        }
        if (!HEX64_RE.matches(expectedManifestMacHex)) {
            throw LetheException.TransferError("expected manifest MAC must be 64 lowercase hex characters")
        }
        val actualDigest = ciphertext.sha256()
        if (!constantTimeEquals(actualDigest, expectedCiphertextDigest)) {
            throw LetheException.TransferError("ciphertext digest mismatch")
        }
        verifyManifestMac(
            manifestKey, sessionId, expectedCiphertextSize, expectedChunkCount,
            expectedCiphertextDigest, expectedManifestMacHex
        )
    }

    private fun verifyManifestMac(
        manifestKey: ByteArray,
        sessionId: ByteArray,
        ciphertextSize: Long,
        chunkCount: Int,
        ciphertextDigest: ByteArray,
        expectedManifestMacHex: String
    ) {
        val expected = manifestMac(
            manifestKey, sessionId, ciphertextSize, chunkCount, ciphertextDigest
        ).toHex()
        if (!constantTimeEquals(
                expected.toByteArray(StandardCharsets.US_ASCII),
                expectedManifestMacHex.toByteArray(StandardCharsets.US_ASCII)
            )
        ) {
            throw LetheException.TransferError("manifest MAC invalid -- flight rejected")
        }
    }

    private fun requireManifestBinding(chainRoot: ByteArray, manifestKey: ByteArray, sessionId: ByteArray) {
        val derived = KeysV3.manifestKey(chainRoot, sessionId)
        try {
            if (!constantTimeEquals(derived, manifestKey)) {
                throw LetheException.TransferError("manifestKey does not match HKDF(chainRoot, sessionId, v3:manifest)")
            }
        } finally {
            wipe(derived)
        }
    }

    private fun decodeDigestHex(hex: String): ByteArray {
        if (!HEX64_RE.matches(hex)) {
            throw LetheException.TransferError("ciphertext digest must be 64 lowercase hex characters")
        }
        return try {
            hex.hexToBytes()
        } catch (e: Exception) {
            throw LetheException.TransferError("ciphertext digest malformed: ${e.message}", e)
        }
    }

    private fun validateKey(key: ByteArray, name: String) {
        if (key.size != V2.KEY_BYTES) throw LetheException.TransferError("$name must be 32 bytes")
    }

    private fun validateSession(sessionId: ByteArray) {
        if (sessionId.size != V2.SESSION_ID_BYTES) {
            throw LetheException.TransferError("session id must be 16 bytes")
        }
    }

    private fun validatePub(pub: ByteArray, name: String) {
        if (pub.size != V2.KEY_BYTES) throw LetheException.TransferError("$name must be 32 bytes")
    }

    private fun validatePolicyDigest(policyDigest: ByteArray) {
        if (policyDigest.size != 32) throw LetheException.TransferError("policyDigest must be 32 bytes")
    }

    private fun validateFlightArgs(
        sessionId: ByteArray,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray
    ) {
        validateSession(sessionId)
        validatePub(senderPub, "senderPub")
        validatePub(receiverPub, "receiverPub")
        validatePolicyDigest(policyDigest)
    }

    private fun readExactly(input: InputStream, count: Int, message: String): ByteArray {
        val buffer = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val read = input.read(buffer, offset, count - offset)
            if (read < 0) throw LetheException.TransferError(message)
            if (read == 0) continue
            offset += read
        }
        return buffer
    }

    private fun readFullyUpTo(input: InputStream, buffer: ByteArray, limit: Int): Int {
        var total = 0
        while (total < limit) {
            val read = input.read(buffer, total, limit - total)
            if (read < 0) break
            if (read == 0) continue
            total += read
        }
        return total
    }

    private fun sha256File(file: File): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                digest.update(buffer, 0, n)
            }
            wipe(buffer)
        }
        return digest.digest()
    }

    private fun tempSibling(target: File): File {
        val parent = target.parentFile ?: File(".")
        parent.mkdirs()
        return File(parent, ".${target.name}.tmp-${Crypto.randomBytes(6).toHex()}")
    }

    private fun replace(temp: File, target: File) {
        try {
            Files.move(
                temp.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(temp.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
    }
}
