package com.projectlethe.app.core.v2

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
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

/** Statistics of a sealed/opened v2 flight. `FlightV2Result` is a typealias for this. */
data class FlightV2Stats(
    val chunkCount: Int,
    val plaintextBytes: Long,
    val ciphertextBytes: Long,
    val ciphertextDigestHex: String,
    val manifestMacHex: String,
    val elapsedMs: Long
) {
    val ciphertextDigest: ByteArray get() = ciphertextDigestHex.hexToBytes()
}

typealias FlightV2Result = FlightV2Stats

/** Result of sealing bytes: the v2 frame stream plus its stats. */
data class SealedFlightV2(
    val ciphertext: ByteArray,
    val stats: FlightV2Stats
) {
    val chunkCount: Int get() = stats.chunkCount
    val ciphertextDigestHex: String get() = stats.ciphertextDigestHex
    val manifestMacHex: String get() = stats.manifestMacHex
}

/**
 * LETHE v2 sealed flight (§4): per-chunk FSKE keys, deterministic nonces,
 * AAD context binding, v2 frame format, authenticated manifest and receipt.
 *
 * Frame: `0x02 || nonce_i(12) || BE32(len(sealed_i)) || sealed_i` where
 * `sealed_i = AES-256-GCM(chunkKey_i, nonce_i, plaintext_i, AAD_i)`.
 */
object TransferV2 {
    const val FRAME_OVERHEAD = 1 + V2.GCM_NONCE + 4 + V2.GCM_TAG
    private val HEX64_RE = Regex("^[0-9a-f]{64}$")

    /** Deterministic nonce: `sessionId[0..3] || BE32(index) || BE32(0)`. */
    fun chunkNonce(sessionId: ByteArray, index: Int): ByteArray {
        validateSession(sessionId)
        if (index < 0) throw LetheException.TransferError("chunk index must not be negative")
        return V2.concat(sessionId.copyOfRange(0, 4), V2.be32(index), V2.be32(0))
    }

    /** Exact AAD bytes for chunk `index` of `totalChunks` (§4). */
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
            V2.AAD_BYTES,
            sessionId,
            senderPub,
            receiverPub,
            policyDigest,
            filenameHash,
            V2.be32(index),
            V2.be32(totalChunks)
        )
    }

    fun filenameHash(filename: String): ByteArray = V2.utf8(filename).sha256()

    /** Raw 32-byte manifest MAC over the full flight (§4). */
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
            V2.MANIFEST_BYTES,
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

    /** Raw 32-byte receipt ACK MAC (§4). */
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
            V2.RECEIPT_BYTES,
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

    /** Constant-time receipt MAC verification; malformed input fails closed as false. */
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

    // ------------------------------------------------------------ sealBytes

    fun sealBytes(
        masterKey: ByteArray,
        manifestKey: ByteArray,
        sessionId: ByteArray,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        plaintext: ByteArray
    ): SealedFlightV2 {
        validateKey(masterKey, "masterKey")
        validateKey(manifestKey, "manifestKey")
        validateFlightArgs(sessionId, senderPub, receiverPub, policyDigest)
        val started = System.nanoTime()
        val totalChunks = if (plaintext.isEmpty()) {
            0
        } else {
            ((plaintext.size.toLong() + V2.CHUNK - 1L) / V2.CHUNK).toInt()
        }
        val fHash = filenameHash(filename)
        val out = ByteArrayOutputStream(plaintext.size + totalChunks * FRAME_OVERHEAD)
        val digest = MessageDigest.getInstance("SHA-256")
        for (index in 0 until totalChunks) {
            val start = index * V2.CHUNK
            val end = minOf(start + V2.CHUNK, plaintext.size)
            val chunk = plaintext.copyOfRange(start, end)
            try {
                val frame = sealFrame(
                    masterKey, sessionId, senderPub, receiverPub, policyDigest,
                    fHash, index, totalChunks, chunk
                )
                out.write(frame)
                digest.update(frame)
            } finally {
                wipe(chunk)
            }
        }
        val ciphertext = out.toByteArray()
        val digestBytes = digest.digest()
        val macHex = manifestMac(
            manifestKey, sessionId, ciphertext.size.toLong(), totalChunks, digestBytes
        ).toHex()
        val stats = FlightV2Stats(
            chunkCount = totalChunks,
            plaintextBytes = plaintext.size.toLong(),
            ciphertextBytes = ciphertext.size.toLong(),
            ciphertextDigestHex = digestBytes.toHex(),
            manifestMacHex = macHex,
            elapsedMs = (System.nanoTime() - started) / 1_000_000L
        )
        return SealedFlightV2(ciphertext, stats)
    }

    fun sealBytes(
        keys: SessionKeysV2,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        plaintext: ByteArray
    ): SealedFlightV2 = sealBytes(
        keys.masterKey, keys.manifestKey, keys.sessionId, filename,
        senderPub, receiverPub, policyDigest, plaintext
    )

    // ------------------------------------------------------------ openBytes

    fun openBytes(
        masterKey: ByteArray,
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
        validateKey(masterKey, "masterKey")
        validateKey(manifestKey, "manifestKey")
        validateFlightArgs(sessionId, senderPub, receiverPub, policyDigest)
        checkCiphertextExpectations(
            ciphertext, expectedCiphertextSize, expectedChunkCount,
            expectedCiphertextDigest, manifestKey, sessionId, expectedManifestMacHex
        )
        val out = ByteArrayOutputStream()
        parseFlightStream(
            ByteArrayInputStream(ciphertext),
            out,
            masterKey,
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
        keys: SessionKeysV2,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        ciphertext: ByteArray,
        stats: FlightV2Stats
    ): ByteArray {
        val digest = decodeDigestHex(stats.ciphertextDigestHex)
        return openBytes(
            keys.masterKey, keys.manifestKey, keys.sessionId, filename,
            senderPub, receiverPub, policyDigest, ciphertext,
            stats.ciphertextBytes, stats.chunkCount, digest, stats.manifestMacHex
        )
    }

    fun openBytes(
        keys: SessionKeysV2,
        env: EnvelopeV2,
        receiverPub: ByteArray,
        ciphertext: ByteArray
    ): ByteArray {
        validateKey(keys.masterKey, "masterKey")
        validateKey(keys.manifestKey, "manifestKey")
        validatePub(receiverPub, "receiverPub")
        checkEnvelopeForCiphertext(keys, env, receiverPub, ciphertext)
        val digest = ciphertext.sha256()
        return openBytes(
            keys.masterKey, keys.manifestKey, keys.sessionId, env.filename,
            env.senderPub, receiverPub, env.policyDigest, ciphertext,
            env.ciphertextSize, env.chunkCount, digest, env.manifestMac
        )
    }

    // --------------------------------------------------------- verifyStaged

    /**
     * Pre-verification pass over staged ciphertext: checks size, digest,
     * manifest MAC and decrypts every frame with a discard sink (plaintext is
     * wiped immediately and never persisted).
     */
    fun verifyStaged(
        masterKey: ByteArray,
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
        validateKey(masterKey, "masterKey")
        validateKey(manifestKey, "manifestKey")
        validateFlightArgs(sessionId, senderPub, receiverPub, policyDigest)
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
            masterKey,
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
        keys: SessionKeysV2,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        ciphertext: ByteArray,
        stats: FlightV2Stats
    ): FlightV2Stats {
        val digest = decodeDigestHex(stats.ciphertextDigestHex)
        return verifyStaged(
            keys.masterKey, keys.manifestKey, keys.sessionId, filename,
            senderPub, receiverPub, policyDigest, ciphertext,
            stats.ciphertextBytes, stats.chunkCount, digest, stats.manifestMacHex
        )
    }

    fun verifyStaged(
        keys: SessionKeysV2,
        env: EnvelopeV2,
        receiverPub: ByteArray,
        ciphertext: ByteArray
    ): FlightV2Stats {
        validateKey(keys.masterKey, "masterKey")
        validateKey(keys.manifestKey, "manifestKey")
        validatePub(receiverPub, "receiverPub")
        checkEnvelopeForCiphertext(keys, env, receiverPub, ciphertext)
        val digest = ciphertext.sha256()
        return verifyStaged(
            keys.masterKey, keys.manifestKey, keys.sessionId, env.filename,
            env.senderPub, receiverPub, env.policyDigest, ciphertext,
            env.ciphertextSize, env.chunkCount, digest, env.manifestMac
        )
    }

    fun verifyStaged(
        keys: SessionKeysV2,
        env: EnvelopeV2,
        receiverPub: ByteArray,
        ciphertext: File
    ): FlightV2Stats {
        validateKey(keys.masterKey, "masterKey")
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
        val started = System.nanoTime()
        val digest = try {
            sha256File(ciphertext)
        } catch (e: IOException) {
            throw LetheException.TransferError("cannot read sealed file: ${e.message}", e)
        }
        if (!env.checkIntegrityHash(digest.toHex())) {
            throw LetheException.TransferError("ciphertext digest mismatch -- envelope integrity failed")
        }
        if (!env.checkManifestMac(keys.manifestKey, env.ciphertextSize, env.chunkCount, digest)) {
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
                    keys.masterKey,
                    keys.sessionId,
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

    // ------------------------------------------------------------- sealFile

    fun sealFile(
        masterKey: ByteArray,
        manifestKey: ByteArray,
        sessionId: ByteArray,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        source: File,
        destination: File
    ): FlightV2Stats {
        validateKey(masterKey, "masterKey")
        validateKey(manifestKey, "manifestKey")
        validateFlightArgs(sessionId, senderPub, receiverPub, policyDigest)
        if (!source.isFile) throw LetheException.TransferError("plaintext source file is missing")
        val temp = tempSibling(destination)
        val started = System.nanoTime()
        try {
            val stats = FileInputStream(source).use { input ->
                FileOutputStream(temp).use { output ->
                    val plaintextBytes = source.length()
                    val totalChunksLong = if (plaintextBytes == 0L) {
                        0L
                    } else {
                        (plaintextBytes + V2.CHUNK - 1L) / V2.CHUNK
                    }
                    if (totalChunksLong > Int.MAX_VALUE.toLong()) {
                        throw LetheException.TransferError("file too large for a v2 flight")
                    }
                    val totalChunks = totalChunksLong.toInt()
                    val fHash = filenameHash(filename)
                    val digest = MessageDigest.getInstance("SHA-256")
                    val buffer = ByteArray(V2.CHUNK)
                    var ciphertextBytes = 0L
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
                                val frame = sealFrame(
                                    masterKey, sessionId, senderPub, receiverPub, policyDigest,
                                    fHash, index, totalChunks, chunk
                                )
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
                        output.flush()
                    } finally {
                        wipe(buffer)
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
        }
    }

    fun sealFile(
        keys: SessionKeysV2,
        filename: String,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        source: File,
        destination: File
    ): FlightV2Stats = sealFile(
        keys.masterKey, keys.manifestKey, keys.sessionId, filename,
        senderPub, receiverPub, policyDigest, source, destination
    )

    // ------------------------------------------------------------- openFile

    /**
     * Verify size/digest/manifest MAC before decrypting, decrypt into a temp
     * sibling of [destination], verify every tag and only then atomically
     * rename the temp file into place. On any failure the temp file is
     * removed and an existing destination is left untouched.
     */
    fun openFile(
        masterKey: ByteArray,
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
        validateKey(masterKey, "masterKey")
        validateKey(manifestKey, "manifestKey")
        validateFlightArgs(sessionId, senderPub, receiverPub, policyDigest)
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
                        masterKey,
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
        keys: SessionKeysV2,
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
            keys.masterKey, keys.manifestKey, keys.sessionId, filename,
            senderPub, receiverPub, policyDigest, ciphertext, destination,
            stats.ciphertextBytes, stats.chunkCount, digest, stats.manifestMacHex
        )
    }

    fun openFile(
        keys: SessionKeysV2,
        env: EnvelopeV2,
        receiverPub: ByteArray,
        ciphertext: File,
        destination: File
    ): FlightV2Stats {
        validateKey(keys.masterKey, "masterKey")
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
        return openFile(
            keys.masterKey, keys.manifestKey, keys.sessionId, env.filename,
            env.senderPub, receiverPub, env.policyDigest, ciphertext, destination,
            env.ciphertextSize, env.chunkCount, digest, env.manifestMac
        )
    }

    // ------------------------------------------------------------ internals

    private fun sealFrame(
        masterKey: ByteArray,
        sessionId: ByteArray,
        senderPub: ByteArray,
        receiverPub: ByteArray,
        policyDigest: ByteArray,
        filenameHash: ByteArray,
        index: Int,
        totalChunks: Int,
        plaintext: ByteArray
    ): ByteArray {
        val chunkKey = try {
            KeysV2.chunkKey(masterKey, sessionId, index, totalChunks)
        } catch (e: LetheException.CryptoError) {
            throw LetheException.TransferError(e.message ?: "chunk key derivation failed", e)
        }
        try {
            val nonce = chunkNonce(sessionId, index)
            val aad = chunkAad(
                sessionId, senderPub, receiverPub, policyDigest, filenameHash, index, totalChunks
            )
            val sealed = try {
                Crypto.aesGcmSeal(chunkKey, nonce, plaintext, aad)
            } catch (e: LetheException.CryptoError) {
                throw LetheException.TransferError("AES-GCM encryption failed", e)
            }
            val frame = ByteArray(1 + V2.GCM_NONCE + 4 + sealed.size)
            frame[0] = 0x02
            System.arraycopy(nonce, 0, frame, 1, V2.GCM_NONCE)
            V2.writeBe32(frame, 1 + V2.GCM_NONCE, sealed.size)
            System.arraycopy(sealed, 0, frame, 1 + V2.GCM_NONCE + 4, sealed.size)
            return frame
        } finally {
            wipe(chunkKey)
        }
    }

    private fun parseFlightStream(
        input: InputStream,
        output: OutputStream,
        masterKey: ByteArray,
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
        try {
            while (true) {
                val versionByte = input.read()
                if (versionByte == -1) break
                if (frameIndex >= expectedChunkCount) {
                    throw LetheException.TransferError("trailing bytes after final frame")
                }
                if (versionByte != 0x02) {
                    throw LetheException.TransferError("unsupported frame version: $versionByte")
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
                val chunkKey = try {
                    KeysV2.chunkKey(masterKey, sessionId, frameIndex, expectedChunkCount)
                } catch (e: LetheException.CryptoError) {
                    throw LetheException.TransferError(e.message ?: "chunk key derivation failed", e)
                }
                val aad = chunkAad(
                    sessionId, senderPub, receiverPub, policyDigest,
                    filenameHash, frameIndex, expectedChunkCount
                )
                val plaintext = try {
                    Crypto.aesGcmOpen(chunkKey, nonce, body, aad)
                } catch (e: LetheException.CryptoError) {
                    throw LetheException.TransferError("chunk tag failed -- file was tampered in flight", e)
                } finally {
                    wipe(chunkKey)
                }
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
            output.flush()
            return plaintextBytes
        } catch (e: LetheException.TransferError) {
            throw e
        } catch (e: IOException) {
            throw LetheException.TransferError("flight I/O failed: ${e.message}", e)
        } catch (e: Exception) {
            throw LetheException.TransferError("flight opening failed: ${e.message}", e)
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

    private fun checkEnvelopeForCiphertext(
        keys: SessionKeysV2,
        env: EnvelopeV2,
        receiverPub: ByteArray,
        ciphertext: ByteArray
    ) {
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
        if (policyDigest.size != 32) {
            throw LetheException.TransferError("policyDigest must be 32 bytes")
        }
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
