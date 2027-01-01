package com.projectlethe.app.core

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Phase 6/7 AEAD flight.
 *
 * Wire/store frame:  nonce(12) || BE32(len(sealed body)) || ciphertext || tag(16)
 * Chunk:             64 KiB (65536 bytes) of plaintext, last chunk may be shorter
 * AAD:               empty in LETHE v1 (see docs/PROTOCOL.md for the caveat)
 * Manifest:          SHA-256 over the entire ciphertext (unkeyed)
 *
 * There is one session key per flight. Each frame gets a fresh random 96-bit
 * nonce. Per-chunk FSKE ratcheting is roadmap, not implemented.
 */
data class TransferStats(
    val chunkCount: Int,
    val plaintextBytes: Long,
    val ciphertextBytes: Long,
    val manifestHex: String,
    val elapsedMs: Long
)

class Transfer(
    key: ByteArray,
    private val nonceSource: (() -> ByteArray)? = null
) {
    private val key: ByteArray = key.copyOf()

    init {
        if (this.key.size != Crypto.AES_KEY_BYTES) {
            throw LetheException.TransferError("AES session key must be 32 bytes")
        }
    }

    /** Seal one raw chunk. Used by the streaming path and the test vectors. */
    fun sealChunk(plaintext: ByteArray): ByteArray {
        val nonce = nonceSource?.invoke() ?: Crypto.randomBytes(Crypto.GCM_NONCE_BYTES)
        if (nonce.size != Crypto.GCM_NONCE_BYTES) {
            throw LetheException.TransferError("GCM nonce must be 12 bytes")
        }
        val sealed = try {
            Crypto.aesGcmSeal(key, nonce, plaintext, null)
        } catch (e: LetheException.CryptoError) {
            throw LetheException.TransferError("AES-GCM encryption failed", e)
        }
        val frame = ByteArray(Crypto.GCM_NONCE_BYTES + 4 + sealed.size)
        System.arraycopy(nonce, 0, frame, 0, Crypto.GCM_NONCE_BYTES)
        writeBe32(frame, Crypto.GCM_NONCE_BYTES, sealed.size)
        System.arraycopy(sealed, 0, frame, Crypto.GCM_NONCE_BYTES + 4, sealed.size)
        return frame
    }

    /** Open one frame, enforcing the unpacked body length and chunk bound. */
    fun openChunk(frame: ByteArray): ByteArray {
        if (frame.size < Crypto.GCM_NONCE_BYTES + 4 + Crypto.GCM_TAG_BYTES) {
            throw LetheException.TransferError("truncated chunk header")
        }
        val nonce = frame.copyOfRange(0, Crypto.GCM_NONCE_BYTES)
        val sealedLength = readBe32(frame, Crypto.GCM_NONCE_BYTES)
        if (sealedLength < Crypto.GCM_TAG_BYTES || sealedLength > CHUNK + Crypto.GCM_TAG_BYTES) {
            throw LetheException.TransferError("invalid chunk body length")
        }
        val body = frame.copyOfRange(Crypto.GCM_NONCE_BYTES + 4, frame.size)
        if (body.size != sealedLength) {
            throw LetheException.TransferError("truncated chunk body")
        }
        return try {
            Crypto.aesGcmOpen(key, nonce, body, null)
        } catch (e: LetheException.CryptoError) {
            throw LetheException.TransferError("chunk tag failed -- file was tampered in flight", e)
        }
    }

    /**
     * Seal a plaintext stream into frames. The manifest is the SHA-256 of the
     * frames actually written. `expectedManifestHex` is checked after the
     * stream by low-level open(); file helpers check it before decrypting.
     */
    fun seal(input: InputStream, output: OutputStream): TransferStats {
        val started = System.nanoTime()
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(CHUNK)
        var chunks = 0
        var plaintextBytes = 0L
        var ciphertextBytes = 0L
        try {
            while (true) {
                val read = readFullyUpTo(input, buffer)
                if (read == 0) break
                val piece = if (read == CHUNK) buffer else buffer.copyOf(read)
                val frame = sealChunk(piece)
                output.write(frame)
                digest.update(frame)
                plaintextBytes += read
                ciphertextBytes += frame.size
                chunks += 1
                if (piece !== buffer) wipe(piece)
            }
            output.flush()
        } catch (e: LetheException.TransferError) {
            throw e
        } catch (e: IOException) {
            throw LetheException.TransferError("flight I/O failed: ${e.message}", e)
        } catch (e: Exception) {
            throw LetheException.TransferError("flight sealing failed: ${e.message}", e)
        } finally {
            wipe(buffer)
        }
        return TransferStats(
            chunkCount = chunks,
            plaintextBytes = plaintextBytes,
            ciphertextBytes = ciphertextBytes,
            manifestHex = digest.digest().toHex(),
            elapsedMs = (System.nanoTime() - started) / 1_000_000L
        )
    }

    /**
     * Decrypt a frame stream. Structural failures, tag failures and manifest
     * mismatch fail closed. Low-level callers that need "no partial plaintext"
     * must write to a temp destination (FileTransfer.openFile does).
     */
    fun open(
        input: InputStream,
        output: OutputStream,
        expectedManifestHex: String? = null
    ): TransferStats {
        val started = System.nanoTime()
        val digest = MessageDigest.getInstance("SHA-256")
        val header = ByteArray(Crypto.GCM_NONCE_BYTES + 4)
        var chunks = 0
        var plaintextBytes = 0L
        var ciphertextBytes = 0L
        var settled = false
        try {
            while (true) {
                val first = readFullyUpTo(input, header, Crypto.GCM_NONCE_BYTES)
                if (first == 0) break
                if (first < Crypto.GCM_NONCE_BYTES) {
                    throw LetheException.TransferError("truncated frame header")
                }
                val lengthRead = readFullyUpTo(
                    input,
                    header,
                    Crypto.GCM_NONCE_BYTES + 4,
                    Crypto.GCM_NONCE_BYTES
                )
                if (lengthRead != 4) {
                    throw LetheException.TransferError("truncated frame header")
                }
                val sealedLength = readBe32(header, Crypto.GCM_NONCE_BYTES)
                if (sealedLength < Crypto.GCM_TAG_BYTES || sealedLength > CHUNK + Crypto.GCM_TAG_BYTES) {
                    throw LetheException.TransferError("invalid chunk body length")
                }
                val body = ByteArray(sealedLength)
                if (readFullyUpTo(input, body, sealedLength) != sealedLength) {
                    throw LetheException.TransferError("truncated frame body")
                }
                val frame = ByteArray(header.size + body.size)
                System.arraycopy(header, 0, frame, 0, header.size)
                System.arraycopy(body, 0, frame, header.size, body.size)
                digest.update(frame)
                val plaintext = openChunk(frame)
                output.write(plaintext)
                plaintextBytes += plaintext.size
                ciphertextBytes += frame.size
                chunks += 1
                wipe(plaintext, body)
            }
            output.flush()
            val manifestHex = digest.digest().toHex()
            if (expectedManifestHex != null &&
                !manifestHex.equals(expectedManifestHex.trim().lowercase(), ignoreCase = false)
            ) {
                throw LetheException.TransferError("ciphertext manifest mismatch -- file rejected")
            }
            settled = true
            return TransferStats(
                chunkCount = chunks,
                plaintextBytes = plaintextBytes,
                ciphertextBytes = ciphertextBytes,
                manifestHex = manifestHex,
                elapsedMs = (System.nanoTime() - started) / 1_000_000L
            )
        } catch (e: LetheException.TransferError) {
            throw e
        } catch (e: IOException) {
            throw LetheException.TransferError("flight I/O failed: ${e.message}", e)
        } catch (e: Exception) {
            throw LetheException.TransferError("flight opening failed: ${e.message}", e)
        } finally {
            if (!settled) {
                // Nothing more can be done for a caller-provided sink; callers
                // that need atomicity use FileTransfer.openFile.
            }
        }
    }

    private fun readFullyUpTo(input: InputStream, buffer: ByteArray, limit: Int = buffer.size, offset: Int = 0): Int {
        var total = 0
        while (offset + total < limit) {
            val read = input.read(buffer, offset + total, limit - offset - total)
            if (read < 0) break
            if (read == 0) continue
            total += read
        }
        return total
    }

    private fun writeBe32(target: ByteArray, offset: Int, value: Int) {
        target[offset] = (value ushr 24).toByte()
        target[offset + 1] = (value ushr 16).toByte()
        target[offset + 2] = (value ushr 8).toByte()
        target[offset + 3] = value.toByte()
    }

    private fun readBe32(source: ByteArray, offset: Int): Int {
        val value = ((source[offset].toInt() and 0xFF) shl 24) or
            ((source[offset + 1].toInt() and 0xFF) shl 16) or
            ((source[offset + 2].toInt() and 0xFF) shl 8) or
            (source[offset + 3].toInt() and 0xFF)
        return value
    }

    companion object {
        const val CHUNK = 64 * 1024
        const val NONCE = 12
        const val FRAME_OVERHEAD = 32

        fun sha256Hex(file: File): String {
            val digest = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { input ->
                val buffer = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    digest.update(buffer, 0, n)
                }
            }
            return digest.digest().toHex()
        }

        fun openBytes(key: ByteArray, ciphertext: ByteArray, expectedManifestHex: String?): ByteArray {
            if (expectedManifestHex != null) {
                val actual = ciphertext.sha256Hex()
                if (!actual.equals(expectedManifestHex.trim(), ignoreCase = true)) {
                    throw LetheException.TransferError("ciphertext manifest mismatch -- file rejected")
                }
            }
            val out = ByteArrayOutputStream()
            Transfer(key).open(ByteArrayInputStream(ciphertext), out, expectedManifestHex)
            return out.toByteArray()
        }
    }
}

/**
 * File wrapper used by the app. Sealing writes a temp file and atomically
 * replaces the destination; opening verifies the manifest before decrypting
 * and only renames a fully verified plaintext temp file into place.
 */
object FileTransfer {
    fun sealFile(
        key: ByteArray,
        source: File,
        destination: File,
        nonceSource: (() -> ByteArray)? = null
    ): TransferStats {
        if (!source.isFile) throw LetheException.TransferError("plaintext source file is missing")
        destination.parentFile?.mkdirs()
        val temp = tempSibling(destination)
        val stats: TransferStats
        try {
            FileInputStream(source).use { input ->
                FileOutputStream(temp).use { output ->
                    stats = Transfer(key, nonceSource).seal(input, output)
                }
            }
            replace(temp, destination)
        } catch (e: LetheException.TransferError) {
            temp.delete()
            throw e
        } catch (e: IOException) {
            temp.delete()
            throw LetheException.TransferError("cannot seal file: ${e.message}", e)
        }
        val sidecar = File(destination.path + ".sha")
        val sidecarTemp = tempSibling(sidecar)
        try {
            FileOutputStream(sidecarTemp).use { it.write(stats.manifestHex.toByteArray(Charsets.UTF_8)) }
            replace(sidecarTemp, sidecar)
        } catch (e: IOException) {
            sidecarTemp.delete()
            throw LetheException.TransferError("cannot write ciphertext manifest: ${e.message}", e)
        }
        return stats
    }

    /**
     * Verify manifest -> decrypt to temp -> verify all tags -> rename.
     * The manifest comes from the signed envelope when supplied, otherwise
     * from the reference-compatible `.sha` sidecar. Missing manifest rejects.
     */
    fun openFile(
        key: ByteArray,
        ciphertext: File,
        destination: File,
        expectedManifestHex: String? = null
    ): TransferStats {
        if (!ciphertext.isFile) throw LetheException.TransferError("sealed file is missing")
        val sidecar = File(ciphertext.path + ".sha")
        val expected = (expectedManifestHex ?: if (sidecar.isFile) sidecar.readText().trim() else null)
            ?: throw LetheException.TransferError("integrity manifest missing -- file rejected")
        val actual = try {
            Transfer.sha256Hex(ciphertext)
        } catch (e: IOException) {
            throw LetheException.TransferError("cannot hash sealed file: ${e.message}", e)
        }
        if (!actual.equals(expected.trim(), ignoreCase = true)) {
            throw LetheException.TransferError("ciphertext manifest mismatch -- file rejected")
        }
        destination.parentFile?.mkdirs()
        val temp = tempSibling(destination)
        val stats: TransferStats
        try {
            FileInputStream(ciphertext).use { input ->
                FileOutputStream(temp).use { output ->
                    stats = Transfer(key).open(input, output, expected)
                }
            }
            replace(temp, destination)
        } catch (e: LetheException.TransferError) {
            temp.delete()
            throw e
        } catch (e: IOException) {
            temp.delete()
            throw LetheException.TransferError("cannot open file: ${e.message}", e)
        }
        return stats
    }

    private fun tempSibling(target: File): File =
        File(target.parentFile, ".${target.name}.tmp-${Crypto.randomBytes(6).toHex()}")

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
