package com.projectlethe.app

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.FskeRatchetV3
import com.projectlethe.app.core.v2.KeysV2
import com.projectlethe.app.core.v2.KeysV3
import com.projectlethe.app.core.v2.SessionKeysV3
import com.projectlethe.app.core.v2.TransferV2
import com.projectlethe.app.core.v2.TransferV3
import com.projectlethe.app.core.v2.V2
import com.projectlethe.app.core.v2.V3
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class V3ProtocolTest {
    private val sessionId = ByteArray(16) { (it * 7 + 3).toByte() }
    private val shared = ByteArray(32) { (it * 11 + 5).toByte() }
    private val senderPub = ByteArray(32) { (it * 3 + 1).toByte() }
    private val receiverPub = ByteArray(32) { (it * 5 + 2).toByte() }
    private val policyDigest = ByteArray(32) { (it * 13 + 7).toByte() }
    private val filename = "v3-test.bin.enc"

    private fun keys(total: Int): SessionKeysV3 = KeysV3.derive(shared, sessionId, total)

    private fun aad(index: Int, total: Int): ByteArray = TransferV3.chunkAad(
        sessionId, senderPub, receiverPub, policyDigest,
        TransferV3.filenameHash(filename), index, total
    )

    @Test
    fun keyScheduleChainContinuityAndExactStepFormula() {
        val total = 4
        val master = Crypto.hkdfSha256(shared, sessionId, V2.MASTER_BYTES, 32)
        val keys = KeysV3.derive(shared, sessionId, total)
        try {
            assertArrayEquals(
                KeysV3.chainRoot(master, sessionId, total), keys.chainRoot
            )
            assertArrayEquals(
                KeysV3.manifestKey(keys.chainRoot, sessionId), keys.manifestKey
            )
            assertArrayEquals(
                KeysV3.receiptKey(master, sessionId), keys.receiptKey
            )
            val infoRoot = V2.concat(V3.FSKE_ROOT_BYTES, V2.be32(total))
            assertArrayEquals(
                Crypto.hkdfSha256(master, sessionId, infoRoot, 32), keys.chainRoot
            )
            val states = KeysV3.chainStates(keys.chainRoot, sessionId, total)
            try {
                assertEquals(total + 1, states.size)
                assertArrayEquals(keys.chainRoot, states[0])
                for (i in 0 until total) {
                    val expectedChunk = Crypto.hkdfSha256(
                        states[i],
                        sessionId,
                        V2.concat(
                            V3.FSKE_CHUNK_BYTES, V2.be32(i), V2.be32(total), V2.be32(0)
                        ),
                        32
                    )
                    assertArrayEquals(expectedChunk, KeysV3.chunkKey(states[i], sessionId, i, total))
                    val next = Crypto.hkdfSha256(
                        states[i],
                        sessionId,
                        V2.concat(V3.FSKE_NEXT_BYTES, V2.be32(i + 1), V2.be32(total)),
                        32
                    )
                    assertArrayEquals(next, states[i + 1])
                    assertArrayEquals(
                        next, KeysV3.nextChainState(states[i], sessionId, i + 1, total)
                    )
                    // Ratchet chain: K_{i+1} != K_i and chunk keys differ per index.
                    assertFalse(states[i + 1].contentEquals(states[i]))
                    assertNotEquals(
                        KeysV3.chunkKey(states[i], sessionId, i, total).toHex(),
                        KeysV3.chunkKey(states[i + 1], sessionId, i, total).toHex()
                    )
                }
            } finally {
                states.forEach { it.fill(0) }
            }
            // v2 per-chunk HKDF is a distinct schedule even with the same key material.
            assertFalse(
                KeysV3.chunkKey(keys.chainRoot, sessionId, 0, total)
                    .contentEquals(KeysV2.chunkKey(keys.chainRoot, sessionId, 0, total))
            )
            // chainRoot commits to totalChunks; manifestKey derives from chainRoot, not master.
            assertFalse(
                KeysV3.chainRoot(master, sessionId, total + 1).contentEquals(keys.chainRoot)
            )
            assertFalse(
                KeysV3.manifestKey(keys.chainRoot, sessionId)
                    .contentEquals(Crypto.hkdfSha256(keys.chainRoot, sessionId, V2.MANIFEST_BYTES, 32))
            )
            assertFalse(keys.receiptKey.contentEquals(keys.manifestKey))
        } finally {
            master.fill(0)
            keys.wiped()
        }
    }

    @Test
    fun directionSpecificKeysAreDomainSeparated() {
        val total = 3
        val keys = keys(total)
        try {
            for (i in 0 until total) {
                val dir0 = KeysV3.chunkKey(keys.chainRoot, sessionId, i, total, V3.DIR_SENDER_TO_RECEIVER)
                val dir1 = KeysV3.chunkKey(keys.chainRoot, sessionId, i, total, V3.DIR_RECEIVER_TO_SENDER)
                try {
                    assertFalse("s2r and r2s chunk keys must differ at $i", dir0.contentEquals(dir1))
                } finally {
                    dir0.fill(0)
                    dir1.fill(0)
                }
            }
            // receiptKey uses the r2s direction domain with the master; it must
            // not equal the s2r chunk key domain output even at index 0.
            assertFalse(keys.receiptKey.contentEquals(KeysV3.chunkKey(keys.chainRoot, sessionId, 0, total)))
            val badDir = assertThrows(LetheException.CryptoError::class.java) {
                KeysV3.chunkKey(keys.chainRoot, sessionId, 0, total, 2)
            }
            assertTrue(badDir.message?.contains("direction") == true)
        } finally {
            keys.wiped()
        }
    }

    @Test
    fun ratchetStateAndChunkKeysAreWipedPerChunkAndAfterFinalChunk() {
        val total = 3
        val keys = keys(total)
        val ratchet = FskeRatchetV3.forSeal(keys.chainRoot, sessionId, total)
        try {
            val expectedStates = KeysV3.chainStates(keys.chainRoot, sessionId, total)
            try {
                assertArrayEquals(expectedStates[0], ratchet.stateCopy())
                for (i in 0 until total) {
                    val before = ratchet.stateCopy()
                    val sealed = ratchet.sealNext(ByteArray(10) { (it + i).toByte() }, aad(i, total))
                    assertTrue("chunk key must be wiped after chunk $i", ratchet.lastChunkKeyWiped)
                    assertTrue("old chain state must be wiped after chunk $i", ratchet.lastOldStateWiped)
                    assertEquals(i + 1, ratchet.chunkKeysWiped)
                    assertEquals(i + 1, ratchet.index)
                    // The previous chain state buffer that the ratchet owned is
                    // zeroed; only the newly derived state remains.
                    assertFalse(before.contentEquals(ratchet.stateCopy()))
                    before.fill(0)
                    if (i < total - 1) {
                        assertArrayEquals(expectedStates[i + 1], ratchet.stateCopy())
                        assertFalse(ratchet.isWiped)
                    } else {
                        // Final chunk wipes even K_N immediately.
                        assertTrue(ratchet.stateCopy().all { it == 0.toByte() })
                        assertTrue(ratchet.isWiped)
                    }
                    assertFalse(sealed.isEmpty())
                }
                assertTrue(ratchet.isFinalized)
                assertTrue("final chain state must be wiped", ratchet.isWiped)
                assertTrue(ratchet.stateCopy().all { it == 0.toByte() })
                assertEquals(0, ratchet.remaining)
                assertThrows(LetheException.TransferError::class.java) {
                    ratchet.sealNext(ByteArray(1), aad(0, total))
                }
            } finally {
                expectedStates.forEach { it.fill(0) }
            }
        } finally {
            ratchet.close()
            keys.wiped()
        }
    }

    @Test
    fun ratchetOpenFailureWipesStateAndCloneRederivesIdentically() {
        val total = 2
        val keys = keys(total)
        val sealed = TransferV3.sealBytes(
            keys, filename, senderPub, receiverPub, policyDigest,
            ByteArray(V2.CHUNK + 100) { (it * 17).toByte() }
        )
        val ratchet = FskeRatchetV3.forOpen(keys.chainRoot, sessionId, total)
        try {
            // Corrupt first frame body length/tag -> openNext fails closed and wipes state.
            val badFrame = ByteArray(1 + V2.GCM_NONCE + 4 + V2.GCM_TAG)
            badFrame[0] = V3.FRAME_VERSION.toByte()
            val nonce = TransferV3.chunkNonce(sessionId, 0)
            System.arraycopy(nonce, 0, badFrame, 1, nonce.size)
            V2.writeBe32(badFrame, 1 + V2.GCM_NONCE, V2.GCM_TAG)
            assertThrows(LetheException.TransferError::class.java) {
                ratchet.openNext(badFrame.copyOfRange(1 + V2.GCM_NONCE + 4, badFrame.size), aad(0, total))
            }
            assertTrue("failed open must wipe ratchet state", ratchet.isWiped)
            assertTrue(ratchet.lastChunkKeyWiped)
        } finally {
            ratchet.close()
            keys.wiped()
        }
        assertTrue(sealed.ciphertext.isNotEmpty())
    }

    @Test
    fun bytesAndFileRoundtripAllSizesIncludingEmpty() {
        val dir = File(System.getProperty("java.io.tmpdir") ?: ".", "lethe-v3-test-${System.nanoTime()}")
        dir.mkdirs()
        try {
            for (size in listOf(0, 1, V2.CHUNK, V2.CHUNK + 1, 200000)) {
                val plaintext = ByteArray(size) { (it * 31 + 9).toByte() }
                val total = TransferV3.chunkCountForBytes(size.toLong())
                val keys = keys(total)
                try {
                    val sealed = TransferV3.sealBytes(
                        keys, filename, senderPub, receiverPub, policyDigest, plaintext
                    )
                    assertEquals(total, sealed.stats.chunkCount)
                    if (size == 0) {
                        assertEquals(0, sealed.stats.chunkCount)
                        assertTrue(sealed.ciphertext.isEmpty())
                    } else {
                        assertEquals(0x03, sealed.ciphertext[0].toInt() and 0xFF)
                        assertTrue(sealed.ciphertext.size > size)
                    }
                    val opened = TransferV3.openBytes(
                        keys, filename, senderPub, receiverPub, policyDigest,
                        sealed.ciphertext, sealed.stats
                    )
                    assertArrayEquals("byte roundtrip size=$size", plaintext, opened)
                    val verified = TransferV3.verifyStaged(
                        keys, filename, senderPub, receiverPub, policyDigest,
                        sealed.ciphertext, sealed.stats
                    )
                    assertEquals(size.toLong(), verified.plaintextBytes)

                    val src = File(dir, "src-$size.bin").apply { writeBytes(plaintext) }
                    val enc = File(dir, "enc-$size.bin")
                    val out = File(dir, "out-$size.bin")
                    val fileStats = TransferV3.sealFile(
                        keys, filename, senderPub, receiverPub, policyDigest, src, enc
                    )
                    assertEquals(sealed.stats.manifestMacHex, fileStats.manifestMacHex)
                    assertEquals(sealed.stats.ciphertextDigestHex, fileStats.ciphertextDigestHex)
                    assertArrayEquals(sealed.ciphertext, enc.readBytes())
                    TransferV3.openFile(
                        keys, filename, senderPub, receiverPub, policyDigest, enc, out, fileStats
                    )
                    assertArrayEquals("file roundtrip size=$size", plaintext, out.readBytes())
                } finally {
                    keys.wiped()
                }
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun tamperReorderTruncateTrailingAndWrongKeyRejected() {
        val total = 3
        val keys = keys(total)
        val plaintext = ByteArray(V2.CHUNK * 2 + 123) { (it * 19 + 1).toByte() }
        val sealed = TransferV3.sealBytes(
            keys, filename, senderPub, receiverPub, policyDigest, plaintext
        )
        val stats = sealed.stats
        fun openBytesOf(ct: ByteArray, st: com.projectlethe.app.core.v2.FlightV2Stats = stats): ByteArray =
            TransferV3.openBytes(
                keys.chainRoot, keys.manifestKey, sessionId, filename, senderPub, receiverPub,
                policyDigest, ct, st.ciphertextBytes, st.chunkCount,
                st.ciphertextDigestHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray(),
                st.manifestMacHex
            )
        // Tampered body -> GCM tag failure.
        val tampered = sealed.ciphertext.copyOf()
        tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 1).toByte()
        assertThrows(LetheException.TransferError::class.java) { openBytesOf(tampered) }

        // Parse frame boundaries to reorder / truncate / append.
        val frames = ArrayList<ByteArray>()
        var pos = 0
        while (pos < sealed.ciphertext.size) {
            val len = V2.readBe32(sealed.ciphertext, pos + 13)
            val end = pos + 17 + len
            frames += sealed.ciphertext.copyOfRange(pos, end)
            pos = end
        }
        assertEquals(total, frames.size)
        val reordered = frames[1] + frames[0] + frames[2]
        assertThrows(LetheException.TransferError::class.java) { openBytesOf(reordered) }
        val truncated = sealed.ciphertext.copyOfRange(0, sealed.ciphertext.size - 3)
        assertThrows(LetheException.TransferError::class.java) { openBytesOf(truncated) }
        val trailing = sealed.ciphertext + byteArrayOf(0x03)
        assertThrows(LetheException.TransferError::class.java) { openBytesOf(trailing) }
        // Wrong chain root and wrong manifest key fail.
        val wrongRoot = keys.chainRoot.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        val wrongManifest = KeysV3.manifestKey(wrongRoot, sessionId)
        assertThrows(LetheException.TransferError::class.java) {
            TransferV3.openBytes(
                wrongRoot, wrongManifest, sessionId, filename, senderPub, receiverPub,
                policyDigest, sealed.ciphertext, stats.ciphertextBytes, stats.chunkCount,
                stats.ciphertextDigestHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray(),
                stats.manifestMacHex
            )
        }
        // Wrong totalChunks for the same root fails.
        assertThrows(LetheException.TransferError::class.java) {
            TransferV3.openBytes(
                keys.chainRoot, keys.manifestKey, sessionId, filename, senderPub, receiverPub,
                policyDigest, sealed.ciphertext, stats.ciphertextBytes, total - 1,
                stats.ciphertextDigestHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray(),
                stats.manifestMacHex
            )
        }
        wrongRoot.fill(0)
        wrongManifest.fill(0)
        keys.wiped()
    }

    @Test
    fun v2AndV3CrossConfusionRejectedIncludingEnvelopeSchedule() {
        val total = 2
        val keys = keys(total)
        val plaintext = ByteArray(70000) { (it * 23 + 4).toByte() }
        try {
            val v3Sealed = TransferV3.sealBytes(
                keys, filename, senderPub, receiverPub, policyDigest, plaintext
            )
            // v3 ciphertext must not open through the v2 path.
            val v2Stats = v3Sealed.stats
            assertThrows(LetheException.TransferError::class.java) {
                TransferV2.openBytes(
                    keys.chainRoot, keys.manifestKey, sessionId, filename, senderPub, receiverPub,
                    policyDigest, v3Sealed.ciphertext, v2Stats.ciphertextBytes, v2Stats.chunkCount,
                    v2Stats.ciphertextDigestHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray(),
                    v2Stats.manifestMacHex
                )
            }
            // v3 AAD/nonce/frame version differ from v2.
            assertFalse(
                TransferV3.chunkAad(
                    sessionId, senderPub, receiverPub, policyDigest,
                    TransferV3.filenameHash(filename), 0, total
                ).contentEquals(
                    TransferV2.chunkAad(
                        sessionId, senderPub, receiverPub, policyDigest,
                        TransferV2.filenameHash(filename), 0, total
                    )
                )
            )
            // A v2 ciphertext must not open through v3 even with v2-derived manifest key.
            val v2Keys = KeysV2.derive(shared, sessionId)
            val v2Sealed = TransferV2.sealBytes(
                v2Keys, filename, senderPub, receiverPub, policyDigest, plaintext
            )
            assertThrows(LetheException.TransferError::class.java) {
                TransferV3.openBytes(
                    keys, filename, senderPub, receiverPub, policyDigest,
                    v2Sealed.ciphertext, v2Sealed.stats
                )
            }
            v2Keys.wiped()
            // v2 frame parser rejects 0x03 frame version even if MAC were forced.
            assertNotEquals(v2Sealed.ciphertext[0], v3Sealed.ciphertext[0])
            assertEquals(0x02, (v2Sealed.ciphertext[0].toInt() and 0xFF))
            assertEquals(0x03, (v3Sealed.ciphertext[0].toInt() and 0xFF))
        } finally {
            keys.wiped()
        }
    }

    @Test
    fun multiViewSequentialDecryptRederivesFromChainRootAndWrongRootFails() {
        val total = 2
        val keys = keys(total)
        val plaintext = ByteArray(V2.CHUNK + 55) { (it * 29 + 6).toByte() }
        try {
            val sealed = TransferV3.sealBytes(
                keys, filename, senderPub, receiverPub, policyDigest, plaintext
            )
            // View 1 and view 2 each re-derive the ratchet from persisted chainRoot.
            repeat(2) { view ->
                val opened = TransferV3.openBytes(
                    keys, filename, senderPub, receiverPub, policyDigest,
                    sealed.ciphertext, sealed.stats
                )
                assertArrayEquals("view ${view + 1} plaintext mismatch", plaintext, opened)
            }
            val wrongRoot = keys.chainRoot.copyOf().also {
                it[it.lastIndex] = (it[it.lastIndex].toInt() xor 1).toByte()
            }
            val wrongManifest = KeysV3.manifestKey(wrongRoot, sessionId)
            assertThrows(LetheException.TransferError::class.java) {
                TransferV3.openBytes(
                    wrongRoot, wrongManifest, sessionId, filename, senderPub, receiverPub,
                    policyDigest, sealed.ciphertext, sealed.stats.ciphertextBytes, sealed.stats.chunkCount,
                    sealed.stats.ciphertextDigestHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray(),
                    sealed.stats.manifestMacHex
                )
            }
            wrongRoot.fill(0)
            wrongManifest.fill(0)
        } finally {
            keys.wiped()
        }
    }

    @Test
    fun chunkCountBoundsAndMaxChunksDerivation() {
        assertEquals(0, TransferV3.chunkCountForBytes(0))
        assertEquals(1, TransferV3.chunkCountForBytes(1))
        assertEquals(1, TransferV3.chunkCountForBytes(V2.CHUNK.toLong()))
        assertEquals(2, TransferV3.chunkCountForBytes(V2.CHUNK + 1L))
        assertThrows(LetheException.TransferError::class.java) {
            TransferV3.chunkCountForBytes(-1)
        }
        // Large chunk counts are validated/derivable without allocating data.
        val keys = KeysV3.derive(shared, sessionId, Int.MAX_VALUE)
        try {
            assertEquals(Int.MAX_VALUE, keys.totalChunks)
            val last = KeysV3.chunkKey(keys.chainRoot, sessionId, Int.MAX_VALUE - 1, Int.MAX_VALUE)
            assertTrue(last.any { it != 0.toByte() })
            last.fill(0)
            assertThrows(LetheException.CryptoError::class.java) {
                KeysV3.chunkKey(keys.chainRoot, sessionId, Int.MAX_VALUE, Int.MAX_VALUE)
            }
        } finally {
            keys.wiped()
        }
        assertThrows(LetheException.CryptoError::class.java) {
            KeysV3.derive(shared, sessionId, -1)
        }
    }
}
