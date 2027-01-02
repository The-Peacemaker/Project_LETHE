package com.projectlethe.app.selftest

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.base64ToBytes
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.toBase64
import com.projectlethe.app.core.toPlainMap
import com.projectlethe.app.core.LetheException
import com.projectlethe.app.core.constantTimeEquals
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.CanonicalJsonV2
import com.projectlethe.app.core.v2.CompleteOutcomeV3
import com.projectlethe.app.core.v2.FlightV2Stats
import com.projectlethe.app.core.v2.InMemoryTapFieldV2
import com.projectlethe.app.core.v2.KeysV2
import com.projectlethe.app.core.v2.KeysV3
import com.projectlethe.app.core.v2.LetheDeviceV2
import com.projectlethe.app.core.v2.PccpV2
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.ReceiveOutcomeV3
import com.projectlethe.app.core.v2.RevocationEntry
import com.projectlethe.app.core.v2.RevocationIssuerError
import com.projectlethe.app.core.v2.RevocationSignatureError
import com.projectlethe.app.core.v2.RevocationV3
import com.projectlethe.app.core.v2.SessionKeysV3
import com.projectlethe.app.core.v2.TapCodecV2
import com.projectlethe.app.core.v2.TapCodecV3Extra
import com.projectlethe.app.core.v2.TapExtraV3
import com.projectlethe.app.core.v2.TapMessageV2
import com.projectlethe.app.core.v2.TapTeraProof
import com.projectlethe.app.core.v2.TeraV2
import com.projectlethe.app.core.v2.TransferV2
import com.projectlethe.app.core.v2.TransferV3
import com.projectlethe.app.core.v2.V2
import com.projectlethe.app.core.v2.V3
import org.json.JSONObject
import java.io.File

/**
 * Cross-language checks against tools/vectors/lethe_v3_vectors.json, produced
 * by the Python reference implementation (tools/reference_v2.py). The caller
 * passes the vector JSON text; no file reads happen inside these checks.
 */
object V3VectorChecks {
    fun run(vectorJson: String, @Suppress("UNUSED_PARAMETER") workDir: File? = null): SuiteResult {
        val root = try {
            JSONObject(vectorJson)
        } catch (e: Exception) {
            return SuiteResult(
                "LETHE v3 FSKE reference vectors | Python <-> Kotlin byte interop",
                listOf(CheckResult(0, "Load v3 vector bundle", false, "vector JSON unreadable: ${e.message}", 0))
            )
        }
        val results = ArrayList<CheckResult>()
        fun check(id: Int, name: String, block: () -> String) {
            val started = System.nanoTime()
            val result = try {
                CheckResult(id, name, true, block(), (System.nanoTime() - started) / 1_000_000L)
            } catch (t: Throwable) {
                CheckResult(
                    id, name, false,
                    (t.message ?: t::class.java.simpleName).take(400),
                    (System.nanoTime() - started) / 1_000_000L
                )
            }
            results += result
        }

        val session = root.getJSONObject("session")
        val flight = root.getJSONObject("flight")
        val pccp = root.getJSONObject("pccp")
        val sessionId = session.getString("session_id_hex").hexToBytes()
        val chainRoot = session.getString("chain_root_hex").hexToBytes()
        val manifestKey = session.getString("manifest_key_hex").hexToBytes()
        val receiptKey = session.getString("receipt_key_hex").hexToBytes()
        val totalChunks = session.getInt("total_chunks")
        val senderPub = root.getJSONObject("identities").getJSONObject("sender")
            .getString("public_key_hex").hexToBytes()
        val receiverPub = root.getJSONObject("identities").getJSONObject("receiver")
            .getString("public_key_hex").hexToBytes()
        val policy = PolicyV2.fromMap(session.getJSONObject("policy").toPlainMap())
        val policies = emptyList<PolicyV2>()
        val policyDigest = session.getString("policy_digest_hex").hexToBytes()
        val filename = session.getString("filename")
        val ciphertext = flight.getString("ciphertext_base64").base64ToBytes()
        val plaintext = flight.getString("plaintext_base64").base64ToBytes()
        val stats = FlightV2Stats(
            chunkCount = flight.getInt("chunk_count"),
            plaintextBytes = flight.getLong("plaintext_size"),
            ciphertextBytes = flight.getLong("ciphertext_size"),
            ciphertextDigestHex = flight.getString("ciphertext_sha256_hex"),
            manifestMacHex = flight.getString("manifest_mac_hex"),
            elapsedMs = 0L
        )

        check(1, "V3 vector schema, issuer and sender/receiver identities/rings") {
            assertTrue(root.getInt("schema") == 3, "vector schema must be 3")
            assertTrue(root.getString("schedule") == V3.SCHEDULE_RATCHET, "schedule tag mismatch")
            val issuerSeed = root.getJSONObject("test_issuer").getString("seed_hex").hexToBytes()
            val issuerPub = Crypto.ed25519PublicFromSeed(issuerSeed)
            assertTrue(
                issuerPub.toHex() == root.getJSONObject("test_issuer").getString("public_key_hex"),
                "test issuer public key mismatch"
            )
            for ((name, seedHex) in listOf(
                "sender" to root.getJSONObject("identities").getJSONObject("sender").getString("seed_hex"),
                "receiver" to root.getJSONObject("identities").getJSONObject("receiver").getString("seed_hex")
            )) {
                val seed = seedHex.hexToBytes()
                val derived = Crypto.ed25519PublicFromSeed(seed)
                val entry = root.getJSONObject("identities").getJSONObject(name)
                assertTrue(derived.toHex() == entry.getString("public_key_hex"), "$name identity key mismatch")
                val ringEntry = root.getJSONObject("rings").getJSONObject(name)
                val ring = Ring.unpack(ringEntry.getString("ring_image_hex").hexToBytes())
                assertTrue(ring.verify(issuerPub), "$name ring issuer signature failed")
                assertTrue(ring.devicePub.contentEquals(derived), "$name ring device key mismatch")
                assertTrue(ring.pack().size == 128, "$name ring must be 128 bytes")
            }
            "schema=3, schedule=${V3.SCHEDULE_RATCHET}, identities and 128-byte rings match"
        }

        check(2, "V3 ratchet key schedule: master, chainRoot, manifestKey, receiptKey, chain states, chunk keys + direction") {
            val shared = session.getString("shared_secret_hex").hexToBytes()
            val master = Crypto.hkdfSha256(shared, sessionId, V2.MASTER_BYTES, V2.KEY_BYTES)
            try {
                assertTrue(master.toHex() == session.getString("master_key_hex"), "master key mismatch")
                assertTrue(
                    KeysV3.chainRoot(master, sessionId, totalChunks).toHex() == session.getString("chain_root_hex"),
                    "chainRoot mismatch"
                )
                assertTrue(
                    KeysV3.manifestKey(chainRoot, sessionId).toHex() == session.getString("manifest_key_hex"),
                    "manifestKey mismatch (must derive from chainRoot)"
                )
                assertTrue(
                    KeysV3.receiptKey(master, sessionId).toHex() == session.getString("receipt_key_hex"),
                    "receiptKey mismatch"
                )
                val keys: SessionKeysV3 = KeysV3.derive(shared, sessionId, totalChunks)
                try {
                    assertTrue(keys.chainRoot.contentEquals(chainRoot), "derive(shared) chainRoot mismatch")
                    assertTrue(keys.manifestKey.contentEquals(manifestKey), "derive(shared) manifestKey mismatch")
                    assertTrue(keys.receiptKey.contentEquals(receiptKey), "derive(shared) receiptKey mismatch")
                    assertTrue(keys.totalChunks == totalChunks, "derive(shared) totalChunks mismatch")
                } finally {
                    keys.wiped()
                }
                val statesArr = session.getJSONArray("chain_states_hex")
                assertTrue(statesArr.length() == totalChunks + 1, "chain_states length mismatch")
                var state = chainRoot.copyOf()
                assertTrue(state.toHex() == statesArr.getString(0), "K0 mismatch")
                val chunkKeys = session.getJSONArray("chunk_keys_hex")
                val chunkKeysDir1 = session.getJSONArray("chunk_keys_direction1_hex")
                assertTrue(chunkKeys.length() == totalChunks, "chunk_keys length mismatch")
                for (i in 0 until totalChunks) {
                    val chunkKey = KeysV3.chunkKey(state, sessionId, i, totalChunks)
                    try {
                        assertTrue(chunkKey.toHex() == chunkKeys.getString(i), "chunkKey[$i] mismatch")
                        val dir1 = KeysV3.chunkKey(state, sessionId, i, totalChunks, V3.DIR_RECEIVER_TO_SENDER)
                        try {
                            assertTrue(dir1.toHex() == chunkKeysDir1.getString(i), "dir1 chunkKey[$i] mismatch")
                            assertTrue(!chunkKey.contentEquals(dir1), "direction keys must differ at index $i")
                        } finally {
                            dir1.fill(0)
                        }
                        assertTrue(
                            !chunkKey.contentEquals(KeysV2.chunkKey(chainRoot, sessionId, i, totalChunks)),
                            "v3 chunk key must differ from v2 per-chunk HKDF"
                        )
                    } finally {
                        chunkKey.fill(0)
                    }
                    val next = KeysV3.nextChainState(state, sessionId, i + 1, totalChunks)
                    state.fill(0)
                    state = next
                    assertTrue(state.toHex() == statesArr.getString(i + 1), "K${i + 1} mismatch")
                }
                state.fill(0)
                assertTrue(
                    !KeysV3.chainRoot(master, sessionId, totalChunks + 1).contentEquals(chainRoot),
                    "chainRoot must bind totalChunks"
                )
                assertTrue(!receiptKey.contentEquals(manifestKey), "receipt and manifest keys must differ")
            } finally {
                master.fill(0)
            }
            "master/chainRoot/manifestKey/receiptKey/K0..K4/chunkKeys (dir 0 and 1) match exact vector bytes"
        }

        check(3, "V3 flight sealBytes reproduces exact frames, nonces, AAD, digest and manifest MAC") {
            val frames = flight.getJSONArray("frames")
            assertTrue(frames.length() == totalChunks, "frame count mismatch")
            val fHash = TransferV3.filenameHash(filename)
            val rebuilt = java.io.ByteArrayOutputStream()
            for (i in 0 until totalChunks) {
                val entry = frames.getJSONObject(i)
                val frameBytes = entry.getString("frame_base64").base64ToBytes()
                assertTrue(frameBytes[0] == V3.FRAME_VERSION.toByte(), "frame[$i] version must be 0x03")
                assertTrue(
                    entry.getString("nonce_hex") == TransferV3.chunkNonce(sessionId, i).toHex(),
                    "frame[$i] nonce mismatch"
                )
                val aad = TransferV3.chunkAad(
                    sessionId, senderPub, receiverPub, policyDigest, fHash, i, totalChunks
                )
                assertTrue(entry.getString("aad_hex") == aad.toHex(), "frame[$i] AAD mismatch")
                assertTrue(aad.toHex().startsWith(V3.AAD.toByteArray(Charsets.US_ASCII).toHex()), "AAD domain mismatch")
                assertTrue(
                    entry.getString("ciphertext_sha256_hex") == frameBytes.sha256().toHex(),
                    "frame[$i] digest mismatch"
                )
                rebuilt.write(frameBytes)
            }
            assertTrue(rebuilt.toByteArray().contentEquals(ciphertext), "frame stream does not match ciphertext")
            val sealed = TransferV3.sealBytes(
                chainRoot, manifestKey, sessionId, filename,
                senderPub, receiverPub, policyDigest, plaintext
            )
            assertTrue(sealed.ciphertext.contentEquals(ciphertext), "v3 sealBytes ciphertext mismatch")
            assertTrue(sealed.stats.chunkCount == totalChunks, "chunkCount mismatch")
            assertTrue(sealed.stats.ciphertextDigestHex == flight.getString("ciphertext_sha256_hex"), "digest mismatch")
            assertTrue(sealed.stats.manifestMacHex == flight.getString("manifest_mac_hex"), "manifest MAC mismatch")
            assertTrue(
                sealed.stats.manifestMacHex != TransferV2.manifestMacHex(
                    manifestKey, sessionId, ciphertext.size.toLong(), totalChunks, ciphertext.sha256()
                ),
                "v3 manifest MAC must differ from v2 domain"
            )
            "0x03 frames, nonces, AAD (LETHE:v3:AAD), ciphertext, digest and manifest MAC match byte-for-byte"
        }

        check(4, "V3 openBytes/verifyStaged roundtrip Python ciphertext; wrong root/total rejected") {
            fun openWith(root: ByteArray, manifest: ByteArray): ByteArray = TransferV3.openBytes(
                root, manifest, sessionId, filename, senderPub, receiverPub, policyDigest,
                ciphertext, stats.ciphertextBytes, stats.chunkCount,
                stats.ciphertextDigestHex.hexToBytes(), stats.manifestMacHex
            )
            fun verifyWith(root: ByteArray, manifest: ByteArray) = TransferV3.verifyStaged(
                root, manifest, sessionId, filename, senderPub, receiverPub, policyDigest,
                ciphertext, stats.ciphertextBytes, stats.chunkCount,
                stats.ciphertextDigestHex.hexToBytes(), stats.manifestMacHex
            )
            val opened = openWith(chainRoot, manifestKey)
            assertTrue(opened.contentEquals(plaintext), "v3 openBytes plaintext mismatch")
            val verified = verifyWith(chainRoot, manifestKey)
            assertTrue(verified.plaintextBytes == plaintext.size.toLong(), "verifyStaged plaintext size mismatch")
            assertTrue(verified.chunkCount == totalChunks, "verifyStaged chunk count mismatch")
            val wrongRoot = chainRoot.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
            val wrongManifest = KeysV3.manifestKey(wrongRoot, sessionId)
            var failed = false
            try {
                openWith(wrongRoot, wrongManifest)
            } catch (_: Exception) {
                failed = true
            } finally {
                wrongRoot.fill(0)
                wrongManifest.fill(0)
            }
            assertTrue(failed, "wrong chain root must fail v3 open")
            // v2 parser must reject v3 0x03 frames (cross-confusion).
            var v2Rejected = false
            try {
                TransferV2.openBytes(
                    chainRoot, manifestKey, sessionId, filename, senderPub, receiverPub, policyDigest,
                    ciphertext, stats.ciphertextBytes, stats.chunkCount,
                    stats.ciphertextDigestHex.hexToBytes(), stats.manifestMacHex
                )
            } catch (_: Exception) {
                v2Rejected = true
            }
            assertTrue(v2Rejected, "v2 parser must reject v3 frames")
            "Python v3 ciphertext opens/verifies in Kotlin; wrong root and v2 cross-confusion rejected"
        }

        check(5, "V3 receipt MAC matches exact hex vector (direction 1 domain)") {
            val manifestMacHex = flight.getString("manifest_mac_hex")
            val receipt = TransferV3.receiptMacHex(receiptKey, sessionId, manifestMacHex, ciphertext.size.toLong())
            assertTrue(receipt == flight.getString("receipt_mac_hex"), "v3 receipt MAC mismatch")
            assertTrue(
                TransferV3.verifyReceiptMac(receiptKey, sessionId, manifestMacHex, ciphertext.size.toLong(), receipt),
                "v3 receipt MAC did not verify"
            )
            assertTrue(
                receipt != TransferV2.receiptMacHex(receiptKey, sessionId, manifestMacHex, ciphertext.size.toLong()),
                "v3 receipt MAC must differ from v2 domain"
            )
            assertTrue(
                !TransferV3.verifyReceiptMac(receiptKey, sessionId, manifestMacHex, ciphertext.size.toLong(), "00".repeat(32)),
                "forged receipt MAC verified"
            )
            "receiptMac(receiptKey, sessionId, manifest_mac, ciphertext_size) matches vector and rejects forgeries"
        }

        check(6, "V3 signed envelope with schedule reproduces canonical JSON, signature and envelope JSON") {
            assertTrue(pccp.getString("schedule") == V3.SCHEDULE_RATCHET, "pccp schedule field mismatch")
            val env = PccpV2.fromJson(pccp.getString("envelope_json"))
            assertTrue(env.schedule == V3.SCHEDULE_RATCHET, "parsed envelope schedule missing")
            assertTrue(env.verifySignature(), "Python v3 envelope signature did not verify")
            val unsignedCanonical = CanonicalJsonV2.encode(env.unsignedMap())
            assertTrue(unsignedCanonical == pccp.getString("unsigned_canonical"), "unsigned canonical JSON mismatch")
            assertTrue(unsignedCanonical.contains("\"schedule\":\"fske_ratchet_v3\""), "schedule not in signed map")
            assertTrue(env.canonSigned().toHex() == pccp.getString("signed_preimage_hex"), "signed preimage mismatch")
            assertTrue(env.signature == pccp.getString("signature"), "envelope signature mismatch")
            assertTrue(env.toJson() == pccp.getString("envelope_json"), "envelope JSON mismatch")
            assertTrue(env.checkIntegrity(ciphertext), "envelope integrity failed")
            assertTrue(
                env.checkManifestMac(manifestKey, ciphertext.size.toLong(), totalChunks, ciphertext.sha256()),
                "v3 envelope manifest MAC check failed"
            )
            val senderIdentity = SoftwareIdentity(
                root.getJSONObject("identities").getJSONObject("sender").getString("seed_hex").hexToBytes()
            )
            val resealed = PccpV2.seal(
                filename = pccp.getString("filename"),
                policy = policy,
                sender = senderIdentity,
                sessionId = sessionId,
                ciphertextDigest = ciphertext.sha256(),
                ciphertextSize = ciphertext.size.toLong(),
                chunkCount = totalChunks,
                manifestMac = flight.getString("manifest_mac_hex"),
                policies = policies,
                schedule = V3.SCHEDULE_RATCHET
            )
            assertTrue(resealed.signature == pccp.getString("signature"), "resealed envelope signature differs")
            assertTrue(resealed.toJson() == pccp.getString("envelope_json"), "resealed envelope JSON differs")
            val legacy = resealed.copy(schedule = null)
            assertTrue(!CanonicalJsonV2.encode(legacy.unsignedMap()).contains("\"schedule\""), "null schedule leaked into canonical map")
            "schedule is signed; canonical JSON, preimage, Ed25519 signature, JSON and MAC check match exactly"
        }

        check(7, "V3 empty file and chunk boundary roundtrips (1, 65536, 65537 bytes)") {
            val tinyRoot = ByteArray(32) { (it * 9 + 1).toByte() }
            val tinyManifest = KeysV3.manifestKey(tinyRoot, sessionId)
            try {
                val emptySealed = TransferV3.sealBytes(
                    tinyRoot, tinyManifest, sessionId, filename, senderPub, receiverPub, policyDigest, ByteArray(0)
                )
                assertTrue(emptySealed.stats.chunkCount == 0, "empty file chunk count")
                assertTrue(emptySealed.ciphertext.isEmpty(), "empty file must have zero frames")
                fun openBytesOf(cipher: ByteArray, st: FlightV2Stats): ByteArray = TransferV3.openBytes(
                    tinyRoot, tinyManifest, sessionId, filename, senderPub, receiverPub, policyDigest,
                    cipher, st.ciphertextBytes, st.chunkCount, st.ciphertextDigestHex.hexToBytes(), st.manifestMacHex
                )
                val emptyOpened = openBytesOf(emptySealed.ciphertext, emptySealed.stats)
                assertTrue(emptyOpened.size == 0, "empty file roundtrip")
                for (size in listOf(1, V2.CHUNK, V2.CHUNK + 1)) {
                    val pt = ByteArray(size) { (it * 13 + 5).toByte() }
                    val sealed = TransferV3.sealBytes(
                        tinyRoot, tinyManifest, sessionId, filename, senderPub, receiverPub, policyDigest, pt
                    )
                    val opened = openBytesOf(sealed.ciphertext, sealed.stats)
                    assertTrue(opened.contentEquals(pt), "roundtrip mismatch for size $size")
                }
            } finally {
                tinyRoot.fill(0)
                tinyManifest.fill(0)
            }
            "empty file uses zero frames; 1/65536/65537-byte files roundtrip through the v3 ratchet"
        }

        check(8, "V3 per-tap TERA binding: tap vectors verify meta.tera record, monotonic and pinned rules") {
            val issuerPub = root.getJSONObject("test_issuer").getString("public_key_hex").hexToBytes()
            val tapsObj = root.getJSONObject("v3_taps")
            val senderIdentity = SoftwareIdentity(
                root.getJSONObject("identities").getJSONObject("sender").getString("seed_hex").hexToBytes()
            )
            val receiverIdentity = SoftwareIdentity(
                root.getJSONObject("identities").getJSONObject("receiver").getString("seed_hex").hexToBytes()
            )
            val senderRing = Ring.unpack(
                root.getJSONObject("rings").getJSONObject("sender").getString("ring_image_hex").hexToBytes()
            )
            val receiverRing = Ring.unpack(
                root.getJSONObject("rings").getJSONObject("receiver").getString("ring_image_hex").hexToBytes()
            )
            val tap1Obj = tapsObj.getJSONObject("tap1")
            val tap2Obj = tapsObj.getJSONObject("tap2")
            val tap1 = TapCodecV2.fromJson(tap1Obj.getString("transport_json"))
            val tap2 = TapCodecV2.fromJson(tap2Obj.getString("transport_json"))
            assertTrue(tap1.tag == "tap1" && tap2.tag == "tap2", "v3 tap tags mismatch")
            assertTrue(tap1.canonV2().toHex() == tap1Obj.getString("canonical_hex"), "tap1 canonical mismatch")
            assertTrue(tap2.canonV2().toHex() == tap2Obj.getString("canonical_hex"), "tap2 canonical mismatch")
            assertTrue(tap1.signature.toHex() == tap1Obj.getString("signature_hex"), "tap1 signature mismatch")
            assertTrue(tap2.signature.toHex() == tap2Obj.getString("signature_hex"), "tap2 signature mismatch")
            assertTrue(tap1.toJson() == tap1Obj.getString("transport_json"), "tap1 transport json mismatch")
            assertTrue(tap2.toJson() == tap2Obj.getString("transport_json"), "tap2 transport json mismatch")
            assertTrue(tap1.verify() && tap2.verify(), "v3 tap signature did not verify")
            assertTrue(
                TapCodecV3Extra.tapHash(tap1).toHex() == tap1Obj.getString("tap_hash_hex"),
                "tap1 transcript hash mismatch"
            )
            assertTrue(
                TapCodecV3Extra.tapHash(tap2).toHex() == tap2Obj.getString("tap_hash_hex"),
                "tap2 transcript hash mismatch"
            )
            val response = tap2.response ?: throw AssertionError("tap2 missing response")
            assertTrue(
                TapCodecV2.verifyResponse(
                    TapCodecV3Extra.tapHash(tap1), tap1.challenge, tap2.senderId,
                    tap2.ring, sessionId.toHex(), response
                ),
                "tap2 full-transcript response failed"
            )
            for ((tap, obj, expectedCounter) in listOf(
                Triple(tap1, tap1Obj, 7L), Triple(tap2, tap2Obj, 11L)
            )) {
                val proof = TapTeraProof.fromMetaMap(tap.meta["tera"])
                assertTrue(proof.counter == expectedCounter, "meta.tera.counter mismatch")
                val record = TeraV2.parseAndVerify(proof.record, tap.ring)
                assertTrue(record.counter == expectedCounter, "TERA record counter mismatch")
                assertTrue(record.ringHash16.contentEquals(proof.ringHash16), "TERA ring_hash16 mismatch")
                assertTrue(
                    proof.record.toBase64() == obj.getString("tera_record_base64"),
                    "TERA record base64 mismatch"
                )
                assertTrue(
                    proof.ringHash16.toHex() == obj.getString("tera_ring_hash16_hex"),
                    "TERA ring_hash16 hex mismatch"
                )
            }
            val strong = AotbcInput.fromMap(
                tapsObj.getJSONObject("aotbc_strong").toPlainMap()
            )
            // Positive: receiver device audits Tap1 with monotonic/pin baselines
            // (last seen 6, pinned 7) and records the accepted counter 7.
            var committedCounter: Long? = null
            val rx = LetheDeviceV2(
                name = "receiver-b",
                identity = receiverIdentity,
                ring = receiverRing,
                issuerPub = issuerPub,
                clock = { 1790000105L },
                requireTera = true,
                peerLastSeenTeraCounter = 6L,
                peerPinnedTeraCounter = 7L,
                onPeerTeraCounter = { committedCounter = it }
            )
            val outcome = rx.receiveTapV3(
                InMemoryTapFieldV2().apply { put(tap1) },
                aotbc = strong,
                tapTera = TapTeraProof.create(receiverRing, receiverIdentity, 11L)
            )
            assertTrue(outcome is ReceiveOutcomeV3.Completed, "strong v3 Tap1 must complete without extra")
            (outcome as ReceiveOutcomeV3.Completed).result.keys.wiped()
            assertTrue(rx.lastSeenPeerTeraCounter == 7L, "accepted TERA counter not exposed")
            assertTrue(committedCounter == 7L, "TERA counter callback not invoked")
            // Replay/rollback: counter 7 <= last seen 7 rejected; pin 8 rejects 7.
            val replayDevice = LetheDeviceV2(
                name = "receiver-b", identity = receiverIdentity, ring = receiverRing,
                issuerPub = issuerPub, clock = { 1790000105L }, requireTera = true,
                peerLastSeenTeraCounter = 7L
            )
            var rollbackRejected = false
            try {
                replayDevice.receiveTapV3(
                    InMemoryTapFieldV2().apply { put(tap1) }, aotbc = strong,
                    tapTera = TapTeraProof.create(receiverRing, receiverIdentity, 11L)
                )
            } catch (e: LetheException.HandshakeError) {
                rollbackRejected = e.message?.contains("TERA") == true && e.message?.contains("rollback") == true
            }
            assertTrue(rollbackRejected, "TERA counter <= last seen must be rejected")
            val pinnedDevice = LetheDeviceV2(
                name = "receiver-b", identity = receiverIdentity, ring = receiverRing,
                issuerPub = issuerPub, clock = { 1790000105L }, requireTera = true,
                peerPinnedTeraCounter = 8L
            )
            var pinnedRejected = false
            try {
                pinnedDevice.receiveTapV3(
                    InMemoryTapFieldV2().apply { put(tap1) }, aotbc = strong,
                    tapTera = TapTeraProof.create(receiverRing, receiverIdentity, 11L)
                )
            } catch (e: LetheException.HandshakeError) {
                pinnedRejected = e.message?.contains("TERA") == true && e.message?.contains("pinned") == true
            }
            assertTrue(pinnedRejected, "TERA counter below pinned baseline must be rejected")
            // Missing meta.tera fails closed for requireTera devices.
            val metaNoTera = LinkedHashMap<String, Any?>(tap1.meta).apply { remove("tera") }
            val tapNoTera = TapCodecV2.signMessage(
                "tap1", tap1.senderId, senderIdentity, senderRing, tap1.ephPub,
                Crypto.randomBytes(V2.NONCE_BYTES), tap1.challenge, metaNoTera, null
            )
            var missingRejected = false
            try {
                rx.receiveTapV3(
                    InMemoryTapFieldV2().apply { put(tapNoTera) }, aotbc = strong,
                    tapTera = TapTeraProof.create(receiverRing, receiverIdentity, 12L)
                )
            } catch (e: LetheException.HandshakeError) {
                missingRejected = e.message?.contains("TERA") == true && e.message?.contains("required") == true
            }
            assertTrue(missingRejected, "missing meta.tera must be rejected for v3 devices")
            "tap1/tap2 canonical/signature/TERA records match; counters 7/11 accepted; rollback, pin-below and missing meta.tera rejected"
        }

        check(9, "V3 AOTBC extra round: weak scores trigger extra; TapExtra canonical/signature/transcript/key binding match") {
            val issuerPub = root.getJSONObject("test_issuer").getString("public_key_hex").hexToBytes()
            val extra = root.getJSONObject("aotbc_extra")
            val weak = AotbcInput.fromMap(extra.getJSONObject("weak_aotbc").toPlainMap())
            val strong = AotbcInput.fromMap(extra.getJSONObject("strong_aotbc").toPlainMap())
            val extraAotbc = AotbcInput.fromMap(extra.getJSONObject("extra_aotbc").toPlainMap())
            assertTrue(weak.score() == 0.677, "weak score must be 0.677")
            assertTrue(weak.score() < V3.EXTRA_MIN && strong.score() >= V3.EXTRA_MIN, "score threshold fixture mismatch")
            weak.requireAdmissionGates()
            strong.requireAdmissionGates()
            assertTrue(extra.getInt("max_extra_rounds") == V3.MAX_EXTRA_ROUNDS, "max extra rounds mismatch")
            // Hard gates remain immediate fail-closed.
            for (bad in listOf(
                AotbcInput(420.0, 0.02, 0, false),
                AotbcInput(49.0, 0.02, 0, true),
                AotbcInput(5001.0, 0.02, 0, true),
                AotbcInput(420.0, 0.51, 0, true),
                AotbcInput(420.0, 0.02, 4, true)
            )) {
                var failed = false
                try {
                    bad.requireAdmissionGates()
                } catch (_: LetheException.TapError) {
                    failed = true
                }
                assertTrue(failed, "hard gate must fail immediately for $bad")
            }
            val shared = session.getString("shared_secret_hex").hexToBytes()
            for (caseName in listOf("tap1_weak", "tap2_weak", "both_weak")) {
                val case = extra.getJSONObject(caseName)
                val tap1 = TapCodecV2.fromJson(case.getString("tap1_transport_json"))
                val tap2 = TapCodecV2.fromJson(case.getString("tap2_transport_json"))
                assertTrue(
                    TapCodecV3Extra.tapHash(tap1).toHex() == case.getString("tap1_hash_hex"),
                    "$caseName tap1 hash mismatch"
                )
                assertTrue(
                    TapCodecV3Extra.tapHash(tap2).toHex() == case.getString("tap2_hash_hex"),
                    "$caseName tap2 hash mismatch"
                )
                val extrasArr = case.getJSONArray("extras")
                val parsed = ArrayList<TapExtraV3>()
                for (i in 0 until extrasArr.length()) {
                    val entry = extrasArr.getJSONObject(i)
                    val e = TapExtraV3.fromJson(entry.getString("transport_json"))
                    assertTrue(e.canonExtra().toHex() == entry.getString("canonical_hex"), "$caseName extra[$i] canonical mismatch")
                    assertTrue(e.signature.toHex() == entry.getString("signature_hex"), "$caseName extra[$i] signature mismatch")
                    assertTrue(e.extraNonce.toHex() == entry.getString("extra_nonce_hex"), "$caseName extra[$i] nonce mismatch")
                    assertTrue(e.extraChallenge.toHex() == entry.getString("extra_challenge_hex"), "$caseName extra[$i] challenge mismatch")
                    assertTrue(e.toJson() == entry.getString("transport_json"), "$caseName extra[$i] transport json mismatch")
                    assertTrue(e.verify(), "$caseName extra[$i] signature failed")
                    assertTrue(e.round == 1, "$caseName extra[$i] round mismatch")
                    parsed += e
                }
                val transcript = V3.extraTranscriptHash(parsed.map { it.canonExtra() })
                assertTrue(
                    transcript.toHex() == case.getString("extra_hash_hex"),
                    "$caseName extra transcript hash mismatch"
                )
                if (parsed.size > 1) {
                    val reversed = V3.extraTranscriptHash(parsed.reversed().map { it.canonExtra() })
                    assertTrue(!transcript.contentEquals(reversed), "$caseName transcript must be order-sensitive")
                }
                val keys = KeysV3.derive(shared, sessionId, totalChunks, transcript)
                try {
                    assertTrue(keys.chainRoot.toHex() == case.getString("chain_root_extra_hex"), "$caseName chainRoot extra mismatch")
                    assertTrue(keys.manifestKey.toHex() == case.getString("manifest_key_extra_hex"), "$caseName manifestKey extra mismatch")
                    assertTrue(keys.receiptKey.toHex() == case.getString("receipt_key_extra_hex"), "$caseName receiptKey extra mismatch")
                    val master = KeysV3.masterKey(shared, sessionId, transcript)
                    try {
                        assertTrue(master.toHex() == case.getString("master_key_extra_hex"), "$caseName master extra mismatch")
                        assertTrue(!master.contentEquals(session.getString("master_key_hex").hexToBytes()), "$caseName extra master must differ from normal")
                    } finally {
                        master.fill(0)
                    }
                    // Stripping the extra round yields the unchanged normal keys and breaks MACs.
                    val stripped = KeysV3.derive(shared, sessionId, totalChunks)
                    try {
                        assertTrue(stripped.chainRoot.contentEquals(chainRoot), "$caseName stripped chainRoot must equal normal vector")
                        assertTrue(stripped.manifestKey.contentEquals(manifestKey), "$caseName stripped manifestKey must equal normal vector")
                        assertTrue(!keys.chainRoot.contentEquals(stripped.chainRoot), "$caseName extra chainRoot must differ")
                        val digest = "ab".repeat(32).hexToBytes()
                        val extraMac = TransferV3.manifestMacHex(keys.manifestKey, sessionId, 123L, totalChunks, digest)
                        val strippedMac = TransferV3.manifestMacHex(stripped.manifestKey, sessionId, 123L, totalChunks, digest)
                        assertTrue(extraMac != strippedMac, "$caseName extra key MAC must differ from stripped key MAC")
                        val extraReceipt = TransferV3.receiptMacHex(keys.receiptKey, sessionId, extraMac, 123L)
                        assertTrue(
                            !TransferV3.verifyReceiptMac(stripped.receiptKey, sessionId, extraMac, 123L, extraReceipt),
                            "$caseName stripped receipt key must not verify extra receipt MAC"
                        )
                    } finally {
                        stripped.wiped()
                    }
                } finally {
                    keys.wiped()
                }
            }
            // Core extra flow: weak Tap1 -> no keys until signed extra; valid extra succeeds and keys match.
            val senderSeed = root.getJSONObject("identities").getJSONObject("sender").getString("seed_hex").hexToBytes()
            val receiverSeed = root.getJSONObject("identities").getJSONObject("receiver").getString("seed_hex").hexToBytes()
            val senderId = SoftwareIdentity(senderSeed)
            val receiverId = SoftwareIdentity(receiverSeed)
            val senderRing = Ring.unpack(
                root.getJSONObject("rings").getJSONObject("sender").getString("ring_image_hex").hexToBytes()
            )
            val receiverRing = Ring.unpack(
                root.getJSONObject("rings").getJSONObject("receiver").getString("ring_image_hex").hexToBytes()
            )
            val now = 1790000205L
            val sender = LetheDeviceV2(
                name = "sender-a", identity = senderId, ring = senderRing, issuerPub = issuerPub,
                clock = { now }, requireTera = true
            )
            val receiver = LetheDeviceV2(
                name = "receiver-b", identity = receiverId, ring = receiverRing, issuerPub = issuerPub,
                clock = { now }, requireTera = true
            )
            val field = InMemoryTapFieldV2()
            val boot = sender.bootstrapTap(
                field, receiverId = "receiver-b", sessionId = sessionId,
                aotbc = weak, tapTera = TapTeraProof.create(senderRing, senderId, 8L)
            )
            assertTrue(boot.extraRequired, "weak Tap1 bootstrap must mark extraRequired")
            val rxOutcome = receiver.receiveTapV3(
                field, aotbc = strong, tapTera = TapTeraProof.create(receiverRing, receiverId, 12L)
            )
            assertTrue(rxOutcome is ReceiveOutcomeV3.ExtraRequired, "weak Tap1 must not derive keys immediately")
            val pending = (rxOutcome as ReceiveOutcomeV3.ExtraRequired).pending
            assertTrue(pending.tap1Low && !pending.tap2Low && receiver.requiresExtra, "pending extra flags mismatch")
            assertTrue(rxOutcome.reply.tag == "tap2", "Tap2 must still be emitted before extra")
            // Sender audits Tap2 first (state machine order), then answers the
            // receiver's fresh challenge with a signed TapExtra.
            val txOutcome = sender.completeHandshakeV3(
                InMemoryTapFieldV2().apply { put(pending.tap2) }, boot.ephemeral, pending.tap1
            )
            assertTrue(txOutcome is CompleteOutcomeV3.ExtraRequired, "sender must also require extra")
            val challenge = pending.verifierChallenge ?: throw AssertionError("missing verifier challenge")
            val extraMsg = sender.bootstrapExtra(challenge, pending.tap1, pending.tap2, extraAotbc)
            val verified = receiver.receiveExtra(
                extraMsg, challenge, pending.tap1, pending.tap2, expectedSignerRing = senderRing
            )
            assertTrue(verified.score == 0.985 && !verified.retryRequired, "valid extra must pass")
            val rxDone = receiver.completeExtraHandshake()
            val txDone = sender.completeExtraHandshake()
            try {
                assertTrue(rxDone.extraHash != null && txDone.extraHash != null, "extra hash missing")
                assertTrue(rxDone.extraHash!!.contentEquals(txDone.extraHash!!), "extra transcript hash mismatch between sides")
                assertTrue(rxDone.keys.masterKey.contentEquals(txDone.keys.masterKey), "extra-flow master keys must match")
                assertTrue(rxDone.keys.manifestKey.contentEquals(txDone.keys.manifestKey), "extra-flow manifest keys must match")
                assertTrue(rxDone.keys.receiptKey.contentEquals(txDone.keys.receiptKey), "extra-flow receipt keys must match")
                val normalMaster = KeysV3.masterKey(shared, sessionId, null)
                try {
                    assertTrue(
                        !rxDone.keys.masterKey.contentEquals(normalMaster),
                        "extra-flow master must be bound to transcript hash"
                    )
                } finally {
                    normalMaster.fill(0)
                }
            } finally {
                txDone.keys.wiped()
                rxDone.keys.wiped()
                boot.ephemeral.privateKey.fill(0)
            }
            "weak 0.677 triggers extra; TapExtra canonical/signature/transcript/keys match all three vector cases; stripped extra keys break MACs; core extra flow succeeds with matching keys"
        }

        check(10, "V3 signed revocation list: Python vector verifies, hash matches, rebuild is byte-identical") {
            val rev = root.getJSONObject("revocation")
            val seed = rev.getString("issuer_seed_hex").hexToBytes()
            val expectedPub = rev.getString("issuer_pub_hex").hexToBytes()
            assertTrue(Crypto.ed25519PublicFromSeed(seed).contentEquals(expectedPub), "revocation issuer key mismatch")
            val list = RevocationV3.parse(
                rev.getString("list_json"), expectedIssuerPub = expectedPub
            )
            assertTrue(list.epoch == rev.getLong("epoch"), "revocation epoch mismatch")
            assertTrue(list.issuedAt == rev.getLong("issued_at"), "revocation issued_at mismatch")
            assertTrue(list.listHash() == rev.getString("list_hash_hex"), "revocation list hash mismatch")
            assertTrue(list.canonicalTransportJson() == rev.getString("canonical_json"), "revocation canonical JSON mismatch")
            val revokedPub = rev.getString("revoked_device_pub_hex").hexToBytes()
            val otherPub = rev.getString("not_revoked_device_pub_hex").hexToBytes()
            assertTrue(list.isRevoked(devicePub = revokedPub), "revoked device not matched")
            assertTrue(!list.isRevoked(devicePub = otherPub), "unrevoked device wrongly matched")
            assertTrue(list.isOwnerRevoked(rev.getString("revoked_owner_id_hex").hexToBytes()), "owner query failed")
            val entry = list.entryForDevice(revokedPub) ?: throw AssertionError("missing revoked entry")
            assertTrue(entry.reason == rev.getString("reason"), "revocation reason mismatch")
            val rebuilt = RevocationV3.build(
                seed,
                listOf(RevocationEntry(
                    rev.getString("revoked_owner_id_hex").hexToBytes(), revokedPub,
                    rev.getLong("revoked_at"), rev.getString("reason")
                )),
                epoch = list.epoch,
                issuedAt = list.issuedAt
            )
            assertTrue(rebuilt.listHash() == list.listHash(), "rebuilt revocation list hash differs")
            assertTrue(rebuilt.canonicalTransportJson() == list.canonicalTransportJson(), "rebuilt canonical differs")
            var wrongIssuer = false
            try {
                RevocationV3.parse(rev.getString("list_json"), expectedIssuerPub = ByteArray(32) { 1 })
            } catch (_: RevocationIssuerError) {
                wrongIssuer = true
            }
            assertTrue(wrongIssuer, "wrong pinned revocation issuer must be rejected")
            val tampered = rev.getString("list_json").replace(Regex("\"signature\"\\s*:\\s*\"ed25519:[0-9a-f]{128}\""), "\"signature\": \"ed25519:" + "00".repeat(64) + "\"")
            var badSig = false
            try {
                RevocationV3.parse(tampered)
            } catch (_: RevocationSignatureError) {
                badSig = true
            }
            assertTrue(badSig, "tampered revocation signature must be rejected")
            "Python revocation vector parses/verifies under pinned issuer, hash/canonical match, rebuild identical, wrong issuer and signature tamper rejected"
        }

        return SuiteResult(
            "LETHE v3 FSKE reference vectors | Python <-> Kotlin byte interop",
            results
        )
    }
}
