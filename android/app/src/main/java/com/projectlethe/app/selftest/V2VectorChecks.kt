package com.projectlethe.app.selftest

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.base64ToBytes
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.toPlainMap
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.CanonicalJsonV2
import com.projectlethe.app.core.v2.CoRDe
import com.projectlethe.app.core.v2.IssuerV2
import com.projectlethe.app.core.v2.KeysV2
import com.projectlethe.app.core.v2.PccpV2
import com.projectlethe.app.core.v2.PinClass
import com.projectlethe.app.core.v2.PinVaultState
import com.projectlethe.app.core.v2.PinVerifier
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.SessionKeysV2
import com.projectlethe.app.core.v2.TapCodecV2
import com.projectlethe.app.core.v2.TeraV2
import com.projectlethe.app.core.v2.TransferV2
import com.projectlethe.app.core.v2.V2
import org.json.JSONObject
import java.io.File
import kotlin.math.abs

/**
 * Cross-language checks against tools/vectors/lethe_v2_vectors.json, produced
 * by the Python reference implementation (tools/reference_v2.py). The caller
 * passes the vector JSON text; no file reads happen inside these checks.
 */
object V2VectorChecks {
    fun run(vectorJson: String, @Suppress("UNUSED_PARAMETER") workDir: File? = null): SuiteResult {
        val root = try {
            JSONObject(vectorJson)
        } catch (e: Exception) {
            return SuiteResult(
                "LETHE v2 reference vectors | Python <-> Kotlin byte interop",
                listOf(CheckResult(0, "Load v2 vector bundle", false, "vector JSON unreadable: ${e.message}", 0))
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

        fun policyFromRoot(): PolicyV2 =
            PolicyV2.fromMap(root.getJSONObject("session").getJSONObject("policy").toPlainMap())

        fun policiesFromRoot(): List<PolicyV2> {
            val arr = root.getJSONObject("session").getJSONArray("policies")
            return (0 until arr.length()).map {
                PolicyV2.fromMap(arr.getJSONObject(it).toPlainMap())
            }
        }

        fun senderIdentity(): SoftwareIdentity = SoftwareIdentity(
            root.getJSONObject("identities").getJSONObject("sender").getString("seed_hex").hexToBytes()
        )

        fun receiverIdentity(): SoftwareIdentity = SoftwareIdentity(
            root.getJSONObject("identities").getJSONObject("receiver").getString("seed_hex").hexToBytes()
        )

        check(1, "Vector issuer + sender/receiver ring images match exact 128-byte vectors") {
            assertTrue(root.getInt("schema") == 2, "vector schema must be 2")
            val issuer = root.getJSONObject("test_issuer")
            val seed = issuer.getString("seed_hex").hexToBytes()
            val pub = issuer.getString("public_key_hex").hexToBytes()
            assertTrue(Crypto.ed25519PublicFromSeed(seed).contentEquals(pub), "vector issuer public key mismatch")
            // The vector fixture issuer is intentionally distinct from the
            // debug factory issuer; only require the pinned key to be 32 bytes.
            assertTrue(IssuerV2.publicKey.size == 32, "pinned issuer public key must be 32 bytes")
            for (name in listOf("sender", "receiver")) {
                val entry = root.getJSONObject("rings").getJSONObject(name)
                val expected = entry.getString("ring_image_hex").hexToBytes()
                val devicePub = root.getJSONObject("identities").getJSONObject(name)
                    .getString("public_key_hex").hexToBytes()
                val ring = Ring.provision(
                    devicePublicKey = devicePub,
                    recoveryCode = entry.getString("recovery_code_utf8"),
                    issuerPrivateSeed = seed,
                    ownerId = entry.getString("owner_id_hex").hexToBytes()
                )
                assertTrue(ring.pack().contentEquals(expected), "$name ring image mismatch")
                assertTrue(ring.pack().size == 128, "$name ring must be 128 bytes")
                assertTrue(ring.verify(pub), "$name issuer seal does not verify")
                assertTrue(
                    Ring.unpack(entry.getString("ring_image_base64").base64ToBytes())
                        .pack().contentEquals(expected),
                    "$name ring base64 image mismatch"
                )
                assertTrue(
                    ring.ownerId.contentEquals(entry.getString("owner_id_hex").hexToBytes()),
                    "$name owner id mismatch"
                )
            }
            "Vector fixture issuer key, both ring images and base64 unpack match the Python reference exactly"
        }

        check(2, "Identity Ed25519 keys match seed-derived public keys") {
            for (name in listOf("sender", "receiver")) {
                val ident = root.getJSONObject("identities").getJSONObject(name)
                val seed = ident.getString("seed_hex").hexToBytes()
                val pub = ident.getString("public_key_hex").hexToBytes()
                val identity = SoftwareIdentity(seed)
                assertTrue(identity.publicKey.contentEquals(pub), "$name public key mismatch")
                assertTrue(Crypto.ed25519PublicFromSeed(seed).contentEquals(pub), "$name ed25519 key mismatch")
                assertTrue(pub.size == 32, "$name public key must be 32 bytes")
                val message = "LETHE v2 vector identity check".toByteArray()
                val sig = identity.sign(message)
                assertTrue(sig.size == 64, "$name signature must be 64 bytes")
                assertTrue(Crypto.ed25519Verify(pub, message, sig), "$name sign/verify failed")
            }
            "Sender and receiver Ed25519 public keys derive byte-for-byte from vector seeds"
        }

        check(3, "AOTBC cases produce exact reference scores") {
            val cases = root.getJSONObject("aotbc").getJSONArray("cases")
            assertTrue(cases.length() >= 4, "expected at least 4 AOTBC vector cases")
            for (i in 0 until cases.length()) {
                val c = cases.getJSONObject(i)
                val tapMs = c.getDouble("tap_ms")
                val motionVar = c.getDouble("motion_var")
                val retries = c.getInt("retries")
                val attestation = c.getBoolean("attestation")
                val expected = c.getDouble("score")
                val input = AotbcInput(tapMs, motionVar, retries, attestation)
                val actual = input.score()
                assertTrue(abs(actual - expected) < 1e-12, "AOTBC case $i score $actual != $expected")
                val direct = V2.aotbcScore(tapMs, motionVar, retries, attestation)
                assertTrue(abs(direct - expected) < 1e-12, "V2.aotbcScore case $i $direct != $expected")
                val fromMap = AotbcInput.fromMap(
                    linkedMapOf(
                        "tap_ms" to tapMs,
                        "motion_var" to motionVar,
                        "retries" to retries,
                        "attestation" to attestation
                    )
                )
                assertTrue(fromMap == input, "AotbcInput.fromMap mismatch at case $i")
            }
            "${cases.length()} AOTBC cases match the Python reference scores"
        }

        check(4, "Session X25519 shared secret, HKDF keys, policyDigest and FSKE chunk keys") {
            val session = root.getJSONObject("session")
            val sessionId = session.getString("session_id_hex").hexToBytes()
            val senderPriv = session.getString("sender_eph_priv_hex").hexToBytes()
            val receiverPriv = session.getString("receiver_eph_priv_hex").hexToBytes()
            val senderEphPub = Crypto.x25519PublicFromPrivate(senderPriv)
            val receiverEphPub = Crypto.x25519PublicFromPrivate(receiverPriv)
            assertTrue(
                senderEphPub.contentEquals(session.getString("sender_eph_pub_hex").hexToBytes()),
                "sender ephemeral public key mismatch"
            )
            assertTrue(
                receiverEphPub.contentEquals(session.getString("receiver_eph_pub_hex").hexToBytes()),
                "receiver ephemeral public key mismatch"
            )
            val sharedA = Crypto.x25519Shared(senderPriv, receiverEphPub)
            val sharedB = Crypto.x25519Shared(receiverPriv, senderEphPub)
            assertTrue(sharedA.contentEquals(sharedB), "shared secrets differ")
            assertTrue(
                sharedA.contentEquals(session.getString("shared_secret_hex").hexToBytes()),
                "shared secret mismatch"
            )
            val keys = KeysV2.derive(sharedA, sessionId)
            assertTrue(keys.masterKey.toHex() == session.getString("master_key_hex"), "master key mismatch")
            assertTrue(keys.manifestKey.toHex() == session.getString("manifest_key_hex"), "manifest key mismatch")
            assertTrue(keys.receiptKey.toHex() == session.getString("receipt_key_hex"), "receipt key mismatch")
            val total = session.getInt("total_chunks")
            val chunkKeys = session.getJSONArray("chunk_keys_hex")
            assertTrue(total == chunkKeys.length(), "chunk key count mismatch")
            for (i in 0 until total) {
                val chunkKey = KeysV2.chunkKey(keys.masterKey, sessionId, i, total)
                assertTrue(chunkKey.toHex() == chunkKeys.getString(i), "chunk key $i mismatch")
            }
            val policy = policyFromRoot()
            val policies = policiesFromRoot()
            val policySet = linkedMapOf<String, Any?>(
                "policy" to policy.asMap(),
                "policies" to policies.map { it.asMap() }
            )
            assertTrue(
                CanonicalJsonV2.encode(policySet) == session.getString("policy_set_canonical"),
                "policy set canonical JSON mismatch"
            )
            assertTrue(
                PccpV2.policyDigest(policy, policies).toHex() == session.getString("policy_digest_hex"),
                "policy digest mismatch"
            )
            "X25519 shared secret, master/manifest/receipt keys, policyDigest and $total FSKE chunk keys match hex vectors"
        }

        check(5, "Tap1 transport parse, canonical bytes, signature and JSON match") {
            val tap1Obj = root.getJSONObject("taps").getJSONObject("tap1")
            val tap1 = TapCodecV2.fromJson(tap1Obj.getString("transport_json"))
            assertTrue(tap1.version == 2, "tap1 version must be 2")
            assertTrue(tap1.tag == "tap1" && tap1.response == null, "tap1 tag/response mismatch")
            assertTrue(tap1.canonV2().toHex() == tap1Obj.getString("canonical_hex"), "Tap1 canonical bytes mismatch")
            assertTrue(tap1.signature.toHex() == tap1Obj.getString("signature_hex"), "Tap1 signature mismatch")
            assertTrue(tap1.verify(), "Tap1 signature did not verify")
            assertTrue(tap1.toJson() == tap1Obj.getString("transport_json"), "Tap1 transport JSON mismatch")
            val resigned = TapCodecV2.signMessage(
                tap1.tag, tap1.senderId, senderIdentity(), tap1.ring,
                tap1.ephPub, tap1.nonce, tap1.challenge, tap1.meta, null
            )
            assertTrue(resigned.signature.contentEquals(tap1.signature), "our Tap1 signing differs from Python")
            "Tap1 canonical hex, Ed25519 signature, meta JSON and transport JSON match exactly"
        }

        check(6, "Tap2 transcript, full-transcript response and signature match") {
            val tap1Obj = root.getJSONObject("taps").getJSONObject("tap1")
            val tap1 = TapCodecV2.fromJson(tap1Obj.getString("transport_json"))
            val tap2Obj = root.getJSONObject("taps").getJSONObject("tap2")
            val tap2 = TapCodecV2.fromJson(tap2Obj.getString("transport_json"))
            assertTrue(tap2.tag == "tap2" && tap2.response != null, "tap2 must carry a response")
            assertTrue(tap2.canonV2().toHex() == tap2Obj.getString("canonical_hex"), "Tap2 canonical bytes mismatch")
            assertTrue(tap2.signature.toHex() == tap2Obj.getString("signature_hex"), "Tap2 signature mismatch")
            assertTrue(tap2.verify(), "Tap2 signature did not verify")
            assertTrue(tap2.toJson() == tap2Obj.getString("transport_json"), "Tap2 transport JSON mismatch")
            val response = tap2.response!!
            assertTrue(response.toHex() == tap2Obj.getString("response_hex"), "Tap2 response hex mismatch")
            val sessionHex = root.getJSONObject("session").getString("session_id_hex")
            val tap1Hash = tap1.canonV2().sha256()
            assertTrue(
                TapCodecV2.verifyResponse(
                    tap1Hash, tap2.challenge, tap2.senderId, tap2.ring, sessionHex, response
                ),
                "Tap2 full-transcript response did not verify"
            )
            val expectedResponse = receiverIdentity().sign(
                TapCodecV2.canonicalResponse(
                    tap1Hash, tap2.challenge, tap2.senderId, tap2.ring, sessionHex
                )
            )
            assertTrue(response.contentEquals(expectedResponse), "response canonical signing differs from Python")
            val resigned = TapCodecV2.signMessage(
                tap2.tag, tap2.senderId, receiverIdentity(), tap2.ring,
                tap2.ephPub, tap2.nonce, tap2.challenge, tap2.meta, response
            )
            assertTrue(resigned.signature.contentEquals(tap2.signature), "our Tap2 signing differs from Python")
            "Tap2 transcript, SHA256(tap1) response binding, signature and transport JSON match exactly"
        }

        check(7, "Flight sealBytes reproduces exact ciphertext, digest and manifest MAC") {
            val session = root.getJSONObject("session")
            val flight = root.getJSONObject("flight")
            val sessionId = session.getString("session_id_hex").hexToBytes()
            val keys = SessionKeysV2(
                session.getString("master_key_hex").hexToBytes(),
                session.getString("manifest_key_hex").hexToBytes(),
                session.getString("receipt_key_hex").hexToBytes(),
                sessionId
            )
            val senderPub = root.getJSONObject("identities").getJSONObject("sender")
                .getString("public_key_hex").hexToBytes()
            val receiverPub = root.getJSONObject("identities").getJSONObject("receiver")
                .getString("public_key_hex").hexToBytes()
            val policyDigest = session.getString("policy_digest_hex").hexToBytes()
            val filename = session.getString("filename")
            val plaintext = flight.getString("plaintext_base64").base64ToBytes()
            val expectedCiphertext = flight.getString("ciphertext_base64").base64ToBytes()
            val sealed = TransferV2.sealBytes(
                keys, filename, senderPub, receiverPub, policyDigest, plaintext
            )
            assertTrue(sealed.ciphertext.contentEquals(expectedCiphertext), "sealed ciphertext differs from Python")
            assertTrue(sealed.stats.chunkCount == flight.getInt("chunk_count"), "chunk count mismatch")
            assertTrue(sealed.stats.plaintextBytes == flight.getLong("plaintext_size"), "plaintext size mismatch")
            assertTrue(sealed.stats.ciphertextBytes == flight.getLong("ciphertext_size"), "ciphertext size mismatch")
            assertTrue(
                sealed.stats.ciphertextDigestHex == flight.getString("ciphertext_sha256_hex"),
                "ciphertext SHA-256 mismatch"
            )
            assertTrue(
                sealed.stats.manifestMacHex == flight.getString("manifest_mac_hex"),
                "manifest MAC mismatch"
            )
            assertTrue(plaintext.size.toLong() == flight.getLong("plaintext_size"), "plaintext base64 size mismatch")
            "${plaintext.size} B -> ${sealed.ciphertext.size} B / ${sealed.stats.chunkCount} frames match Python ciphertext, digest and manifest MAC"
        }

        check(8, "Flight frames: nonces, AAD, frame bytes and per-frame digests match") {
            val session = root.getJSONObject("session")
            val flight = root.getJSONObject("flight")
            val frames = flight.getJSONArray("frames")
            val ciphertext = flight.getString("ciphertext_base64").base64ToBytes()
            val sessionId = session.getString("session_id_hex").hexToBytes()
            val filename = session.getString("filename")
            val senderPub = root.getJSONObject("identities").getJSONObject("sender")
                .getString("public_key_hex").hexToBytes()
            val receiverPub = root.getJSONObject("identities").getJSONObject("receiver")
                .getString("public_key_hex").hexToBytes()
            val policyDigest = session.getString("policy_digest_hex").hexToBytes()
            val filenameHash = TransferV2.filenameHash(filename)
            val total = flight.getInt("chunk_count")
            assertTrue(frames.length() == total, "frame count mismatch")
            var position = 0
            for (i in 0 until frames.length()) {
                val frame = frames.getJSONObject(i)
                val index = frame.getInt("index")
                assertTrue(index == i, "frame index order mismatch at $i")
                val frameRaw = frame.getString("frame_base64").base64ToBytes()
                assertTrue(
                    ciphertext.copyOfRange(position, position + frameRaw.size).contentEquals(frameRaw),
                    "frame $i bytes differ from Python"
                )
                position += frameRaw.size
                assertTrue((frameRaw[0].toInt() and 0xFF) == 0x02, "frame $i version byte must be 0x02")
                val nonce = frame.getString("nonce_hex").hexToBytes()
                assertTrue(frameRaw.copyOfRange(1, 13).contentEquals(nonce), "frame $i nonce prefix mismatch")
                assertTrue(
                    TransferV2.chunkNonce(sessionId, index).contentEquals(nonce),
                    "frame $i deterministic nonce mismatch"
                )
                val sealedLen = V2.readBe32(frameRaw, 13)
                assertTrue(sealedLen == frameRaw.size - 17, "frame $i length prefix mismatch")
                val aad = TransferV2.chunkAad(
                    sessionId, senderPub, receiverPub, policyDigest, filenameHash, index, total
                )
                assertTrue(aad.toHex() == frame.getString("aad_hex"), "frame $i AAD mismatch")
                assertTrue(
                    frameRaw.sha256().toHex() == frame.getString("ciphertext_sha256_hex"),
                    "frame $i SHA-256 mismatch"
                )
            }
            assertTrue(position == ciphertext.size, "frame stream did not consume exact ciphertext")
            "${frames.length()} frames: nonces, AAD (session/sender/receiver/policy/filename/index/total), raw bytes and digests match"
        }

        check(9, "Flight open/verifyStaged roundtrips the Python ciphertext") {
            val session = root.getJSONObject("session")
            val flight = root.getJSONObject("flight")
            val sessionId = session.getString("session_id_hex").hexToBytes()
            val keys = SessionKeysV2(
                session.getString("master_key_hex").hexToBytes(),
                session.getString("manifest_key_hex").hexToBytes(),
                session.getString("receipt_key_hex").hexToBytes(),
                sessionId
            )
            val senderPub = root.getJSONObject("identities").getJSONObject("sender")
                .getString("public_key_hex").hexToBytes()
            val receiverPub = root.getJSONObject("identities").getJSONObject("receiver")
                .getString("public_key_hex").hexToBytes()
            val policyDigest = session.getString("policy_digest_hex").hexToBytes()
            val filename = session.getString("filename")
            val plaintext = flight.getString("plaintext_base64").base64ToBytes()
            val ciphertext = flight.getString("ciphertext_base64").base64ToBytes()
            val digest = ciphertext.sha256()
            val chunkCount = flight.getInt("chunk_count")
            val manifestMac = flight.getString("manifest_mac_hex")
            assertTrue(
                digest.toHex() == flight.getString("ciphertext_sha256_hex"),
                "ciphertext digest mismatch"
            )
            val opened = TransferV2.openBytes(
                keys.masterKey, keys.manifestKey, keys.sessionId, filename,
                senderPub, receiverPub, policyDigest, ciphertext,
                ciphertext.size.toLong(), chunkCount, digest, manifestMac
            )
            assertTrue(opened.contentEquals(plaintext), "opened plaintext differs from vector")
            val staged = TransferV2.verifyStaged(
                keys.masterKey, keys.manifestKey, keys.sessionId, filename,
                senderPub, receiverPub, policyDigest, ciphertext,
                ciphertext.size.toLong(), chunkCount, digest, manifestMac
            )
            assertTrue(staged.chunkCount == chunkCount, "staged chunk count mismatch")
            assertTrue(staged.plaintextBytes == plaintext.size.toLong(), "staged plaintext bytes mismatch")
            "Python ciphertext verifies every GCM tag and opens to the exact vector plaintext"
        }

        check(10, "Receipt MAC matches exact hex vector") {
            val session = root.getJSONObject("session")
            val flight = root.getJSONObject("flight")
            val receiptKey = session.getString("receipt_key_hex").hexToBytes()
            val sessionId = session.getString("session_id_hex").hexToBytes()
            val manifestMac = flight.getString("manifest_mac_hex")
            val ciphertextSize = flight.getLong("ciphertext_size")
            val receiptHex = TransferV2.receiptMac(
                receiptKey, sessionId, manifestMac, ciphertextSize
            ).toHex()
            assertTrue(receiptHex == flight.getString("receipt_mac_hex"), "receipt MAC mismatch")
            assertTrue(
                TransferV2.verifyReceiptMac(
                    receiptKey, sessionId, manifestMac, ciphertextSize, receiptHex
                ),
                "valid vector receipt MAC did not verify"
            )
            "receiptMac(receiptKey, session, manifest_mac, ciphertext_size) matches the vector hex"
        }

        check(11, "PCCP canonical unsigned, signed preimage, signature and envelope JSON") {
            val pccp = root.getJSONObject("pccp")
            val env = PccpV2.fromJson(pccp.getString("envelope_json"))
            assertTrue(env.verifySignature(), "Python envelope signature did not verify")
            val unsignedCanonical = CanonicalJsonV2.encode(env.unsignedMap())
            assertTrue(
                unsignedCanonical == pccp.getString("unsigned_canonical"),
                "unsigned canonical JSON mismatch"
            )
            assertTrue(
                env.canonSigned().toHex() == pccp.getString("signed_preimage_hex"),
                "signed preimage bytes mismatch"
            )
            assertTrue(env.signature == pccp.getString("signature"), "envelope signature string mismatch")
            assertTrue(env.toJson() == pccp.getString("envelope_json"), "envelope transport JSON mismatch")
            val roundtrip = PccpV2.fromJson(env.toJson())
            assertTrue(roundtrip.toJson() == env.toJson(), "fromJson/toJson roundtrip mismatch")
            assertTrue(roundtrip.verifySignature(), "roundtripped envelope signature failed")
            val flight = root.getJSONObject("flight")
            val ciphertext = flight.getString("ciphertext_base64").base64ToBytes()
            assertTrue(env.checkIntegrity(ciphertext), "envelope integrity hash check failed")
            val manifestKey = root.getJSONObject("session").getString("manifest_key_hex").hexToBytes()
            assertTrue(
                env.checkManifestMac(
                    manifestKey, ciphertext.size.toLong(), flight.getInt("chunk_count"), ciphertext.sha256()
                ),
                "envelope manifest MAC check failed"
            )
            "Unsigned canonical JSON, PCCP signed preimage, Ed25519 signature, envelope JSON and integrity checks match"
        }

        check(12, "PCCP policy digest and reseal reproduce vector signature") {
            val session = root.getJSONObject("session")
            val pccp = root.getJSONObject("pccp")
            val flight = root.getJSONObject("flight")
            val policy = policyFromRoot()
            val policies = policiesFromRoot()
            val policyDigest = PccpV2.policyDigest(policy, policies)
            assertTrue(
                policyDigest.toHex() == session.getString("policy_digest_hex"),
                "policy digest mismatch"
            )
            val ciphertext = flight.getString("ciphertext_base64").base64ToBytes()
            val sealed = PccpV2.seal(
                filename = pccp.getString("filename"),
                policy = policy,
                sender = senderIdentity(),
                sessionId = session.getString("session_id_hex").hexToBytes(),
                ciphertextDigest = ciphertext.sha256(),
                ciphertextSize = ciphertext.size.toLong(),
                chunkCount = flight.getInt("chunk_count"),
                manifestMac = flight.getString("manifest_mac_hex"),
                policies = policies
            )
            assertTrue(sealed.signature == pccp.getString("signature"), "resealed envelope signature differs")
            assertTrue(sealed.toJson() == pccp.getString("envelope_json"), "resealed envelope JSON differs")
            "policyDigest and PccpV2.seal reproduce the Python signature and envelope JSON byte-for-byte"
        }

        check(13, "TERA preimage and 105-byte record match exact bytes and verify") {
            val tera = root.getJSONObject("tera")
            val senderRingEntry = root.getJSONObject("rings").getJSONObject("sender")
            val senderPub = root.getJSONObject("identities").getJSONObject("sender")
                .getString("public_key_hex").hexToBytes()
            val vectorIssuerSeed = root.getJSONObject("test_issuer").getString("seed_hex").hexToBytes()
            val ring = Ring.provision(
                devicePublicKey = senderPub,
                recoveryCode = senderRingEntry.getString("recovery_code_utf8"),
                issuerPrivateSeed = vectorIssuerSeed,
                ownerId = senderRingEntry.getString("owner_id_hex").hexToBytes()
            )
            val identity = senderIdentity()
            val counter = tera.getLong("counter")
            val preimage = TeraV2.preimage(ring.ownerId, TeraV2.ringHash16(ring), counter)
            assertTrue(preimage.toHex() == tera.getString("preimage_hex"), "TERA preimage mismatch")
            val record = TeraV2.createRecord(ring, identity, counter)
            assertTrue(record.size == TeraV2.recordSize, "TERA record must be 105 bytes")
            assertTrue(record.toHex() == tera.getString("record_hex"), "TERA record bytes mismatch")
            assertTrue(
                record.contentEquals(tera.getString("record_base64").base64ToBytes()),
                "TERA record base64 mismatch"
            )
            val parsed = TeraV2.parseAndVerify(record, ring)
            assertTrue(parsed.counter == counter, "TERA counter mismatch")
            assertTrue(parsed.ringHash16.contentEquals(record.copyOfRange(17, 33)), "TERA ring hash slice mismatch")
            assertTrue(TeraV2.verify(record, ring), "TERA vector record did not verify")
            assertTrue(
                TeraV2.checkSelfAttest(record, ring, counter).counter == counter,
                "TERA self-attest mismatch"
            )
            assertTrue(TeraV2.checkPeerPin(record, ring, null).counter == counter, "TERA peer pin mismatch")
            "TERA preimage, 105-byte record hex/base64, parse/verify, self-attest and peer pin match"
        }

        check(14, "CoRDe PBKDF2 hashes and classify match vector salt/iterations") {
            val corde = root.getJSONObject("corde")
            val salt = corde.getString("salt_hex").hexToBytes()
            val iterations = corde.getInt("iterations")
            val pinReal = corde.getString("pin_real")
            val pinDuress = corde.getString("pin_duress")
            val realHash = CoRDe.pbkdf2(pinReal, salt, iterations)
            val duressHash = CoRDe.pbkdf2(pinDuress, salt, iterations)
            assertTrue(realHash.toHex() == corde.getString("real_hash_hex"), "real PBKDF2 hash mismatch")
            assertTrue(duressHash.toHex() == corde.getString("duress_hash_hex"), "duress PBKDF2 hash mismatch")
            val state = PinVaultState(
                enabled = true,
                real = PinVerifier(salt, iterations, realHash),
                duress = PinVerifier(salt, iterations, duressHash),
                decoyId = "decoy-vector"
            )
            assertTrue(state.classify(pinReal) == PinClass.REAL, "real PIN must classify REAL")
            assertTrue(state.classify(pinDuress) == PinClass.DURESS, "duress PIN must classify DURESS")
            assertTrue(state.classify("000000") == PinClass.NONE, "wrong PIN must classify NONE")
            val created = CoRDe.createVerifier(pinReal, salt, iterations)
            assertTrue(created.hash.contentEquals(realHash), "createVerifier hash mismatch")
            assertTrue(PinVerifier.fromMap(created.asMap()).matches(pinReal), "PinVerifier map roundtrip failed")
            "PBKDF2-HMAC-SHA256 real/duress hashes (${iterations} iterations) and classify REAL/DURESS/NONE match"
        }

        return SuiteResult("LETHE v2 reference vectors | Python <-> Kotlin byte interop", results)
    }
}
