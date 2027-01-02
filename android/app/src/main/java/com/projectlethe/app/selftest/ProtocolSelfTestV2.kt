package com.projectlethe.app.selftest

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.InMemoryTapField
import com.projectlethe.app.core.Keys as V1Keys
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.TapCodec as V1TapCodec
import com.projectlethe.app.core.hexToBytes
import com.projectlethe.app.core.hmacSha256
import com.projectlethe.app.core.sha256
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.CanonicalJsonV2
import com.projectlethe.app.core.v2.CoRDe
import com.projectlethe.app.core.v2.InMemoryTapFieldV2
import com.projectlethe.app.core.v2.IssuerV2
import com.projectlethe.app.core.v2.KeysV2
import com.projectlethe.app.core.v2.LetheDeviceV2
import com.projectlethe.app.core.v2.PccpV2
import com.projectlethe.app.core.v2.PinClass
import com.projectlethe.app.core.v2.PinVaultState
import com.projectlethe.app.core.v2.PolicyV2
import com.projectlethe.app.core.v2.TapCodecV2
import com.projectlethe.app.core.v2.TapMessageV2
import com.projectlethe.app.core.v2.TeraV2
import com.projectlethe.app.core.v2.TransferV2
import com.projectlethe.app.core.v2.V2
import java.io.File
import java.nio.charset.StandardCharsets
import kotlin.math.abs

private const val V2_SELF_NOW = 1_790_000_000L

private fun selfV2Identity(label: String): SoftwareIdentity =
    SoftwareIdentity(label.toByteArray(StandardCharsets.UTF_8).sha256())

// Fresh runtime ephemeral issuer key for this self-test run (no factory seed
// is compiled into or needed by the self-test).
private val selfV2IssuerSeedHolder = object : ThreadLocal<ByteArray>() {
    override fun initialValue(): ByteArray = Crypto.generateEd25519Seed()
}
private fun selfV2IssuerSeed(): ByteArray = selfV2IssuerSeedHolder.get()
private fun selfV2IssuerPub(): ByteArray = Crypto.ed25519PublicFromSeed(selfV2IssuerSeed())

private fun selfV2Ring(identity: SoftwareIdentity, label: String): Ring =
    Ring.provision(
        devicePublicKey = identity.publicKey,
        recoveryCode = "recovery-$label",
        issuerPrivateSeed = selfV2IssuerSeed(),
        ownerId = label.toByteArray(StandardCharsets.UTF_8).sha256().copyOf(16)
    )

private fun selfV2Device(
    name: String,
    clock: () -> Long = { V2_SELF_NOW }
): LetheDeviceV2 {
    val identity = selfV2Identity("identity-$name")
    return LetheDeviceV2(
        name = name,
        identity = identity,
        ring = selfV2Ring(identity, name),
        issuerPub = selfV2IssuerPub(),
        clock = clock
    )
}

private fun selfV2Meta(
    sender: String,
    receiver: String,
    sessionHex: String,
    ts: Long = V2_SELF_NOW,
    trust: Double? = null,
    aotbc: AotbcInput = AotbcInput(420.0, 0.02, 0, true)
): Map<String, Any?> {
    val map = linkedMapOf<String, Any?>(
        "sender" to sender,
        "receiver" to receiver,
        "session" to sessionHex,
        "ts" to ts,
        "trust_score" to (trust ?: aotbc.score()),
        "aotbc" to aotbc.asMap()
    )
    return map
}

private fun selfV2Session(offset: Int = 1): ByteArray =
    ByteArray(16) { (it + offset).toByte() }

/**
 * The v2 protocol invariant suite (docs/PROTOCOL_V2.md). Every check is
 * deterministic and runs against the same pure-JVM core used by the app.
 */
object ProtocolSelfTestV2 {
    fun run(workDir: File): SuiteResult {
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

        check(1, "Identity - Ed25519 sign/verify and tamper rejection") {
            val identity = SoftwareIdentity.generate()
            val message = "hello lethe v2".toByteArray(StandardCharsets.UTF_8)
            val signature = identity.sign(message)
            assertTrue(identity.publicKey.size == 32, "Ed25519 public key must be 32 bytes")
            assertTrue(signature.size == 64, "Ed25519 signature must be 64 bytes")
            assertTrue(Crypto.ed25519Verify(identity.publicKey, message, signature), "signature must verify")
            assertTrue(
                !Crypto.ed25519Verify(identity.publicKey, "tampered".toByteArray(), signature),
                "signature must not verify over a modified message"
            )
            "Ed25519 32 B public key, 64 B signature, sign/verify round-trip and tamper rejection"
        }

        check(2, "Ring - provisioning, runtime issuer, 128 B image, selfCheck") {
            assertTrue(IssuerV2.selfCheck(), "pinned issuer public key self-check failed")
            assertTrue(IssuerV2.publicKey.size == 32, "pinned issuer key must be 32 bytes")
            val issuerSeed = selfV2IssuerSeed()
            val issuerPub = selfV2IssuerPub()
            assertTrue(issuerPub.size == 32, "ephemeral runtime issuer key must be 32 bytes")
            val identity = selfV2Identity("ring-device")
            val ring = Ring.provision(
                identity.publicKey, "recovery-ring-device", issuerSeed, ByteArray(16) { 7 }
            )
            assertTrue(ring.verify(issuerPub), "issuer must validate its own ring")
            assertTrue(!ring.verify(ByteArray(32)), "wrong issuer must not validate")
            assertTrue(ring.pack().size == 128 && ring.sizeBytes == 128, "ring must be 128 bytes")
            assertTrue(ring.sizeBytes <= Ring.RING_MAX_BYTES, "ring must fit NTAG215 user memory")
            assertTrue(
                Ring.unpack(ring.pack()).pack().contentEquals(ring.pack()),
                "pack/unpack roundtrip must be stable"
            )
            "128/504 B ring image; runtime ephemeral issuer seal valid; pinned issuer self-check; pack/unpack stable"
        }

        check(3, "Ring - cloned ring bytes cannot sign a v2 tap") {
            val victim = selfV2Device("victim")
            val clone = Ring.unpack(victim.ring.pack())
            val mallory = SoftwareIdentity.generate()
            assertTrue(clone.verify(selfV2IssuerPub()), "clone looks issuer-valid")
            val tap = TapCodecV2.signMessage(
                tag = "tap1",
                senderId = "mallory",
                identity = mallory,
                ring = clone,
                ephPub = KeysV2.newEphemeral().publicKey,
                nonce = Crypto.randomBytes(V2.NONCE_BYTES),
                challenge = Crypto.randomBytes(V2.CHALLENGE_BYTES),
                meta = selfV2Meta("mallory", "bob", selfV2Session().toHex()),
                response = null
            )
            assertTrue(!tap.verify(), "stolen ring bytes alone must not verify")
            val field = InMemoryTapFieldV2()
            field.put(tap)
            val message = failClosed { selfV2Device("bob").receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "tap signature invalid", "cloned ring")
            "Clone carries a genuine issuer seal but cannot produce a signature under the ring-bound device key"
        }

        check(4, "Tap1 - canonical v2 transcript and domain separation") {
            val identity = selfV2Identity("tap1-domain")
            val ring = selfV2Ring(identity, "tap1-domain")
            val eph = ByteArray(32) { (it + 1).toByte() }
            val nonce = ByteArray(16) { (it + 3).toByte() }
            val challenge = ByteArray(32) { (it + 5).toByte() }
            val meta = selfV2Meta("alice", "bob", selfV2Session().toHex())
            val msg = TapCodecV2.signMessage(
                "tap1", "alice", identity, ring, eph, nonce, challenge, meta, null
            )
            val expected = V2.concat(
                V2.ascii("LETHE-TAP-v2"),
                byteArrayOf(0),
                V2.lp(V2.utf8("tap1")),
                V2.lp(V2.utf8("alice")),
                ring.pack(),
                eph,
                nonce,
                challenge,
                V2.lp(V2.utf8(CanonicalJsonV2.encode(meta)))
            )
            assertTrue(msg.canonV2().contentEquals(expected), "canonV2 layout mismatch")
            assertTrue(msg.signature.size == 64 && msg.verify(), "tap1 signature must verify")
            assertTrue(
                Crypto.ed25519Verify(ring.devicePub, expected, msg.signature),
                "signature must cover exactly the v2 canonical bytes"
            )
            val v1 = V1TapCodec.signMessage(
                "tap1", "alice", identity, ring, eph, nonce, challenge, meta, null
            )
            assertTrue(v1.verify(), "v1 signature should verify in v1")
            assertTrue(!v1.canon().contentEquals(msg.canonV2()), "v1 and v2 canonical bytes must differ")
            assertTrue(
                !Crypto.ed25519Verify(ring.devicePub, expected, v1.signature),
                "a v1 signature must not verify as v2"
            )
            "canonV2 = LETHE-TAP-v2 || 0x00 || LP(tag) || LP(sender) || ring || eph || nonce || challenge || LP(meta); v1/v2 separated"
        }

        check(5, "Tap admission - stale timestamp rejected") {
            val stale = selfV2Device("a", clock = { V2_SELF_NOW - 86_400L })
            val bob = selfV2Device("b")
            val field = InMemoryTapFieldV2()
            stale.bootstrapTap(field, "b", sessionId = selfV2Session(), aotbc = AotbcInput(420.0, 0.02, 0, true))
            val message = failClosed { bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "stale", "stale tap")
            "Tap 24 h old is outside the ±60 s freshness window: $message"
        }

        check(6, "Tap admission - future timestamp rejected") {
            val future = selfV2Device("a", clock = { V2_SELF_NOW + 86_400L })
            val bob = selfV2Device("b")
            val field = InMemoryTapFieldV2()
            future.bootstrapTap(field, "b", sessionId = selfV2Session(), aotbc = AotbcInput(420.0, 0.02, 0, true))
            val message = failClosed { bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "stale", "future tap")
            "Tap 24 h in the future is outside the ±60 s freshness window: $message"
        }

        check(7, "Tap admission - replayed nonce rejected") {
            val alice = selfV2Device("a")
            val bob = selfV2Device("b")
            val field = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field, "b", sessionId = selfV2Session(), aotbc = AotbcInput(420.0, 0.02, 0, true))
            bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val replayField = InMemoryTapFieldV2()
            replayField.put(boot.message)
            val message = failClosed { bob.receiveTap(replayField, aotbc = AotbcInput(420.0, 0.02, 0, true)) }
            requireContains(message, "replay", "replayed tap")
            "Nonce is remembered in the 128-entry FIFO replay memory: $message"
        }

        check(8, "Handshake - Tap1 -> Tap2 full-transcript challenge response") {
            val alice = selfV2Device("a")
            val bob = selfV2Device("b")
            val session = selfV2Session()
            val sessionHex = session.toHex()
            val field = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val received = bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
            val tap2 = received.reply
            assertTrue(tap2.tag == "tap2" && tap2.response != null, "tap2 must carry a response")
            assertTrue(tap2.verify(), "tap2 device signature must verify")
            assertTrue(tap2.challenge.contentEquals(boot.message.challenge), "tap2 must echo the challenge")
            val tap1Hash = boot.message.canonV2().sha256()
            val response = tap2.response!!
            assertTrue(
                TapCodecV2.verifyResponse(tap1Hash, boot.message.challenge, "b", bob.ring, sessionHex, response),
                "response must verify over the full tap1 transcript hash"
            )
            assertTrue(
                !TapCodecV2.verifyResponse(
                    ByteArray(32) { 0x33 }, boot.message.challenge, "b", bob.ring, sessionHex, response
                ),
                "response must bind the exact tap1 canonical hash"
            )
            val complete = alice.completeHandshake(field, boot.ephemeral, boot.message)
            assertTrue(complete.keys.masterKey.contentEquals(received.keys.masterKey), "master keys must agree")
            "Tap2 response signs LETHE-RESPONSE-v2 || 0x00 || SHA256(canonV2(tap1)) || challenge || LP(receiver) || ring || LP(session)"
        }

        check(9, "Handshake - 5 sessions agree on keys and derive 5 distinct sets") {
            val alice = selfV2Device("a")
            val bob = selfV2Device("b")
            val masters = HashSet<String>()
            val manifests = HashSet<String>()
            val receipts = HashSet<String>()
            repeat(5) { i ->
                val session = selfV2Session(1 + i * 7)
                val field = InMemoryTapFieldV2()
                val boot = alice.bootstrapTap(field, "b", sessionId = session, aotbc = AotbcInput(420.0, 0.02, 0, true))
                val received = bob.receiveTap(field, aotbc = AotbcInput(420.0, 0.02, 0, true))
                val complete = alice.completeHandshake(field, boot.ephemeral, boot.message)
                assertTrue(complete.masterKey.contentEquals(received.masterKey), "master key mismatch at $i")
                assertTrue(complete.manifestKey.contentEquals(received.manifestKey), "manifest key mismatch at $i")
                assertTrue(complete.receiptKey.contentEquals(received.receiptKey), "receipt key mismatch at $i")
                assertTrue(complete.sessionId.contentEquals(session), "session id mismatch at $i")
                assertTrue(complete.masterKey.size == 32 && complete.manifestKey.size == 32 && complete.receiptKey.size == 32, "keys must be 32 bytes")
                assertTrue(!complete.masterKey.contentEquals(complete.manifestKey), "master/manifest must differ")
                assertTrue(!complete.manifestKey.contentEquals(complete.receiptKey), "manifest/receipt must differ")
                assertTrue(!complete.masterKey.contentEquals(complete.receiptKey), "master/receipt must differ")
                masters += complete.masterKey.toHex()
                manifests += complete.manifestKey.toHex()
                receipts += complete.receiptKey.toHex()
            }
            assertTrue(masters.size == 5, "master keys must be fresh (${masters.size}/5)")
            assertTrue(manifests.size == 5, "manifest keys must be fresh (${manifests.size}/5)")
            assertTrue(receipts.size == 5, "receipt keys must be fresh (${receipts.size}/5)")
            "5 handshakes: both devices derive the same master/manifest/receipt keys; 5/5 distinct sessions"
        }

        check(10, "Key schedule - X25519 + HKDF agreement and v1/v2 domain separation") {
            val aEph = KeysV2.newEphemeral()
            val bEph = KeysV2.newEphemeral()
            val sharedA = Crypto.x25519Shared(aEph.privateKey, bEph.publicKey)
            val sharedB = Crypto.x25519Shared(bEph.privateKey, aEph.publicKey)
            assertTrue(sharedA.contentEquals(sharedB), "X25519 shared secrets must agree")
            val session = selfV2Session()
            val keysA = KeysV2.derive(sharedA, session)
            val keysB = KeysV2.derive(sharedB, session)
            assertTrue(keysA.masterKey.contentEquals(keysB.masterKey), "master keys must agree")
            assertTrue(keysA.manifestKey.contentEquals(keysB.manifestKey), "manifest keys must agree")
            assertTrue(keysA.receiptKey.contentEquals(keysB.receiptKey), "receipt keys must agree")
            assertTrue(keysA.sessionId.contentEquals(session), "session id must be preserved")
            val viaPair = KeysV2.derive(aEph, bEph.publicKey, session)
            assertTrue(viaPair.masterKey.contentEquals(keysA.masterKey), "ephemeral overload must agree")
            val master = Crypto.hkdfSha256(sharedA, session, V2.ascii("LETHE:v2:master"), 32)
            val manifest = Crypto.hkdfSha256(master, session, V2.ascii("LETHE:v2:manifest"), 32)
            val receipt = Crypto.hkdfSha256(master, session, V2.ascii("LETHE:v2:receipt"), 32)
            assertTrue(keysA.masterKey.contentEquals(master), "master HKDF domain mismatch")
            assertTrue(keysA.manifestKey.contentEquals(manifest), "manifest HKDF domain mismatch")
            assertTrue(keysA.receiptKey.contentEquals(receipt), "receipt HKDF domain mismatch")
            val v1Key = V1Keys.deriveAesKey(sharedA, session)
            assertTrue(!v1Key.contentEquals(keysA.masterKey), "v2 master must not equal v1 AES key")
            assertTrue(!v1Key.contentEquals(keysA.manifestKey), "v2 manifest must not equal v1 AES key")
            assertTrue(!v1Key.contentEquals(keysA.receiptKey), "v2 receipt must not equal v1 AES key")
            "X25519 agrees; HKDF(master/manifest/receipt) matches exact v2 domains and differs from v1 AES key"
        }

        check(11, "FSKE - per-index and per-total chunk keys are distinct") {
            val session = selfV2Session()
            val keys = KeysV2.derive(ByteArray(32) { (it + 9).toByte() }, session)
            val chunkKeys = (0 until 4).map { KeysV2.chunkKey(keys.masterKey, session, it, 4) }
            for (i in 0 until 4) {
                val expected = Crypto.hkdfSha256(
                    keys.masterKey,
                    session,
                    V2.concat(V2.ascii("LETHE:v2:FSKE"), V2.be32(i), V2.be32(4)),
                    32
                )
                assertTrue(chunkKeys[i].contentEquals(expected), "FSKE formula mismatch at index $i")
                assertTrue(chunkKeys[i].size == 32, "chunk key must be 32 bytes")
                for (j in (i + 1) until 4) {
                    assertTrue(!chunkKeys[i].contentEquals(chunkKeys[j]), "chunk keys $i and $j must differ")
                }
                assertTrue(!chunkKeys[i].contentEquals(keys.masterKey), "chunk key must differ from master")
                assertTrue(
                    !chunkKeys[i].contentEquals(KeysV2.chunkKey(keys.masterKey, session, i, 5)),
                    "chunk key must bind totalChunks"
                )
            }
            failClosed { KeysV2.chunkKey(keys.masterKey, session, 4, 4) }
            failClosed { KeysV2.chunkKey(keys.masterKey, session, -1, 4) }
            "FSKE HKDF(info=LETHE:v2:FSKE||BE32(i)||BE32(total)) is distinct per index, per total and from master"
        }

        check(12, "AOTBC - measured formula strong/weak/no-attestation/retries") {
            val strong = AotbcInput(420.0, 0.02, 0, true).score()
            assertTrue(abs(strong - 0.985) < 1e-12, "420ms/0.02/0/true expected 0.985, got $strong")
            assertTrue(abs(V2.aotbcScore(80.0, 0.0, 0, true) - 1.0) < 1e-12, "80ms boundary must score 1.0")
            assertTrue(abs(V2.aotbcScore(1500.0, 0.0, 0, true) - 1.0) < 1e-12, "1500ms boundary must score 1.0")
            val weak = V2.aotbcScore(420.0, 0.02, 0, false)
            assertTrue(abs(weak - 0.585) < 1e-12, "no-attestation expected 0.585, got $weak")
            assertTrue(weak < V2.AOTBC_MIN, "no-attestation must fall below 0.7")
            assertTrue(strong >= V2.AOTBC_MIN, "strong attestation must pass 0.7")
            val retries = V2.aotbcScore(420.0, 0.0, 10, true)
            assertTrue(abs(retries - 0.8) < 1e-12, "retries=10 expected 0.8, got $retries")
            assertTrue(abs(V2.round3(1.2345) - 1.235) < 1e-12, "round3(1.2345) must be 1.235")
            val invalidRetries = failClosed { V2.aotbcScore(420.0, 0.02, -1, true) }
            requireContains(invalidRetries, "retries", "negative retries")
            val missingField = failClosed {
                AotbcInput.fromMap(linkedMapOf("tap_ms" to 420.0, "motion_var" to 0.02))
            }
            requireContains(missingField, "missing", "AOTBC missing field")
            "0.985 strong, 0.585 no-attestation (<0.7), retries penalty 0.8, boundaries and strict ranges verified"
        }

        check(13, "Flight - 200 KiB roundtrip with v2 frames, AAD and manifest MAC") {
            val session = selfV2Session()
            val keys = KeysV2.derive(ByteArray(32) { (it * 3 + 1).toByte() }, session)
            val senderPub = selfV2Identity("flight-sender").publicKey
            val receiverPub = selfV2Identity("flight-receiver").publicKey
            val filename = "report.pdf.enc"
            val policy = PolicyV2(recipient = "receiver", recipientPub = receiverPub.toHex())
            val policyDigest = PccpV2.policyDigest(policy)
            val plaintext = ByteArray(200 * 1024) { (it * 31 + 7).toByte() }
            val sealed = TransferV2.sealBytes(keys, filename, senderPub, receiverPub, policyDigest, plaintext)
            assertTrue(sealed.stats.chunkCount == 4, "200 KiB must be 4 chunks, got ${sealed.stats.chunkCount}")
            assertTrue(sealed.stats.plaintextBytes == plaintext.size.toLong(), "plaintext byte count mismatch")
            assertTrue(
                sealed.ciphertext.size == plaintext.size + 4 * TransferV2.FRAME_OVERHEAD,
                "ciphertext size mismatch (plaintext + 4 * 33 B frame overhead)"
            )
            assertTrue(sealed.ciphertext[0] == 0x02.toByte(), "frame version byte must be 0x02")
            val nonce0 = V2.concat(session.copyOfRange(0, 4), V2.be32(0), V2.be32(0))
            assertTrue(sealed.ciphertext.copyOfRange(1, 13).contentEquals(nonce0), "chunk nonce 0 mismatch")
            val filenameHash = TransferV2.filenameHash(filename)
            assertTrue(filenameHash.contentEquals(V2.utf8(filename).sha256()), "filename hash mismatch")
            val aad0 = TransferV2.chunkAad(session, senderPub, receiverPub, policyDigest, filenameHash, 0, 4)
            val expectedAad0 = V2.concat(
                V2.AAD_BYTES, session, senderPub, receiverPub, policyDigest, filenameHash,
                V2.be32(0), V2.be32(4)
            )
            assertTrue(aad0.contentEquals(expectedAad0), "AAD layout mismatch")
            val digest = sealed.ciphertext.sha256()
            assertTrue(sealed.stats.ciphertextDigestHex == digest.toHex(), "ciphertext digest mismatch")
            val expectedManifest = hmacSha256(
                keys.manifestKey,
                V2.concat(
                    V2.ascii("LETHE:v2:manifest"), session,
                    V2.be64(sealed.ciphertext.size.toLong()), V2.be32(4), digest
                )
            ).toHex()
            assertTrue(sealed.stats.manifestMacHex == expectedManifest, "manifest MAC formula mismatch")
            val opened = TransferV2.openBytes(
                keys, filename, senderPub, receiverPub, policyDigest, sealed.ciphertext, sealed.stats
            )
            assertTrue(opened.contentEquals(plaintext), "decrypted bytes differ from plaintext")
            val staged = TransferV2.verifyStaged(
                keys, filename, senderPub, receiverPub, policyDigest, sealed.ciphertext, sealed.stats
            )
            assertTrue(staged.chunkCount == 4 && staged.plaintextBytes == plaintext.size.toLong(), "staged verification stats mismatch")
            "200 KiB -> 4 v2 frames (${sealed.ciphertext.size} B), nonce/AAD/manifest MAC verified, open + discard-sink verify roundtrip"
        }

        check(14, "Flight - empty file is zero frames with authenticated manifest") {
            val session = selfV2Session()
            val keys = KeysV2.derive(ByteArray(32) { (it + 11).toByte() }, session)
            val senderPub = selfV2Identity("flight-sender").publicKey
            val receiverPub = selfV2Identity("flight-receiver").publicKey
            val policyDigest = PccpV2.policyDigest(PolicyV2(recipientPub = receiverPub.toHex()))
            val sealed = TransferV2.sealBytes(
                keys, "empty.enc", senderPub, receiverPub, policyDigest, ByteArray(0)
            )
            assertTrue(sealed.stats.chunkCount == 0, "empty file must have 0 frames")
            assertTrue(sealed.ciphertext.isEmpty(), "empty file must have 0 ciphertext bytes")
            assertTrue(sealed.stats.plaintextBytes == 0L && sealed.stats.ciphertextBytes == 0L, "empty stats mismatch")
            val emptyDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            assertTrue(sealed.stats.ciphertextDigestHex == emptyDigest, "empty SHA-256 mismatch")
            val expectedMac = hmacSha256(
                keys.manifestKey,
                V2.concat(
                    V2.ascii("LETHE:v2:manifest"), session,
                    V2.be64(0), V2.be32(0), ByteArray(0).sha256()
                )
            ).toHex()
            assertTrue(sealed.stats.manifestMacHex == expectedMac, "empty manifest MAC mismatch")
            val opened = TransferV2.openBytes(
                keys, "empty.enc", senderPub, receiverPub, policyDigest, sealed.ciphertext, sealed.stats
            )
            assertTrue(opened.isEmpty(), "opened empty flight must be empty")
            "0 frames, 0 B ciphertext, SHA-256 of empty bytes, valid manifest MAC, empty open roundtrip"
        }

        check(15, "PCCP - signature, policyDigest, multi-policy, time-lock and expiry") {
            val sender = selfV2Identity("pccp-sender")
            val bravo = selfV2Identity("pccp-bravo")
            val charlie = selfV2Identity("pccp-charlie")
            val stranger = selfV2Identity("pccp-stranger")
            val session = selfV2Session()
            val ciphertext = ByteArray(128) { (it * 5).toByte() }
            val manifestKey = ByteArray(32) { 0x5A }
            val digest = ciphertext.sha256()
            val manifestMac = TransferV2.manifestMac(
                manifestKey, session, ciphertext.size.toLong(), 1, digest
            ).toHex()
            val policy = PolicyV2(
                maxViews = 2,
                notBefore = V2_SELF_NOW + 100,
                expiresAt = V2_SELF_NOW + 1000,
                recipient = "bravo",
                recipientPub = bravo.publicKey.toHex(),
                note = "multi"
            )
            val policies = listOf(
                PolicyV2(maxViews = 1, recipient = "charlie", recipientPub = charlie.publicKey.toHex()),
                PolicyV2(maxViews = 3, recipient = "*", recipientPub = "*")
            )
            val env = PccpV2.seal(
                filename = "report.pdf.enc",
                policy = policy,
                sender = sender,
                sessionId = session,
                ciphertextDigest = digest,
                ciphertextSize = ciphertext.size.toLong(),
                chunkCount = 1,
                manifestMac = manifestMac,
                policies = policies
            )
            assertTrue(env.verifySignature(), "envelope signature must verify")
            val policySet = linkedMapOf<String, Any?>(
                "policy" to policy.asMap(),
                "policies" to policies.map { it.asMap() }
            )
            val expectedDigest = V2.concat(
                V2.ascii("LETHE:v2:policy"), V2.utf8(CanonicalJsonV2.encode(policySet))
            ).sha256()
            assertTrue(env.policyDigest.contentEquals(expectedDigest), "policyDigest formula mismatch")
            assertTrue(env.policyDigest.contentEquals(PccpV2.policyDigest(policy, policies)), "PccpV2.policyDigest mismatch")
            assertTrue(env.checkIntegrity(ciphertext), "envelope integrity check failed")
            assertTrue(env.checkManifestMac(manifestKey, ciphertext.size.toLong(), 1, digest), "envelope manifest MAC check failed")
            assertTrue(!env.checkIntegrity(ByteArray(128)), "wrong ciphertext must fail integrity")
            val decoded = PccpV2.fromJson(env.toJson())
            assertTrue(decoded.verifySignature(), "decoded envelope signature must verify")
            assertTrue(decoded.canonSigned().contentEquals(env.canonSigned()), "canonical signed bytes must roundtrip")
            assertTrue(PccpV2.selectPolicy(env, "bravo", bravo.publicKey) == policy, "primary policy selection failed")
            assertTrue(PccpV2.selectPolicy(env, "charlie", charlie.publicKey) == policies[0], "secondary policy selection failed")
            assertTrue(PccpV2.selectPolicy(env, "stranger", stranger.publicKey) == policies[1], "wildcard policy selection failed")
            assertTrue(PccpV2.enforcePolicy(env, "bravo", bravo.publicKey, V2_SELF_NOW + 100) == policy, "not_before boundary must pass")
            assertTrue(PccpV2.enforcePolicy(env, "bravo", bravo.publicKey, V2_SELF_NOW + 1000) == policy, "expires_at boundary must pass")
            val locked = failClosed { PccpV2.enforcePolicy(env, "bravo", bravo.publicKey, V2_SELF_NOW + 99) }
            requireContains(locked, "time-locked", "time-lock")
            val expired = failClosed { PccpV2.enforcePolicy(env, "bravo", bravo.publicKey, V2_SELF_NOW + 1001) }
            requireContains(expired, "expired", "expired policy")
            "Seal/fromJson/signature/policyDigest/multi-policy selection/time-lock and expiry boundaries verified"
        }

        check(16, "KeySlot - view grants once then crypto-shreds and unlinks") {
            withTempDir(workDir, "v2-slot") { dir ->
                val key = ByteArray(32) { (it * 7 + 1).toByte() }
                val (slot, slotFile) = newSlot(dir, key, maxViews = 1)
                assertTrue(slot.live, "slot must start live")
                val first = slot.tryView()
                assertTrue(first.contentEquals(key), "first view must return the key")
                val message = failClosed { slot.tryView() }
                requireContains(message, "destroyed", "second view")
                assertTrue(!slot.live, "slot must be dead after exhaustion")
                assertTrue(!slotFile.exists(), "slot file must be unlinked after destruction")
            }
            "1/1 view granted; second attempt destroys key, zeroes and unlinks the slot file"
        }

        check(17, "TERA - create, verify, self-attest and peer pin") {
            val identity = selfV2Identity("tera-device")
            val ring = selfV2Ring(identity, "tera-device")
            val record = TeraV2.createRecord(ring, identity, 5)
            assertTrue(record.size == 105 && record.size == TeraV2.recordSize, "TERA record must be 105 bytes")
            assertTrue((record[0].toInt() and 0xFF) == 0x02, "TERA version byte must be 0x02")
            assertTrue(record.copyOfRange(1, 17).contentEquals(ring.ownerId), "TERA owner id mismatch")
            val ringHash = ring.pack().sha256().copyOf(16)
            assertTrue(record.copyOfRange(17, 33).contentEquals(ringHash), "TERA ring_hash16 mismatch")
            assertTrue(record.copyOfRange(17, 33).contentEquals(TeraV2.ringHash16(ring)), "TeraV2.ringHash16 mismatch")
            assertTrue(V2.readBe64(record, 33) == 5L, "TERA counter mismatch")
            val parsed = TeraV2.parseAndVerify(record, ring)
            assertTrue(parsed.counter == 5L && parsed.version == 2, "parsed TERA mismatch")
            assertTrue(TeraV2.verify(record, ring), "TERA verify must be true")
            val preimage = V2.concat(
                V2.ascii("LETHE:TERA:v2"), byteArrayOf(0), byteArrayOf(0x02),
                ring.ownerId, ringHash, V2.be64(5)
            )
            assertTrue(Crypto.ed25519Verify(ring.devicePub, preimage, parsed.signature), "TERA preimage/signature mismatch")
            assertTrue(TeraV2.checkSelfAttest(record, ring, 5).counter == 5L, "self-attest matching counter must pass")
            val tamper = failClosed { TeraV2.checkSelfAttest(record, ring, 4) }
            requireContains(tamper, "tamper", "self-attest counter mismatch")
            assertTrue(TeraV2.checkPeerPin(record, ring, null).counter == 5L, "first peer contact must record counter")
            assertTrue(TeraV2.checkPeerPin(record, ring, 5).counter == 5L, "equal peer counter must pass")
            val next = TeraV2.createRecord(ring, identity, TeraV2.increment(5))
            assertTrue(TeraV2.checkPeerPin(next, ring, 5).counter == 6L, "incremented counter must pass")
            val rollback = failClosed { TeraV2.checkPeerPin(record, ring, 6) }
            requireContains(rollback, "rollback", "peer rollback")
            "105 B record; preimage/signature/owner/ring-hash verified; self-attest and peer-pin rollback gates work"
        }

        check(18, "CoRDe - PBKDF2 verifier create and REAL/DURESS/NONE classify") {
            var saltCounter = 0
            val state = CoRDe.createState(
                realPin = "246810",
                duressPin = "135791",
                decoyId = "decoy-pkg",
                iterations = 1000,
                saltSource = {
                    saltCounter += 1
                    ByteArray(16) { (saltCounter * 29 + it).toByte() }
                }
            )
            assertTrue(state.enabled && state.decoyId == "decoy-pkg", "enabled state/decoy mismatch")
            assertTrue(state.real!!.salt.size == 16 && state.real!!.hash.size == 32, "verifier sizes mismatch")
            assertTrue(state.real!!.iterations == 1000 && state.duress!!.iterations == 1000, "iteration count mismatch")
            assertTrue(state.classify("246810") == PinClass.REAL, "real PIN must classify REAL")
            assertTrue(state.classify("135791") == PinClass.DURESS, "duress PIN must classify DURESS")
            assertTrue(state.classify("000000") == PinClass.NONE, "wrong PIN must classify NONE")
            assertTrue(PinVaultState().classify("246810") == PinClass.NONE, "disabled CoRDe must classify NONE")
            val roundtrip = PinVaultState.fromJson(state.toJson())
            assertTrue(roundtrip.classify("246810") == PinClass.REAL, "JSON roundtrip real classify failed")
            assertTrue(roundtrip.classify("135791") == PinClass.DURESS, "JSON roundtrip duress classify failed")
            val derived = CoRDe.pbkdf2("246810", state.real!!.salt, 1000)
            assertTrue(derived.contentEquals(state.real!!.hash), "PBKDF2 hash mismatch")
            assertTrue(CoRDe.verify("246810", state.real!!), "CoRDe.verify real failed")
            assertTrue(!CoRDe.verify("000000", state.real!!), "CoRDe.verify wrong PIN must fail")
            val dup = failClosed { CoRDe.createState("1234", "1234", "decoy", iterations = 10) }
            requireContains(dup, "differ", "duplicate PIN setup")
            "PBKDF2-HMAC-SHA256 salt16/iterations/hash32; classify REAL/DURESS/NONE; disabled default; JSON roundtrip"
        }

        check(19, "Receipt - HMAC verification and tamper rejection") {
            val session = selfV2Session()
            val keys = KeysV2.derive(ByteArray(32) { (it * 3 + 1).toByte() }, session)
            val ciphertext = ByteArray(321) { (it * 11).toByte() }
            val digest = ciphertext.sha256()
            val manifestHex = TransferV2.manifestMac(
                keys.manifestKey, session, ciphertext.size.toLong(), 1, digest
            ).toHex()
            val receipt = TransferV2.receiptMac(keys.receiptKey, session, manifestHex, ciphertext.size.toLong())
            val receiptHex = receipt.toHex()
            val expected = hmacSha256(
                keys.receiptKey,
                V2.concat(
                    V2.ascii("LETHE:v2:receipt"), session,
                    V2.utf8(manifestHex), V2.be64(ciphertext.size.toLong())
                )
            )
            assertTrue(receipt.contentEquals(expected), "receipt MAC formula mismatch")
            assertTrue(TransferV2.verifyReceiptMac(keys.receiptKey, session, manifestHex, ciphertext.size.toLong(), receiptHex), "valid receipt MAC must verify")
            val flipped = if (receiptHex.last() == '0') "1" else "0"
            assertTrue(
                !TransferV2.verifyReceiptMac(
                    keys.receiptKey, session, manifestHex, ciphertext.size.toLong(),
                    receiptHex.dropLast(1) + flipped
                ),
                "tampered receipt MAC must fail"
            )
            assertTrue(
                !TransferV2.verifyReceiptMac(
                    keys.receiptKey, ByteArray(16) { 9 }, manifestHex, ciphertext.size.toLong(), receiptHex
                ),
                "wrong session receipt MAC must fail"
            )
            assertTrue(
                !TransferV2.verifyReceiptMac(
                    keys.receiptKey, session, manifestHex, ciphertext.size.toLong() + 1, receiptHex
                ),
                "wrong size receipt MAC must fail"
            )
            assertTrue(
                !TransferV2.verifyReceiptMac(
                    ByteArray(32) { 1 }, session, manifestHex, ciphertext.size.toLong(), receiptHex
                ),
                "wrong key receipt MAC must fail"
            )
            "HMAC-SHA256 receipt MAC matches the exact formula; tampered/wrong-session/wrong-size/wrong-key checks reject"
        }

        check(20, "Handshake - measured AOTBC metadata admits strong taps") {
            val alice = selfV2Device("a")
            val bob = selfV2Device("b")
            val session = selfV2Session()
            val inputA = AotbcInput(420.0, 0.02, 0, true)
            val inputB = AotbcInput(100.0, 0.0, 0, true)
            val field = InMemoryTapFieldV2()
            val boot = alice.bootstrapTap(field, "b", aotbc = inputA, sessionId = session)
            assertTrue(boot.message.meta["aotbc"] != null, "tap1 must carry aotbc metadata")
            val trustA = (boot.message.meta["trust_score"] as Number).toDouble()
            assertTrue(abs(trustA - inputA.score()) < 1e-12, "tap1 trust_score must equal measured score")
            val received = bob.receiveTap(field, aotbc = inputB)
            assertTrue(received.reply.verify(), "tap2 signature must verify")
            val trustB = (received.reply.meta["trust_score"] as Number).toDouble()
            assertTrue(abs(trustB - inputB.score()) < 1e-12, "tap2 trust_score must equal measured score")
            val complete = alice.completeHandshake(field, boot.ephemeral, boot.message)
            assertTrue(complete.masterKey.contentEquals(received.masterKey), "keys must agree with measured AOTBC")
            "Measured aotbc metadata derives trust_score on both taps; strong scores (0.985/1.0) admit and keys agree"
        }

        check(21, "PCCP - envelope session binding and decoded roundtrip") {
            val sender = selfV2Identity("pccp-session")
            val session = selfV2Session()
            val ciphertext = ByteArray(64) { (it * 7).toByte() }
            val manifestKey = ByteArray(32) { 0x5A }
            val digest = ciphertext.sha256()
            val mac = TransferV2.manifestMac(manifestKey, session, ciphertext.size.toLong(), 1, digest).toHex()
            val env = PccpV2.seal(
                "f.enc", PolicyV2(recipient = "*", recipientPub = "*"), sender, session,
                digest, ciphertext.size.toLong(), 1, mac
            )
            val decoded = PccpV2.fromJson(env.toJson())
            assertTrue(decoded.toJson() == env.toJson(), "envelope JSON roundtrip must be stable")
            assertTrue(decoded.verifySignature(), "decoded signature must verify")
            PccpV2.enforcePolicy(decoded, "anyone", null, V2_SELF_NOW, session)
            PccpV2.enforcePolicy(decoded, "anyone", null, V2_SELF_NOW, session.toHex())
            val mismatch = failClosed {
                PccpV2.enforcePolicy(decoded, "anyone", null, V2_SELF_NOW, ByteArray(16) { 0x7F })
            }
            requireContains(mismatch, "session binding mismatch", "session binding")
            val badHex = failClosed {
                PccpV2.enforcePolicy(decoded, "anyone", null, V2_SELF_NOW, "not-a-session")
            }
            requireContains(badHex, "session_id", "malformed session hex")
            "Envelope roundtrips; matching session id accepted; mismatched/malformed session id denied"
        }

        check(22, "Manifest - MAC formula and domain-bound tamper rejection") {
            val session = selfV2Session()
            val keys = KeysV2.derive(ByteArray(32) { (it + 5).toByte() }, session)
            val ciphertext = ByteArray(123) { (it * 5).toByte() }
            val digest = ciphertext.sha256()
            val manifest = TransferV2.manifestMac(
                keys.manifestKey, session, ciphertext.size.toLong(), 3, digest
            )
            val expected = hmacSha256(
                keys.manifestKey,
                V2.concat(
                    V2.ascii("LETHE:v2:manifest"), session,
                    V2.be64(ciphertext.size.toLong()), V2.be32(3), digest
                )
            )
            assertTrue(manifest.contentEquals(expected), "manifest MAC formula mismatch")
            assertTrue(
                !manifest.contentEquals(
                    TransferV2.manifestMac(keys.manifestKey, session, ciphertext.size.toLong(), 2, digest)
                ),
                "manifest MAC must bind chunk count"
            )
            assertTrue(
                !manifest.contentEquals(
                    TransferV2.manifestMac(keys.manifestKey, session, ciphertext.size.toLong() + 1, 3, digest)
                ),
                "manifest MAC must bind ciphertext size"
            )
            assertTrue(
                !manifest.contentEquals(
                    TransferV2.manifestMac(keys.manifestKey, session, ciphertext.size.toLong(), 3, ByteArray(32))
                ),
                "manifest MAC must bind ciphertext digest"
            )
            assertTrue(
                !manifest.contentEquals(
                    TransferV2.manifestMac(keys.receiptKey, session, ciphertext.size.toLong(), 3, digest)
                ),
                "manifest MAC must bind the manifest key"
            )
            "Manifest HMAC matches formula and changes with chunk count, size, digest and key"
        }

        return SuiteResult("LETHE v2 self-test | protocol invariants", results)
    }
}
