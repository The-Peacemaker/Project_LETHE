package com.projectlethe.app.selftest

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.InMemoryTapField
import com.projectlethe.app.core.Keys
import com.projectlethe.app.core.LetheDevice
import com.projectlethe.app.core.Policy
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SignedEnvelope
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.TapCodec
import com.projectlethe.app.core.Transfer
import com.projectlethe.app.core.enforcePolicy
import com.projectlethe.app.data.PocIssuer
import java.io.File
import java.nio.charset.StandardCharsets
import kotlin.math.ceil

/**
 * The 15 invariants from the paper's reference `lethe_self_test.py`, ported
 * to the Android core and usable from both JVM tests and Developer mode.
 */
object ProtocolSelfTest {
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

        check(1, "Phase 1 - identity sign/verify") {
            val identity = SoftwareIdentity.generate()
            val message = "hello lethe".toByteArray(StandardCharsets.UTF_8)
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

        check(2, "Phase 2 - ring provisioning + issuer + roundtrip") {
            val device = newDevice("alpha")
            val ring = device.ring
            assertTrue(ring.verify(PocIssuer.publicKey), "issuer must validate its own ring")
            assertTrue(!ring.verify(ByteArray(32)), "wrong issuer must not validate")
            assertTrue(
                Ring.unpack(ring.pack()).pack().contentEquals(ring.pack()),
                "pack/unpack roundtrip must be stable"
            )
            assertTrue(ring.sizeBytes == 128 && ring.sizeBytes <= Ring.RING_MAX_BYTES, "ring must fit NTAG215")
            assertTrue(PocIssuer.selfCheck(), "POC issuer public key must match its seed")
            "128 bytes of 504; issuer seal valid; pack/unpack stable; POC issuer keypair consistent"
        }

        check(3, "Phase 2 - stolen/cloned ring cannot authenticate") {
            val victim = newDevice("alpha")
            val clone = Ring.unpack(victim.ring.pack())
            val mallory = SoftwareIdentity.generate()
            val eph = Keys.newEphemeral()
            val blob = TapCodec.signMessage(
                tag = "tap1",
                senderId = "mallory",
                identity = mallory,
                ring = clone,
                ephPub = eph.publicKey,
                nonce = Crypto.randomBytes(16),
                challenge = Crypto.randomBytes(32),
                meta = validMeta(sender = "mallory")
            )
            assertTrue(clone.verify(PocIssuer.publicKey), "clone should still look issuer-valid")
            assertTrue(!blob.verify(), "stolen ring alone must not pass signature verification")
            "Clone carries the genuine issuer seal but cannot produce a signature under the ring-bound device key"
        }

        check(4, "Phase 3 - signed tap pipeline (tap1 -> answer -> tap2)") {
            val a = newDevice("a")
            val b = newDevice("b")
            val field = InMemoryTapField()
            val boot = a.bootstrapTap(field, "b")
            assertTrue(boot.message.verify(), "tap1 device signature must verify")
            assertTrue(boot.message.ring.verify(PocIssuer.publicKey), "tap1 ring must verify")
            val received = b.receiveTap(field)
            assertTrue(received.reply.verify(), "tap2 device signature must verify")
            val tap2 = field.take("tap2")
            assertTrue(tap2.response != null, "tap2 must answer the challenge")
            a.completeHandshake(field, boot.ephemeral, boot.message)
            "Tap1 -> signed Tap2 challenge-response pipeline; both messages carry issuer-attested rings"
        }

        check(5, "Phase 3 - stale tap rejected") {
            val now = nowSeconds()
            val a = newDevice("a", clock = { now + 86_400L })
            val b = newDevice("b")
            val field = InMemoryTapField()
            a.bootstrapTap(field, "b")
            val message = failClosed { b.receiveTap(field) }
            requireContains(message, "stale", "stale tap")
            "Tap timestamp outside the ±60 s fresh window: $message"
        }

        check(6, "Phase 4/5 - mutual auth + independent session keys") {
            val a = newDevice("a")
            val b = newDevice("b")
            val seen = HashSet<String>()
            repeat(5) {
                val field = InMemoryTapField()
                val boot = a.bootstrapTap(field, "b")
                val received = b.receiveTap(field)
                val complete = a.completeHandshake(field, boot.ephemeral, boot.message)
                assertTrue(complete.aesKey.contentEquals(received.aesKey), "session keys differ between devices")
                assertTrue(complete.aesKey.size == 32, "AES-256 key must be 32 bytes")
                seen += complete.aesKey.toHexString()
            }
            assertTrue(seen.size == 5, "keys must be fresh each session")
            "5 handshakes: both devices derive the same 32-byte key each time; 5/5 keys distinct"
        }

        check(7, "Phase 5 - ECDHE + HKDF agreement") {
            val a = Keys.newEphemeral()
            val b = Keys.newEphemeral()
            val sharedA = Keys.sharedSecret(a, b.publicKey)
            val sharedB = Keys.sharedSecret(b, a.publicKey)
            assertTrue(sharedA.contentEquals(sharedB), "ECDH shared secrets must agree")
            val session = Crypto.randomBytes(16)
            val keyA = Keys.deriveAesKey(sharedA, session)
            val keyB = Keys.deriveAesKey(sharedB, session)
            assertTrue(keyA.contentEquals(keyB), "HKDF AES keys must agree")
            assertTrue(keyA.size == 32, "derived AES key must be 32 bytes")
            "X25519 shared secrets agree; HKDF-SHA256(salt=session id) gives identical 32-byte keys"
        }

        check(8, "Phase 4/5 - keys agree at every trust level, weak tap refused") {
            val a = newDevice("a")
            val b = newDevice("b")
            for (trust in listOf(1.0, 0.9, 0.8, 0.7)) {
                val field = InMemoryTapField()
                val boot = a.bootstrapTap(field, "b", trustScore = trust)
                val received = b.receiveTap(field)
                val complete = a.completeHandshake(field, boot.ephemeral, boot.message)
                assertTrue(complete.aesKey.contentEquals(received.aesKey), "keys forked at trust=$trust")
            }
            val weakField = InMemoryTapField()
            a.bootstrapTap(weakField, "b", trustScore = 0.41)
            val message = failClosed { b.receiveTap(weakField) }
            requireContains(message, "fail-closed", "weak tap")
            "Keys agree at trust 1.0/0.9/0.8/0.7; 0.41 is refused fail-closed before any reply"
        }

        check(9, "Phase 5 - all-zero X25519 peer rejected") {
            val eph = Keys.newEphemeral()
            val message = failClosed { Keys.sharedSecret(eph, ByteArray(32)) }
            requireContains(message, "all zero", "zero X25519 peer")
            "All-zero X25519 peer public key rejected before key derivation"
        }

        check(10, "Phase 6/7 - AES-256-GCM chunked file transfer") {
            val key = Crypto.randomBytes(32)
            val plaintext = Crypto.randomBytes(200 * 1024)
            val sealed = sealBytes(key, plaintext)
            val opened = Transfer.openBytes(key, sealed.ciphertext, sealed.stats.manifestHex)
            assertTrue(opened.contentEquals(plaintext), "decrypted bytes differ from plaintext")
            val expectedChunks = ceil(plaintext.size.toDouble() / Transfer.CHUNK).toInt()
            assertTrue(sealed.stats.chunkCount == expectedChunks, "chunk count mismatch")
            assertTrue(
                sealed.ciphertext.size == plaintext.size + Transfer.FRAME_OVERHEAD * expectedChunks,
                "sealed size mismatch (L + 32 * chunks)"
            )
            "200 KiB -> ${sealed.stats.chunkCount} frames, ${sealed.ciphertext.size} B ciphertext, manifest verified, plaintext identical"
        }

        check(11, "Phase 7 - tampered chunk rejected") {
            val key = Crypto.randomBytes(32)
            val plaintext = ByteArray(100_000) { 'x'.code.toByte() }
            val sealed = sealBytes(key, plaintext)
            val tampered = sealed.ciphertext.copyOf()
            tampered[40_000] = (tampered[40_000].toInt() xor 0x01).toByte()
            val message = failClosed { Transfer.openBytes(key, tampered, sealed.stats.manifestHex) }
            requireContains(message, "manifest", "tampered chunk")
            "Flipping one ciphertext byte fails closed: $message"
        }

        check(12, "Phase 8 - PCCP signature + integrity") {
            val sender = SoftwareIdentity.generate()
            val ciphertext = Crypto.randomBytes(64)
            val env = SignedEnvelope.sealPackage(
                filename = "f",
                policy = Policy(maxViews = 1),
                ciphertext = ciphertext,
                sender = sender
            )
            assertTrue(env.verifySignature(), "envelope signature must verify")
            assertTrue(env.checkIntegrity(ciphertext), "envelope integrity must check")
            enforcePolicy(env, "officer-bravo", nowSeconds())
            val edited = SignedEnvelope(
                filename = env.filename,
                policy = env.policy.copy(maxViews = 99),
                senderPub = env.senderPub,
                integrityHash = env.integrityHash,
                signature = env.signature
            )
            assertTrue(!edited.verifySignature(), "edited policy must invalidate the signature")
            val message = failClosed { enforcePolicy(edited, "officer-bravo", nowSeconds()) }
            requireContains(message, "policy tampered", "policy edit")
            "Policy edit invalidates signature; gate refuses before expiry/recipient checks"
        }

        check(13, "Phase 8 - recipient + expiry enforced") {
            val sender = SoftwareIdentity.generate()
            val ciphertext = Crypto.randomBytes(64)
            val now = nowSeconds()
            val env = SignedEnvelope.sealPackage(
                filename = "f",
                policy = Policy(maxViews = 1, recipient = "bravo"),
                ciphertext = ciphertext,
                sender = sender
            )
            enforcePolicy(env, "bravo", now)
            val wrong = failClosed { enforcePolicy(env, "charlie", now) }
            requireContains(wrong, "not authorised", "wrong recipient")
            val expired = SignedEnvelope.sealPackage(
                filename = "f",
                policy = Policy(maxViews = 1, expiresAt = now - 1),
                ciphertext = ciphertext,
                sender = sender
            )
            val expiry = failClosed { enforcePolicy(expired, "bravo", now) }
            requireContains(expiry, "expired", "expired policy")
            "Wrong recipient denied; expired policy denied"
        }

        check(14, "Phase 9 - crypto-shredding after view limit") {
            withTempDir(workDir, "shred") { dir ->
                val key = Crypto.randomBytes(32)
                val (slot, slotFile) = newSlot(dir, key, maxViews = 1)
                val first = slot.tryView()
                assertTrue(first.contentEquals(key), "first view must return the key")
                assertTrue(slot.live, "key should still be present between views (lazy v1 core)")
                assertTrue(slotFile.exists(), "slot file should exist after the first view")
                val message = failClosed { slot.tryView() }
                requireContains(message, "destroyed", "second view")
                assertTrue(!slot.live, "slot must be dead after exhaustion")
                assertTrue(!slotFile.exists(), "slot file must be unlinked after destruction")
            }
            "1/1 view granted; second attempt shreds key, zeroes and unlinks the slot file"
        }

        check(15, "Phase 9 - erasure makes the package unreadable through the slot") {
            withTempDir(workDir, "lockdown") { dir ->
                val key = Crypto.randomBytes(32)
                val plaintext = "classified text".toByteArray(StandardCharsets.UTF_8)
                val sealed = sealBytes(key, plaintext)
                val (slot, slotFile) = newSlot(dir, key, maxViews = 1)
                val got = slot.tryView()
                val decrypted = Transfer.openBytes(got, sealed.ciphertext, sealed.stats.manifestHex)
                assertTrue(decrypted.contentEquals(plaintext), "first view should decrypt the file")
                val message = failClosed { slot.tryView() }
                requireContains(message, "destroyed", "second extraction")
                assertTrue(!slot.live, "key must be gone")
                assertTrue(!slotFile.exists(), "slot file must be gone")
                assertTrue(
                    !String(sealed.ciphertext, StandardCharsets.ISO_8859_1).contains("classified text"),
                    "ciphertext must not reveal plaintext"
                )
            }
            "First view decrypts; then the slot is destroyed and the ciphertext remains only as noise"
        }

        return SuiteResult("LETHE self-test | core brain invariants", results)
    }

    private fun ByteArray.toHexString(): String = joinToString("") { "%02x".format(it) }
}

