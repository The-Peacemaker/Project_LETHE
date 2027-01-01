package com.projectlethe.app.selftest

import com.projectlethe.app.core.Crypto
import com.projectlethe.app.core.InMemoryTapField
import com.projectlethe.app.core.Keys
import com.projectlethe.app.core.Policy
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.SignedEnvelope
import com.projectlethe.app.core.SoftwareIdentity
import com.projectlethe.app.core.TapCodec
import com.projectlethe.app.core.Transfer
import com.projectlethe.app.core.enforcePolicy
import com.projectlethe.app.data.PocIssuer
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets

/**
 * The 15-scenario adversarial battery from `lethe_attacks.py`, ported to the
 * Android core. Every attack must be rejected cleanly. This exercises protocol
 * logic only: it is not a statistical, radio, side-channel or memory-safety
 * evaluation, and "blocked here" is not "unhackable".
 */
object ProtocolAttackBattery {
    fun run(workDir: File): SuiteResult {
        val results = ArrayList<CheckResult>()
        fun attack(id: Int, name: String, block: () -> String) {
            val started = System.nanoTime()
            val result = try {
                CheckResult(id, name, true, block(), (System.nanoTime() - started) / 1_000_000L)
            } catch (t: Throwable) {
                CheckResult(
                    id, name, false,
                    "BREACH: " + (t.message ?: t::class.java.simpleName).take(360),
                    (System.nanoTime() - started) / 1_000_000L
                )
            }
            results += result
        }

        attack(1, "Wiretap sees AES-256-GCM noise (key never on the channel)") {
            val a = newDevice("alice")
            val b = newDevice("bob")
            val field = InMemoryTapField()
            val boot = a.bootstrapTap(field, "bob")
            val received = b.receiveTap(field)
            val complete = a.completeHandshake(field, boot.ephemeral, boot.message)
            assertTrue(complete.aesKey.contentEquals(received.aesKey), "honest handshake did not agree")
            val key = complete.aesKey
            val marker = "the minutes of the meeting -- eyes only".toByteArray(StandardCharsets.UTF_8)
            val sealed = sealBytes(key, marker)
            assertTrue(
                !String(sealed.ciphertext, StandardCharsets.ISO_8859_1).contains("the minutes"),
                "ciphertext leaked plaintext marker"
            )
            for (tap in listOf(boot.message, received.reply)) {
                val json = tap.toJson().toByteArray(StandardCharsets.UTF_8)
                val canon = tap.canon()
                assertTrue(!json.containsSubsequence(key), "AES key bytes found in tap JSON")
                assertTrue(!canon.containsSubsequence(key), "AES key bytes found in tap canonical bytes")
                assertTrue(
                    !String(json, StandardCharsets.UTF_8).contains(key.toHexString()),
                    "AES key hex found in tap JSON"
                )
                assertTrue(
                    !String(json, StandardCharsets.UTF_8).contains(key.toBase64String()),
                    "AES key base64 found in tap JSON"
                )
            }
            "Ciphertext contains no plaintext marker; key absent from Tap1/Tap2 transport and canonical bytes"
        }

        attack(2, "Tampered file chunk rejected by manifest / GCM tag") {
            val key = Crypto.randomBytes(32)
            val plaintext = Crypto.randomBytes(3 * Transfer.CHUNK)
            val sealed = sealBytes(key, plaintext)
            val tampered = sealed.ciphertext.copyOf()
            tampered[70_000] = (tampered[70_000].toInt() xor 0x01).toByte()
            val message = failClosed { Transfer.openBytes(key, tampered, sealed.stats.manifestHex) }
            requireContains(message, "manifest", "tampered flight")
            "One flipped byte at offset 70000: $message"
        }

        attack(3, "Wrong session key refused") {
            val key = Crypto.randomBytes(32)
            val sealed = sealBytes(key, "classified".toByteArray())
            val message = failClosed {
                Transfer.openBytes(Crypto.randomBytes(32), sealed.ciphertext, sealed.stats.manifestHex)
            }
            requireContains(message, "tag failed", "wrong key")
            "Manifest matches but GCM authentication rejects the wrong key: $message"
        }

        attack(4, "Forged ring (bad issuer signature) rejected") {
            val mallory = SoftwareIdentity.generate()
            val rogue = Ring(ByteArray(16), ByteArray(32), ByteArray(16), ByteArray(64))
            val eph = Keys.newEphemeral()
            val forged = TapCodec.signMessage(
                tag = "tap1",
                senderId = "mallory",
                identity = mallory,
                ring = rogue,
                ephPub = eph.publicKey,
                nonce = Crypto.randomBytes(16),
                challenge = Crypto.randomBytes(32),
                meta = validMeta("mallory", "bob")
            )
            val field = InMemoryTapField()
            field.put(forged)
            val bob = newDevice("bob")
            val message = failClosed { bob.receiveTap(field) }
            requireContains(message, "ring signature invalid", "forged ring")
            "Audit rejects the unknown issuer before any challenge response: $message"
        }

        attack(5, "Signature forgery / swapped ephemeral key detected") {
            val alice = newDevice("alice")
            val bob = newDevice("bob")
            val field = InMemoryTapField()
            val boot = alice.bootstrapTap(field, "bob")
            val eve = SoftwareIdentity.generate()
            val forged = TapCodec.signMessage(
                tag = "tap1",
                senderId = boot.message.senderId,
                identity = eve,
                ring = boot.message.ring,
                ephPub = Keys.newEphemeral().publicKey,
                nonce = boot.message.nonce,
                challenge = boot.message.challenge,
                meta = boot.message.meta
            )
            field.put(forged)
            val message = failClosed { bob.receiveTap(field) }
            requireContains(message, "tap signature invalid", "signature forgery")
            "Swapped ephemeral key re-signed by a non-ring-bound key is rejected"
        }

        attack(6, "Replayed tap detected (nonce remembered)") {
            val alice = newDevice("alice")
            val bob = newDevice("bob")
            val field = InMemoryTapField()
            val boot = alice.bootstrapTap(field, "bob")
            bob.receiveTap(field)
            field.put(boot.message)
            val message = failClosed { bob.receiveTap(field) }
            requireContains(message, "replay", "replayed tap")
            "Nonce in 128-entry replay memory: $message"
        }

        attack(7, "Stale (replayed) timestamp rejected") {
            val alice = newDevice("alice", clock = { nowSeconds() + 3_600L })
            val bob = newDevice("bob")
            val field = InMemoryTapField()
            alice.bootstrapTap(field, "bob")
            val message = failClosed { bob.receiveTap(field) }
            requireContains(message, "stale", "stale timestamp")
            "Timestamp 1 h outside the ±60 s window is refused before nonce memory"
        }

        attack(8, "MITM editing the tap invalidated by signature") {
            val alice = newDevice("alice")
            val bob = newDevice("bob")
            val field = InMemoryTapField()
            val boot = alice.bootstrapTap(field, "bob")
            val edited = boot.message.copy(ephPub = Keys.newEphemeral().publicKey)
            field.put(edited)
            val message = failClosed { bob.receiveTap(field) }
            requireContains(message, "tap signature invalid", "MITM edit")
            "Editing eph_pub without the device key breaks the transcript signature"
        }

        attack(9, "Post-encryption policy edit invalidated (PCCP)") {
            val sender = SoftwareIdentity.generate()
            val ciphertext = Crypto.randomBytes(256)
            val env = SignedEnvelope.sealPackage(
                "f.enc", Policy(maxViews = 1, recipient = "officer-bravo"), ciphertext, sender
            )
            val edited = SignedEnvelope(
                filename = env.filename,
                policy = env.policy.copy(maxViews = 999),
                senderPub = env.senderPub,
                integrityHash = env.integrityHash,
                signature = env.signature
            )
            val message = failClosed { enforcePolicy(edited, "officer-bravo", nowSeconds()) }
            requireContains(message, "policy tampered", "policy edit")
            "Editing max_views from 1 to 999 breaks the Ed25519 envelope seal"
        }

        attack(10, "Wrong recipient denied by policy") {
            val sender = SoftwareIdentity.generate()
            val env = SignedEnvelope.sealPackage(
                "f.enc", Policy(recipient = "bravo"), Crypto.randomBytes(256), sender
            )
            val message = failClosed { enforcePolicy(env, "charlie", nowSeconds()) }
            requireContains(message, "not authorised", "wrong recipient")
            "Recipient binding: $message"
        }

        attack(11, "Expired policy denied") {
            val sender = SoftwareIdentity.generate()
            val now = nowSeconds()
            val env = SignedEnvelope.sealPackage(
                "f.enc", Policy(expiresAt = now - 5), Crypto.randomBytes(256), sender
            )
            val message = failClosed { enforcePolicy(env, "bravo", now) }
            requireContains(message, "expired", "expired policy")
            "Timestamp gate: $message"
        }

        attack(12, "View limit consumed -> key crypto-shredded") {
            withTempDir(workDir, "attack-view") { dir ->
                val key = Crypto.randomBytes(32)
                val (slot, slotFile) = newSlot(dir, key, maxViews = 1)
                slot.tryView()
                val message = failClosed { slot.tryView() }
                requireContains(message, "destroyed", "view limit")
                assertTrue(!slot.live, "slot still live after exhaustion")
                assertTrue(!slotFile.exists(), "slot file still exists after destruction")
            }
            "Second extraction attempt shreds the slot and returns the access-denied line"
        }

        attack(13, "Weak tap rejected fail-closed by the AOTBC admission gate") {
            val alice = newDevice("alice")
            val bob = newDevice("bob")
            val field = InMemoryTapField()
            alice.bootstrapTap(field, "bob", trustScore = 0.41)
            val message = failClosed { bob.receiveTap(field) }
            requireContains(message, "fail-closed", "weak tap")
            "A caller-supplied trust score of 0.41 is below 0.7: $message"
        }

        attack(14, "Cloned ring + alien keystore cannot authenticate") {
            val victim = newDevice("alice")
            val bob = newDevice("bob")
            val thief = SoftwareIdentity.generate()
            val clone = Ring.unpack(victim.ring.pack())
            val field = InMemoryTapField()
            val forged = TapCodec.signMessage(
                tag = "tap1",
                senderId = "alice",
                identity = thief,
                ring = clone,
                ephPub = Keys.newEphemeral().publicKey,
                nonce = Crypto.randomBytes(16),
                challenge = Crypto.randomBytes(32),
                meta = validMeta("alice", "bob")
            )
            field.put(forged)
            val message = failClosed { bob.receiveTap(field) }
            requireContains(message, "tap signature invalid", "cloned ring")
            "The copied ring has a valid issuer seal but not the bound device private key"
        }

        attack(15, "Malformed / truncated tap rejected (strict decoding, fails closed)") {
            val nonJson = failClosed { TapCodec.fromJson("<<not a tap message>>") }
            val alice = newDevice("alice")
            val field = InMemoryTapField()
            val boot = alice.bootstrapTap(field, "bob")
            val obj = JSONObject(boot.message.toJson())
            obj.put("ring", "c2hvcnQ=") // base64("short") -> truncated ring image
            val truncated = failClosed { TapCodec.fromJson(obj.toString()) }
            requireContains(nonJson, "unreadable", "non-JSON tap")
            requireContains(truncated, "truncated ring image", "truncated ring")
            "Non-JSON and truncated-ring transport are both rejected before audit: $truncated"
        }

        return SuiteResult("LETHE attack battery | within the stated threat model", results)
    }

    private fun ByteArray.toHexString(): String = joinToString("") { "%02x".format(it) }

    private fun ByteArray.toBase64String(): String = java.util.Base64.getEncoder().encodeToString(this)

    private fun ByteArray.containsSubsequence(needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > size) return false
        outer@ for (i in 0..(size - needle.size)) {
            for (j in needle.indices) {
                if (this[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }
}
