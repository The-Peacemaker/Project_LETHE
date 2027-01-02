> **Final remediation update (2027-01-02):** the remaining SRS/SDD/Report gaps were implemented in code where technically real after the audit/claims rewrite: v3 FSKE ratchet schedule (`fske_ratchet_v3`, v2 wire/vectors preserved), replay-cache freshness/fail-closed hardening, AOTBC hard gates plus signed weak-tap extra verification round bound into v3 keys, per-tap signed TERA binding with pinned/monotonic peer counters, signed issuer revocation list Kotlin core + Android store/import + offline `revoke`/`recover` CLI, CoRDe reserved-package validation and auto-open after confirmed key destruction, release issuer trust-anchor split (`8fe343fc...9f44`, no release private seed stored), release TEE/StrongBox Ed25519 policy + app-level biometric/device-credential signing gate, `FLAG_SECURE`, and eager plaintext-cache clearing. Final evidence: **146/146 JVM, 63/63 API-34 emulator instrumentation, lint 0 errors, Python v2 33/33, v3 10/10, revocation 130/130**; debug/release APK hashes in [TESTING.md](android/docs/TESTING.md), authoritative status and remaining limits in [STATUS.md](android/docs/STATUS.md). Where this document still describes pre-remediation gaps (e.g. no v3 ratchet, no FLAG_SECURE, release pins test issuer key, no recovery flow, decoy not auto-opened), **STATUS.md supersedes it**.

## LETHE v2 Android build (`android/`)

The Android research app in [`android/`](android/) implements **LETHE v2** (`versionName 2.0.0`): an offline, wearable-NFC-anchored file exchange for two Android phones and two NTAG215 rings. The ring carries public issuer-attested identity (and a device-signed TERA counter); the file travels separately over an untrusted local link; the session key is derived on both phones and never sent; the per-package wrapping key can be destroyed on the last permitted view. The Python reference implementation below is the historical v1 reference source.

**Honest audit status (2027-01-01):** an internal adversarial audit of cryptography/protocol, Android/hardware, claims/evidence, red-team behaviour, and patent/novelty was run on this tree. The audit reports and consolidated verdict are in [`android/docs/AUDIT_SUMMARY_V2.md`](android/docs/AUDIT_SUMMARY_V2.md) (reports: [`AUDIT_CRYPTO_PROTOCOL.md`](android/docs/AUDIT_CRYPTO_PROTOCOL.md), [`AUDIT_ANDROID_HARDWARE.md`](android/docs/AUDIT_ANDROID_HARDWARE.md), [`AUDIT_CLAIMS_EVIDENCE.md`](android/docs/AUDIT_CLAIMS_EVIDENCE.md), [`AUDIT_REDTEAM.md`](android/docs/AUDIT_REDTEAM.md), [`AUDIT_PATENT_NOVELTY.md`](android/docs/AUDIT_PATENT_NOVELTY.md)). Bottom line: **the crypto primitives and wire byte formats are real and byte-consistent, and the Android v2 flow is implemented; several headline claims were overstated or false and have been corrected in these docs.** It is not forward-secret, not relay/distance-bounding, not clone-proof, not undetectable coercion resistance, not physically erased/NIST-compliant, not formally verified, not hardware-validated, and not a novel cryptographic research contribution. Low novel delta; standard composition; defensive publication or a narrow provisional only after real prior-art search and attorney review.

**Highlights of v2 (vs v0.2.0-poc), with honest limits:**

- **Debug factory / release verifier build split** — verifier builds pin only the 32-byte issuer public key; only debug factory builds compile the documented test issuer seed. Offline tool: `android/tools/issuer_cli.py`. **Limit:** the pinned issuer public key is derived from that public documented test seed, so anyone can mint rings the POC accepts; it is not a trust anchor. No HSM/offline custody/production key rotation is implemented.
- **Hardened v2 protocol** — domain-separated Tap1/Tap2 transcripts and full-transcript challenge response, **per-chunk HKDF-derived subkeys (not forward-secret; the receiver stores the wrapped `masterKey` in its KeySlot until erasure)**, deterministic nonces, 164-byte AAD context, authenticated manifest + receipt MACs, signed PCCP v2 policy metadata with policy-digest/session/AAD binding, pre-accept GCM verification. Standard composition, not a new primitive.
- **TERA + AOTBC** — a device-signed monotonic counter in a second NDEF record with a local rollback check (TOFU on first contact, equal counters accepted, rewritable tag/clone window; plain SharedPreferences storage; not clone-proof). AOTBC is a **sender-reported admission heuristic** with arbitrary weights; the receiver only recomputes consistency; it is spoofable by a peer that owns its key and is not a relay-distance security control. No empirical calibration.
- **CoRDe** — procedural duress PIN + single designated decoy; destroys every other package KeySlot and shows only the decoy (does not auto-open it). **Not undetectable:** static app copy and claim ledger mention the feature, logs/Developer surfaces have limits, a coerced real PIN defeats it, no coercion UI study, corrupt state fails closed. Disabling the lock requires the real PIN (R1).
- **Erasure** — crypto-erase style: delete the per-package AndroidKeyStore wrapping key and zero/unlink the slot. **Not plaintext erasure:** the decrypted viewer copy remains in app cache until cleared (process start, lock/duress, Settings "Clear decrypted cache copies", delete). No NIST SP 800-88 claim; best-effort zeroisation; device compromise out of scope.
- **Hardware-only product flow** — two phones + two rings over NFC pin and Wi-Fi Direct or manual-IP TCP; single-phone simulation, virtual peer and peer ring-paste fallback are removed from the UI (own-ring image import remains for provisioning). Physical NFC/TERA/AOTBC/Wi-Fi Direct validation on two real phones is **pending**.

**Quick commands (from `android/`):**

```powershell
.\gradlew.bat :app:assembleDebug      # factory-enabled debug APK (contains debug factory seed in DEX, expected)
.\gradlew.bat :app:assembleRelease    # verifier-only; no factory seed (still contains public v1/v2 vector-fixture seeds; debug-signed POC)
.\gradlew.bat :app:testDebugUnitTest  # JVM tests (see android/docs/TESTING.md for final counts)
.\gradlew.bat :app:connectedDebugAndroidTest  # instrumentation on API 34 AVD (see TESTING.md; no NFC/Wi-Fi Direct)
.\gradlew.bat :app:lintDebug          # lint
python tools/check_v2_reference.py    # Python v2 reference: 33/33 checks
python tools/issuer_cli.py --help     # offline factory issuer CLI
```

**Status (2027-01-01, after audit remediation — exact test counts, APK hashes and fix status are synced in [`android/docs/STATUS.md`](android/docs/STATUS.md) and [`android/docs/TESTING.md`](android/docs/TESTING.md)):** the v2 implementation, JVM tests, Python v2 reference (33/33), vectors (816,305 B, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`, three identical copies), lint, APKs and archived API 34 emulator instrumentation are real engineering evidence, but deterministic tests are not proofs and the emulator has no NFC and did not test Wi-Fi Direct. **Physical NFC/TERA/AOTBC/Wi-Fi Direct validation on two real phones is still pending.** Not formally verified (the Tamarin model is an unverified draft, not run), not post-quantum, no physical flash sanitisation, not safe for real secrets. The 39/39 instrumentation run predates the UI-only R1 change; latest counts/status are in `TESTING.md`.

Read next: [android/README.md](android/README.md) (build, architecture, issuer CLI, verification snapshot, honest limits) · [android/docs/AUDIT_SUMMARY_V2.md](android/docs/AUDIT_SUMMARY_V2.md) (what is real vs overstated) · [android/docs/HARDWARE_TEST_GUIDE.md](android/docs/HARDWARE_TEST_GUIDE.md) (step-by-step two-phone test) · [android/docs/PROTOCOL_V2.md](android/docs/PROTOCOL_V2.md) · [android/docs/SECURITY_V2.md](android/docs/SECURITY_V2.md).

---

# LETHE v1 Python reference (historical — NOT the current Android app)

> **Historical v1 prototype (PC Python demo).** The Android v2 app above supersedes the v1 wire protocol; v1 wire formats/tests are retained only for reference and regression. The claims in this historical section are limited to the PC reference demo and must not be read as claims about the Android v2 build. See the audit summary for corrected limits.
>
> Zero-trust, offline, wearable-NFC-anchored file-exchange prototype. Two devices, one tap, a key that is never sent — and a per-package key that can be deleted after the permitted view. This is a research prototype, not proven secure against all attacks; "unhackable" is explicitly not claimed.

```mermaid
flowchart LR
    subgraph P["Phases 1-2 · Identity"]
        I[ed25519 device identity<br/>keystore-only private key]
        R[NTAG215 ring · 128 B of 504 B<br/>issuer-attested root of trust]
    end
    subgraph T["Phase 3 · The Tap"]
        F((NFC field<br/>trust only,<br/>never a file))
    end
    subgraph A["Phases 4-5 · Trust"]
        M[challenge-response<br/>mutual authentication]
        K[X25519 ECDH → HKDF-SHA256<br/>AES-256, derived twice,<br/>transmitted never]
    end
    subgraph X["Phases 6-9 · Exchange"]
        C[AES-256-GCM 64 KB chunks<br/>each verified]
        O[signed one-view policy]
        E[per-package wrapping key deleted<br/>crypto-erase style; ciphertext remains]
    end
    I --> R --> F --> M --> K --> C --> O --> E
```

## Run the historical v1 PC reference (no server, no internet)

```powershell
pip install -r requirements.txt
python lethe_product.py        # 8-scene cinematic demo, ENTER steps through scenes
python lethe_product.py --auto # straight run, for recording
python lethe_self_test.py      # v1 protocol invariants: 15 passed, 0 failed (non-production issuer fixture committed)
python lethe_attacks.py        # 15 scripted attacks, all blocked
```

## Two terminals, two devices (the v1 evaluator run)

```powershell
# Terminal 1 (projector): the receiver waits
python lethe_recv.py
# Terminal 2: the sender taps, authenticates, and hands over the file
python lethe_send.py
```

Two OS processes, zero pre-shared state — fresh identities, rings, and keys
on both sides, agreeing over a shared field directory exactly as two phones
would agree over radio hops. Watch both session keys match.

## Anatomy of one v1 transfer

```mermaid
sequenceDiagram
    participant A as Device A · Alpha
    participant F as NFC field
    participant B as Device B · Bravo
    A->>F: TAP 1 — receiver key, nonce, challenge, metadata (signed)
    Note over F: trust information only. The file stays put.
    F->>B: Bravo verifies ring issuer seal + tap signature
    B->>F: TAP 2 — signed answer to Alpha's challenge + ephemeral pub
    F->>A: Alpha verifies response. Mutual auth complete.
    Note over A,B: ECDH shared secret → HKDF → identical AES-256 key
    A->>B: ciphertext over Wi-Fi Direct stand-in (verified GCM chunks)
    B->>B: view 1 granted → per-package wrapping key deleted (crypto-erase style; not NIST/physically erased)
    B->>B: view 2 → "Access denied. Cryptographic key has been destroyed."
```

## Where the key comes from (and why it is never sent)

```mermaid
flowchart TB
    EA[Alpha ephemeral<br/>X25519 keypair] --> SA[shared secret<br/>priv_A × pub_B]
    EB[Bravo ephemeral<br/>X25519 keypair] --> SB[shared secret<br/>priv_B × pub_A]
    SA -.->|equal by Diffie-Hellman| SB
    SB --> H[HKDF-SHA256<br/>salt = session id]
    H --> K1[Alpha AES-256 key]
    H --> K2[Bravo AES-256 key]
    K1 -.->|identical, independently derived| K2
```

There is nothing on the wire to intercept for the key itself. The key exists in two memories at once, briefly — then deletion of the per-package wrapping key makes the ciphertext unreadable in the cooperating-app model (not physical flash sanitisation).

## The ring: 128 bytes of trust

```
NTAG215 · 504 bytes usable · we occupy 128

+-----------------------------------------------+
| Owner ID            16 B   UUID of this ring  |
| Device public key   32 B   ed25519            |
| Recovery hash       16 B   SHA-256(code)[:16] |
| Issuer signature    64 B   ed25519 over above |
+-----------------------------------------------+
| Free                         ~376 B           |
+-----------------------------------------------+
```

The ring is a key, not a container. A photograph is 3,000,000 bytes; the ring could not hold the file if it wanted to. It holds identity. The file flies over Wi-Fi Direct (v2 Android). The ring opens the door; the file walks through.

## Module map (phase → file → proof)

| Phase | Module | What it does |
|---|---|---|
| 1 | `lethe/identity.py` | ed25519 identity per device; private key keystore-only |
| 2 | `lethe/ring.py` | Provisioning, 128 B packing, issuer attestation |
| 3 | `lethe/tap.py` | `NfcField` — signed tap messages; replay window + nonce memory |
| 4 + 5 | `lethe/handshake.py` | Challenge-response auth + session-key agreement |
| 5 | `lethe/keys.py` | ECDH, HKDF derivation (trust-independent); per-chunk ratchet designed, not enabled |
| 6 + 7 | `lethe/transfer.py` | AES-256-GCM 64 KB frames `nonce(12)‖len(4)‖ct(+16 tag)`, verified per chunk |
| 8 | `lethe/policy.py` | PCCP signed envelope: `max_views`, `expires_at`, `recipient`, destruction mode |
| 9 | `lethe/erasure.py` | Self-wiping key slot: buffer zeroed, slot file wiped + unlinked (best-effort, PC model) |

## Threat model (v1 historical: what is blocked, what is declared out of scope)

```mermaid
flowchart TB
    ADV[Adversary] --> W[wiretap] & RP[replay] & TM[tamper] & FG[forge ring] & CL[clone ring] & PE[edit policy] & VL[exceed views]
    W --> B1[blocked: GCM noise only]
    RP --> B2[blocked: nonce remembered]
    TM --> B3[blocked: tag rejects file]
    FG --> B4[blocked: issuer seal invalid]
    CL --> B5[blocked: challenge unanswerable]
    PE --> B6[blocked: envelope seal breaks]
    VL --> B7[blocked: key deleted]
    ADV -.->|out of scope, stated openly| OOS[device malware · coercion without duress PIN · side channels · quantum]
```

The v1 scripted battery in `lethe_attacks.py` reports 15 blocked, 0 breaches. Honest limitations documented alongside, per the security model: device compromise, physical coercion, side channels, and quantum adversaries are outside the stated threat model. Deterministic scripted batteries are not proofs.

## Grounding: the base paper, reproduced

`basepaper/` is a faithful implementation of **An Offline Direct Authentication Scheme for the Internet of Medical Things Based on Elliptic Curve Cryptography** (Maarouf, Sakr, Elmougy — IEEE Access, Vol. 12, 2024, DOI 10.1109/ACCESS.2024.3458424): brainpoolP256r1 arithmetic from scratch, the 5-step login with ECCDHP session-key agreement, single-use sessions, and strict frame validation — 14/14 attacks rejected (10 from the paper plus step-5 replay, truncated frames, unprovisioned login, and off-curve registration).

```powershell
python product.py    # 6-scene base-paper demo
python demo.py       # install → register → mutual auth → session key
python attacks.py    # paper attack battery
python self_test.py  # group laws, ECCDHP, forward secrecy
```

## Historical v1 status (superseded by Android v2)

- [x] Base paper: 5-step mutual auth, ECCDHP key agreement, single-use sessions, 14/14 attacks rejected
- [x] LETHE v1 phases 1–9 running on PC (historical reference): `lethe_self_test.py` 15/15 passed after the issuer fixture fix (non-production `lethe/issuer.key` fixture committed) and 15/15 attacks blocked (incl. malformed/truncated tap); see Android `docs/TESTING.md`
- [ ] NFC rings to procure; ACR122U reader deliberately skipped (phone provisioning, never in ceremony): `NfcField` is the seam the real tap drops into
- [x] **Android v2 implements** Wi-Fi Direct socket, Android shell, TERA counter record, CoRDe duress PIN + decoy, and a Tamarin **draft** model (not machine-checked; not run); **physical hardware validation remains pending** and no formal verification exists.

## The one honest paragraph

The cryptography is real — ed25519, X25519, HKDF-SHA256, AES-256-GCM, challenge-response, signed policy, key deletion. A genuine file is encrypted, transferred, opened once, then the per-package wrapping key is deleted so the ciphertext is unreadable in the cooperating runtime. Simulated in v1: the 10 cm NFC radio hop (a signed file stands in for the NDEF read) and the Wi-Fi Direct socket (a local handoff under the identical key). The mathematics cannot tell which radio carried its inputs — bytes are bytes. In Android v2 the wire cryptography and byte formats are real and byte-consistent, the two-phone flow is implemented, and several headline mechanism claims (forward-secure key evolution, measured admission security, clone-proof attestation, undetectable coercion resistance, issuer trust anchor, cryptographic time-lock, plaintext erasure) are **not** true — see `android/docs/AUDIT_SUMMARY_V2.md`.
