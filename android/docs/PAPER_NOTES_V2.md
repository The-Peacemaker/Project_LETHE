> **Final remediation update (2027-01-02):** the remaining SRS/SDD/Report gaps were implemented in code where technically real after the audit/claims rewrite: v3 FSKE ratchet schedule (`fske_ratchet_v3`, v2 wire/vectors preserved), replay-cache freshness/fail-closed hardening, AOTBC hard gates plus signed weak-tap extra verification round bound into v3 keys, per-tap signed TERA binding with pinned/monotonic peer counters, signed issuer revocation list Kotlin core + Android store/import + offline `revoke`/`recover` CLI, CoRDe reserved-package validation and auto-open after confirmed key destruction, release issuer trust-anchor split (`8fe343fc...9f44`, no release private seed stored), release TEE/StrongBox Ed25519 policy + app-level biometric/device-credential signing gate, `FLAG_SECURE`, and eager plaintext-cache clearing. Final evidence: **146/146 JVM, 63/63 API-34 emulator instrumentation, lint 0 errors, Python v2 33/33, v3 10/10, revocation 130/130**; debug/release APK hashes in [TESTING.md](TESTING.md), authoritative status and remaining limits in [STATUS.md](STATUS.md). Where this document still describes pre-remediation gaps (e.g. no v3 ratchet, no FLAG_SECURE, release pins test issuer key, no recovery flow, decoy not auto-opened), **STATUS.md supersedes it**.

# LETHE v2 — Engineering/Systematisation Report Notes (not a security-research paper claim)

> **Audit-corrected framing (2027-01-01):** these notes were previously written
> as a conference-paper draft claiming "six new mechanisms", a "game-based
> and symbolic threat model", an independent review and evaluation. The
> adversarial novelty audit ([AUDIT_PATENT_NOVELTY.md](AUDIT_PATENT_NOVELTY.md),
> summary in [AUDIT_SUMMARY_V2.md](AUDIT_SUMMARY_V2.md)) found **low novel
> delta, standard composition of known art, no formal proofs/games, no
> hardware evaluation, no baselines, no user study and no performance
> results**. This document is now framed honestly as an **engineering /
> systematisation / experience report** at best. It is not a defensible
> top-tier security research paper as previously framed. Required work before
> any research-paper claim is listed in §10.

Claims are split into **Implemented/Checked** (JVM + instrumentation on an API
34 emulator + Python vectors, baseline counts; final synced counts in
`TESTING.md`/`STATUS.md`), **Statically/empirically evaluated**, **Specified**,
and **Not yet verified** (see `SECURITY_V2.md`). **Formally verified: none** —
the Tamarin model is a draft and has not been machine-checked; no game-based
definition or proof exists. Do not move an item up a level without the
evidence named in `EVALUATION_PLAN_V2.md`.

## 1. One-paragraph positioning (engineering report)

LETHE is an offline-first, tap-mediated ephemeral file-transfer prototype in
which a physical NFC tag ("ring") binds a device identity, two signed taps
establish an ephemeral session, and a policy-bound encrypted flight is
released under a view-limited vault. The v1 prototype and its Android port
established feasibility and exposed a punch list (transcript domain
separation, unkeyed manifest, empty AAD, random nonces, per-chunk key
separation, lazy erasure timing, app-layer policy binding, caller-supplied
admission scores, no attestation/coercion mechanisms). v2 is a protocol
revision that addresses those implementation gaps in a wired, hardware-only
Android flow using **standard, known cryptographic and mobile building blocks
in a specific composition**. It does **not** introduce new cryptography or
new mechanisms: AOTBC is a sender-reported heuristic, TERA is a device-signed
counter with local rollback evidence, CoRDe is a procedural duress-PIN decoy
branch, the key schedule is per-chunk HKDF (not forward-secret), the issuer
split uses a public test key, and erasure is Keystore wrapping-key deletion
(crypto-erase style). The defensible contribution is a concrete protocol
artifact, byte-compatible Kotlin/Python implementations, deterministic test
vectors, an implementation-level threat model/claim ledger, and an honest
list of limitations—not formal security, hardware validation, or novelty.

## 2. Contributions (honest engineering framing)

### C1 — Concrete protocol and implementation artifact

**Nine phases** (normative in `docs/PROTOCOL_V2.md`; code in
`app/src/main/java/com/projectlethe/app/core/v2/`, data/link/UI layers wired):

1. **Identity and ring** (§1): Ed25519 device key, 16-byte owner id, 16-byte
   recovery hash, 128-byte ring with issuer signature; factory issuer split
   implemented in build config/UI (`tools/issuer_cli.py`; debug factory seed
   only, release verifier-only with no seed in APK).
2. **Tap1 bootstrap** (§2): sender generates ephemeral X25519, 16-byte nonce,
   32-byte challenge, 16-byte session id and signs `canonV2(tap1)` with a
   domain tag and length-prefixed fields (`TapV2.kt`).
3. **Audit and admission** (§2.2): issuer seal → device signature → freshness
   (±60 s) → 128-entry replay FIFO → addressing/sender labels → AOTBC gate →
   remember nonce (`HandshakeV2.audit`); sender-reported AOTBC heuristic
   formula (`V2.aotbcScore`) with mandatory `meta.aotbc`, component
   consistency, `trust_score` finite in `[0,1]` matching recomputed score,
   fail-closed 0.7 (heuristic only; spoofable; not a security control).
4. **Challenge response (Tap2)** (§2.1): receiver signs
   `LETHE-RESPONSE-v2 ‖ tap1Hash32 ‖ challenge ‖ receiver_id ‖ receiver_ring
   ‖ session`; Tap2 carries the response inside its own signed transcript
   (`TapCodecV2.canonicalResponse`, `verifyResponse`).
5. **Key schedule** (§3): X25519 shared (zero checks) → HKDF-SHA256
   master/manifest/receipt with session salt and distinct domains; per-chunk
   HKDF subkey with `BE32(index) ‖ BE32(totalChunks)` (`KeysV2.kt`; **not
   forward-secret**; master retained wrapped in KeySlot until erasure).
6. **Sealed flight** (§4): AES-256-GCM per 64 KiB chunk, deterministic nonce
   `session[0..3] ‖ BE32(i) ‖ BE32(0)`, 164-byte AAD binding session, both
   public keys, policy digest, filename hash, index and total; frame
   `0x02 ‖ nonce ‖ BE32(len) ‖ sealed`; manifest MAC and receipt MAC
   (`TransferV2.kt`).
7. **PCCP envelope** (§5): signed canonical policy set (multi-policy, time
   lock `not_before`, expiry `expires_at`, recipient pub/label binding,
   destruction mode) with `policyDigest` recomputed in every `enforcePolicy`
   overload and bound into every frame AAD; `enforcePolicy` order
   (`PolicyV2.kt`).
8. **Link transport and staging** (§8): framed TCP; signed taps/envelope;
   `verifyStaged` streaming discard-sink tag verification before receipt ACK;
   atomic temp→rename open (`TransferV2.openFile`, `RealSessionV2`).
9. **View and erasure** (§7–§8): Keystore-wrapped KeySlot, policy-gated view,
   eager slot destruction on final view (key destruction only; decrypted
   viewer cache copy remains until cleared), device-signed TERA counter,
   procedural CoRDe duress/decoy branch with single designated decoy and
   real-key destruction — wired into the v2 UI (`VaultStoreV2`, `NfcScreen`,
   `VaultScreen`, `SettingsScreen`, `LetheViewModel`).

**Design elements (NOT "six novel mechanisms"; audit-corrected):**

| Element | Honest one-line definition (limits) | Code | Status |
|---|---|---|---|
| **AOTBC** (sender-reported admission heuristic) | Mandatory signed `meta.aotbc`; receiver recomputes `0.20*s_dur + 0.20*s_mot + 0.20*s_ret + 0.40*s_att` and checks `trust_score` match and score ≥ 0.70; excluded from KDF. **Limits:** sender-reported/signed by the admitted party; receiver only checks consistency; spoofable by a key-owning peer; arbitrary uncalibrated weights; one bad component can pass; `attestation` not bound to TERA in core; core default passing `DEFAULT_AOTBC` (remediation tracked). Not a relay/distance or physical-tap security control. | `V2.aotbcScore`, `AotbcInput`, `HandshakeV2.audit`, `AotbcCollector` | Implemented/Checked on JVM + emulator; physical tap pending; **heuristic only** |
| **PCCP** (signed policy metadata + AAD binding) | Signed canonical multi-policy/expiry/not-before/recipient envelope whose digest is recomputed and bound into every chunk AAD and session id bound to the handshake. **Limits:** standard signed metadata + AAD composition, not novel; `not_before` is an app-enforced view gate (not cryptographic time-lock); `"*"` + label is label-only; multi-policy extra recipients core/vault tests only; two-phone UI binds primary to peer key. | `PolicyV2.kt`, `PccpV2` | Implemented/Checked (JVM + emulator) |
| **Per-chunk HKDF subkeys** (wire domain `LETHE:v2:FSKE`; formerly misnamed "Forward-Secure Key Evolution") | `chunkKey_i = HKDF(masterKey, sessionId, "LETHE:v2:FSKE" ‖ i ‖ total)`; deterministic nonce `sessionId[0..3] ‖ i ‖ 0`; 164-byte AAD. **Limits:** **not forward-secret** — no ratchet; `masterKey` retained in memory during flight and wrapped in receiver KeySlot until erasure; compromise of masterKey/KeySlot+wrapping key decrypts all chunks. Standard chunked-AEAD key derivation (Tink/age/TLS-like). | `KeysV2.chunkKey`, `TransferV2` | Implemented/Checked; true ratchet/forward secrecy is future work |
| **TERA** (device-signed ring-counter record) | Second 105-byte NDEF record carrying a device-signed counter bound to ring hash; owner self-attest requires equality and increments; peer pin rejects lower counter. **Limits:** not clone-proof (TOFU first contact; equal counters accepted; simultaneous clone at current counter passes); device-self-signed not issuer-signed; rewritable tag; plain SharedPreferences; identity reset clears counters; hardware untested. | `TeraV2.kt`, `NfcRing.kt`, `TeraStore.kt`, `NfcScreen.kt` | Implemented/Checked (JVM + emulator store); physical NTAG215 pending |
| **CoRDe** (procedural duress PIN + single designated decoy) | PBKDF2-HMAC-SHA256 real/duress verifiers (120k default); constant-work classification; DURESS destroys every other package KeySlot (+ orphan `.slot` sweep, confirmed) and filters UI to only the designated decoy (does not auto-open); corrupt state fails closed; disable requires real PIN (R1). **Limits:** procedural, not undetectable; real PIN coercion defeats it; static copy/logs/Dev/Settings leaks at audit; Home leaked packages while locked; PIN min/throttle weak at audit; no coercion study; duress deletion non-atomic. | `CoRDe.kt`, `CoRDeStore.kt`, `VaultStoreV2.markDecoy/destroyAllExceptDecoy`, UI | Implemented/Checked (JVM + emulator incl. corrupt fail-closed, single decoy, duress retry); physical phone/coercion study pending |
| **Debug-factory / release-verifier build split** | Offline CLI models issuer provisioning; verifier builds pin a 32-byte public key; debug factory seed is public test material and absent from the release APK. **Limits:** the pinned issuer public key derives from the public test seed, so anyone can mint POC rings the release verifier accepts — **not a trust anchor**; release assets carry public v1/v2 vector test seeds; no HSM/offline custody/production key rotation; standard build/PKI practice, not invention. | `tools/issuer_cli.py`, `PocIssuer`, `IssuerV2`, `BuildConfig`, `DeviceScreen` | Implemented/Checked (build config + DEX inspection); production custody future work |

**v2 hardening (implementation delta vs v1):** domain-separated `canonV2`
with length prefixes; full-transcript response; session id in tap meta and
envelope; 164-byte AAD; HMAC manifest and receipt; deterministic nonces;
per-chunk HKDF subkeys; strict JSON decoding and canonical JSON parity with
CPython; atomic file open with temp cleanup; streaming `verifyStaged` discard
sink; version/frame version `0x02`; explicit failure of v1/v2 signature
interchange; pre-accept GCM verification before receipt ACK. All of these are
engineering hardening of known techniques.

### C2 — Threat-model notes, claim ledger and internal review (not formal security)

- Informal symbolic/procedural property definitions P1–P8
  (`THREAT_MODEL_V2.md`): mutual authentication/agreement, key secrecy,
  AEAD/stream integrity, policy authorization, replay/freshness, erasure
  state, TERA monotonicity, CoRDe duress behaviour. **There is no game-based
  definition, no reduction and no proof**; the Tamarin file is an unrun draft.
- Explicit attacker model / out-of-scope list (device compromise, malicious
  endpoint, relay, side channels, flash sanitisation, quantum, production
  custody, coercion forcing real PIN).
- **Internal AI-assisted review**, not independent: `REVIEW_V2_FINAL.md` and
  its historical/fix sections were written by delegated agents using the same
  provider/model family as the implementation (`tokenharbor/deepseek-v4.1-flash-1214`).
  It records real findings/fixes (single-decoy invariant, time-lock delivery,
  corrupt-state fail-closed, mandatory `meta.aotbc`, R1 real-PIN gate, etc.)
  and is historical/partially stale; its audit superseding section in
  `AUDIT_SUMMARY_V2.md` states **PASS WITH FIXES after remediation, with
  accepted limitations**. The adversarial audit found remaining overclaims and
  bugs (Home locked package leak, static copy/logs/gating, AOTBC heuristic,
  TERA TOFU/equal counters, issuer public seed, plaintext cache,
  orphan-sweep test gap, review provenance). Present findings/fixes as
  implementation engineering, not protocol security.
- Mapping of the 32 scripted attacks and 26 invariants to mechanisms and
  properties; honest list of what the battery does not cover. The battery does
  not validate the overclaimed properties (AOTBC spoofing/formula weakness,
  TERA first-contact/equal-counter acceptance, CoRDe UI privacy, plaintext
  cache, time-lock decrypt with master key).

### C3 — Implementation and engineering evidence (no empirical security evaluation)

- Android/Kotlin v2 core (`core/v2/`: 8 files), data layer (`PocIssuer`,
  `RingStore`, `NfcRing`, `TeraStore`, `AotbcCollector`, `CoRDeStore`,
  `VaultStoreV2`), link (`RealSessionV2`), and wired v2 UI
  (`HomeScreen`, `TransferScreen`, `NfcScreen`, `DeviceScreen`,
  `VaultScreen`, `SettingsScreen`, `DevScreen`, `LetheViewModel`,
  `AppContainer`). `CeremonyScreen.kt` and `domain/CeremonyRunner.kt` were
  deleted; no single-phone simulation and no peer ring-paste fallback in the
  product UI (own-ring image import remains); v1 wire-protocol code
  (`Tap`/`Handshake`/`Keys`/`Transfer`/`Policy`, `RealSession.kt`,
  `VaultStore.kt`) remains for legacy tests/reference; shared primitives
  (`Crypto`, `Ring`, `KeySlot`, `LetheException`, helpers) are on the v2 path;
  `core/v2` is pure JVM logic except `IssuerV2` BuildConfig wiring.
- JVM test suite (baseline before audit remediation; final synced counts in
  `TESTING.md`/`STATUS.md`): **85/85** (`V2ProtocolTest` 58 = 26 invariants +
  32 attacks; `V2SelfTestTest` 3 methods → 22/22 invariants, 30/30 attacks,
  14/14 vector checks; `RealSessionV2Test` 10; `DataV2Test` 7; v1 legacy
  `CoreProtocolTest` 4 + `RealSessionTest` 3). Note: the old lower-bound count
  assertions were corrected/tracked in TESTING.
- Emulator instrumentation (baseline): **39/39** on API 34
  (`smarterphone-test(AVD) - 14`; recorded before the UI-only post-review R1
  change; no UI/NFC/Wi-Fi Direct tests; orphan-slot sweep was implemented but
  not covered by a test at audit — see TESTING/STATUS): Keystore
  identity/wrapping 4, v1 vault 11, v1 loopback 1, v2 data 7 (incl. CoRDe
  corrupt-state fail-closed), v2 vault 15 (incl. single-decoy invariant,
  failed-duress retry, time-lock denial without slot consumption,
  erasure/expiry/tamper), v2 two-phone loopback over real sockets 1.
- Pure-Python reference (`tools/reference_v2.py`), harness
  (`tools/check_v2_reference.py`, 33/33; output now archived at
  `docs/test-results/v2-python-output.txt`), deterministic vector generator
  (`tools/generate_v2_vectors.py`) producing `lethe_v2_vectors.json`
  (816,305 B, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`;
  11 groups: schema, test_issuer, rings, identities, aotbc, taps, session,
  flight, pccp, tera, corde; 14 Kotlin vector checks) with byte-identical
  copies under `tools/vectors/`, `app/src/main/assets/` and
  `app/src/test/resources/`. The Python harness is partly self-referential
  (regenerates with the same reference); the Kotlin vector checks provide
  independent byte anchors.
- Cross-language conformance: Kotlin and Python produce byte-identical
  canonical JSON, tap transcripts, responses, keys, frames, envelope,
  manifest/receipt MACs, TERA record and CoRDe verifier fixtures. The vector
  fixture issuer is separate from the debug factory issuer and is not pinned
  by the verifier; release assets also contain the legacy v1 fixture seeds.
- Build artifacts (baseline 2027-01-01; final hashes after remediation in
  STATUS/TESTING): debug APK 21,045,844 B SHA-256
  `228C47027C9A1A5A8AFA81FD4B7833458E684464ED6897AADB2A177CD581BAA2`
  (factory build, contains documented test seed); release APK 14,864,387 B
  SHA-256 `A56C31BF6ED88A7775406D082A90EC3C05BF5F98A2A3C33E4CE39B7DC2D4356C`
  (verifier-only, no factory seed bytes/hex in DEX, hides v1 legacy suites
  requiring factory provisioning, still contains public vector seeds; still
  debug-signed POC). Lint: 0 errors, 13 warnings.
- **No empirical security or performance evaluation exists.** Physical
  two-phone NFC/TERA/AOTBC/Wi-Fi Direct evaluation is **pending** (the two
  test phones + two NTAG215 rings); emulator evidence covers Keystore,
  vault/CoRDe and loopback TCP only. No AOTBC calibration, no hardware
  measurements, no baselines, no user study.

### C4 — Reproducibility

- Deterministic, public test fixtures (no production secret key material);
  vectors regenerable by one command; three copies checked by the harness.
- JVM tests, Python harness and instrumentation results are archived under
  `docs/test-results/` (plus `v2-python-output.txt` added after audit); CI
  workflow `.github/workflows/ci.yml` runs Python reference + vector
  determinism and Android JVM tests + debug/release APK builds.
- Offline benchmark harness spec and raw-data schema in
  `EVALUATION_PLAN_V2.md`; two-phone measurement protocol for the two test
  devices and NTAG215 rings. **No measurements collected yet.**
- Tamarin draft model at `verification/tamarin/lethe_v2.spthy` with
  `run.sh`/`Makefile`/`README.md`; **DRAFT — NOT MACHINE-CHECKED**
  (tamarin-prover unavailable; no lemma proved, no `output.txt`). No formal
  verification claim.

## 3. Comparison table

### 3.1 v1 vs v2

| Aspect | v1 (legacy code/tests only) | v2 (product flow) |
|---|---|---|
| Tap canonical bytes | concatenation, no domain tag | `LETHE-TAP-v2 ‖ 0x00 ‖ LP(tag) ‖ LP(sender_id) ‖ ring ‖ eph ‖ nonce ‖ challenge ‖ LP(meta) ‖ response` |
| Challenge response | signs raw challenge | signs Tap1 hash + challenge + receiver id + ring + session, domain `LETHE-RESPONSE-v2` |
| Session binding | app-private `meta.json` pin; no session in envelope | session id signed in tap meta, PCCP and enforced in AAD/envelope |
| Frame AAD | empty | 164 bytes: session, both pubs, policy digest, filename hash, index, total |
| Nonce | random 96-bit per frame | deterministic `session[0..3] ‖ BE32(i) ‖ BE32(0)` |
| Chunk keys | single session key | per-chunk HKDF subkey (`index`, `total`; not forward-secret; masterKey retained wrapped in KeySlot) |
| Manifest | unkeyed SHA-256 (signed by envelope at app layer) | HMAC-SHA256 with `manifestKey`, verified before release |
| Receipt | unauthenticated ACK (v0.2 review) | HMAC-SHA256 with `receiptKey`, constant-time verify |
| Open/cleanup | temp→verify→rename (late hardening) | temp sibling + atomic move + streaming discard-sink `verifyStaged`, temp deleted on failure |
| Admission | caller-supplied score ≥ 0.7 | sender-reported `meta.aotbc` heuristic; formula recomputed from signed components, consistency ±0.0005, `trust_score` ∈ [0,1], fail-closed; still excluded from KDF; **spoofable, arbitrary weights, not a security control** |
| Attestation / duress | roadmap | TERA signed counter record + plain prefs + procedural CoRDe PIN/duress/decoy wired in UI; physical NTAG215 run pending; **not clone-proof, not undetectable** |
| Issuer | embedded `PocIssuer` demo keypair | `PocIssuer`/`IssuerV2` pinned pub; debug factory seed only (public test material), release verifier-only with no factory seed in APK but public v1/v2 vector fixtures in assets; pinned pub is public test key (**not a trust anchor**); `issuer_cli.py` offline workflow; standard build practice |
| Evidence | 15 invariants + 15 attacks + 8 vector groups | baseline 26 invariants + 32 attacks + 11 vector groups (14 checks) + 33 Python checks + 85 JVM + 39 emulator instrumentation; Tamarin draft only (not checked). Final counts in TESTING/STATUS |
| Formal verification | none | none (Tamarin draft not machine-checked) |

### 3.2 Related work (characterisations to verify against the cited papers before submission)

Bibliographic details and precise claims must be checked against the
papers themselves; the table records only the contrast the paper can safely
draw.

| Work / system | Mechanism | Contrast with LETHE v2 |
|---|---|---|
| Maarouf 2024 (LETHE precursor) | Offline tap-mediated transfer, ring identity, PCCP, lazy KeySlot, AOTBC placeholder | v2 is engineering hardening: domain-separated transcripts, full-transcript response, per-chunk HKDF, AAD, keyed manifest, TERA counter, CoRDe, build split; v2 keeps the nine-phase skeleton; no new mechanism |
| Darwish 2026 | (verify exact scope in bibliography) proximity/transfer security proposal | LETHE v2's delta is the concrete binding of policy digest and session into AEAD AAD plus tag-counter attestation; avoid claiming superiority without shared metrics |
| Ember 2026 | (verify exact scope) ephemeral/offline sharing design | LETHE v2 differs in hardware-rooted ring identity via NTAG215 and crypto-erase vault semantics; compare assumptions, not just features |
| AirDrop / Quick Share | Proximity-based transfer with device authentication and link encryption | LETHE targets offline, no-account, no-cloud, crypto-erase and policy-bound sharing; v2 is not a proximity-distance proof and does not claim relay resistance |
| Signal (sealed sender / disappearing messages) | End-to-end messaging, authenticated key exchange, deletion semantics | LETHE is file-centric, tap-bootstrapped and hardware-pinned; CoRDe/TERA have no direct Signal analogue; Signal's deletion is client-side, like LETHE's plaintext caveat |

## 4. Abstract-safe paragraph (draft, engineering/systematisation framing)

> We present LETHE v2, an engineering revision of an offline, tap-mediated
> file-transfer prototype that binds a device identity to a public NFC ring,
> establishes an ephemeral session through two signed taps, and releases
> policy-bound encrypted files under a view-limited vault. v2 hardens the v1
> implementation using standard primitives and building blocks:
> domain-separated signed transcripts, full-transcript challenge response,
> session- and policy-bound AES-256-GCM chunk encryption with per-chunk
> HKDF-derived subkeys and deterministic nonces, authenticated manifest and
> receipt MACs, a signed multi-policy envelope with view/expiry/not-before
> predicates, a device-signed ring-counter record with local rollback checks,
> a procedural duress-PIN decoy branch, and a debug-factory/release-verifier
> build split. We describe the Android implementation and a byte-compatible
> Python reference with deterministic test vectors, report the engineering
> evidence (baseline counts and final synced counts in TESTING/STATUS), and
> document the limits: AOTBC is a **sender-reported admission heuristic** and
> not a relay/distance proof; TERA is a signed counter with a clone window
> and TOFU first contact; CoRDe is procedural and does not resist real-PIN
> coercion; erasure is deletion of a per-package Android Keystore wrapping
> key (with a viewer plaintext cache left until cleared), not physical
> sanitisation; the pinned issuer key derives from a public test seed and is
> not a trust anchor; physical NFC/TERA/AOTBC/Wi-Fi Direct validation is
> pending; and no formal verification is claimed (the Tamarin model is an
> unverified draft). The contribution is an engineering/systematisation
> artifact, an explicit claim ledger and limitations, and a reproducible
> evaluation plan—**not new cryptographic primitives, formal proofs, or
> validated empirical results**.

Avoid in the abstract: "novel mechanisms", "secure", "unhackable",
"post-quantum", "hardware-backed", "formally verified", "game-based",
"independent review", "NIST-compliant", "relay-resistant", "prevents
cloning", "coercion-proof", "forward-secret". Use "rejects the scripted
attacks", "detects lower counters at the next contact after first contact",
"is intended to", "within the stated threat model".

## 5. Limitations paragraph (draft, must accompany results)

> LETHE v2 is a research prototype. Its guarantees assume an uncompromised
> device and a cooperating receiver runtime; malware with app-process
> access, a malicious receiver that bypasses the policy gate, physical relay,
> side channels, flash-level recovery and quantum adversaries are out of
> scope. AOTBC inputs are measured and signed by the sender, so the score is
> a self-reported admission heuristic (spoofable by a key-owning peer,
> arbitrary uncalibrated weights) rather than a relay or distance-bounding
> defence. TERA is a device-signed counter in a rewritable tag with local
> rollback evidence only: first contact is TOFU, equal counters are accepted,
> and a simultaneous clone at the current counter passes; it does not replace
> the device private key. CoRDe is procedural: revealing the real PIN yields
> the real vault, the decoy must be plausible to a coercer, static copy/logs
> can reveal the feature, and the UI is a research prototype; corrupt CoRDe
> state fails closed. The pinned issuer public key derives from a public
> documented test seed and is not a trust anchor; anyone can mint POC rings.
> All cryptography is classical (Ed25519, X25519, HKDF-SHA256, HMAC-SHA256,
> AES-256-GCM); the key schedule is per-chunk HKDF and **not forward-secret**
> (master key retained wrapped in the KeySlot); memory zeroisation is
> best-effort; erasure is crypto-erase style (wrapping-key deletion, not
> plaintext erasure: the viewer cache copy remains until cleared), not
> physical NAND sanitisation, and no NIST SP 800-88 or TEE/StrongBox claim is
> made. The v2 protocol is implemented and tested in the Android flow
> (baseline 85 JVM, 39 emulator instrumentation, 33 Python, 14 vector checks;
> final counts synced in TESTING/STATUS), but physical NFC
> NTAG215/TERA/AOTBC/Wi-Fi Direct validation on two phones is still pending
> and no performance/hardware measurements or baselines have been collected.
> The Tamarin model is an unverified draft; no formal verification has been
> performed.

## 6. Suggested report structure (engineering/systematisation report)

1. Introduction: problem, scope, honest contributions C1–C4 (engineering
   artifact, not new mechanisms).
2. Background: NFC/NTAG215, Android Keystore, LETHE v1 phases, v1 gaps.
3. Threat-model notes: assets, attacker, informal P1–P8, out-of-scope.
4. LETHE v2 design: nine phases with figures; design elements and formats.
5. Analysis status: informal obligations only — **no proofs/games/reductions**;
   the Tamarin draft is unrun; list audit findings and implementation fixes.
6. Implementation: Kotlin core + wired Android flow, Python reference,
   vectors, platform notes, debug-factory/release-verifier split limits.
7. Engineering evidence: correctness battery, cross-language conformance,
   emulator instrumentation; explicitly state hardware/performance/baseline/
   user-study results are **not collected** (pending plan only); limitations.
8. Related work and prior-art comparison table (verify citations).
9. Conclusion and future work (hardware validation, performance/baselines,
   formal model/proofs, AOTBC calibration/redesign, real ratchet, production
   issuer custody, CoRDe user study).

**Figures:** (F1) nine-phase sequence with tap1/tap2 and link messages;
(F2) key schedule tree with domain strings and FSKE; (F3) frame layout and
164-byte AAD; (F4) PCCP envelope/policy-set signing and enforcement order;
(F5) TERA record layout and counter state machine; (F6) CoRDe branch state
diagram; (F7) threat-boundary diagram (device, NFC, untrusted link, factory).

**Tables:** (T1) v1 punch list → v2 mechanism → status; (T2) properties
P1–P8 → mechanism → evidence; (T3) attack battery mapping (condensed);
(T4) v1 vs v2 comparison; (T5) related work; (T6) two-phone latency/
throughput results; (T7) claim ledger.

**Artifacts to publish:** `PROTOCOL_V2.md`, `core/v2/*.kt`, data/link/UI
sources, `reference_v2.py`, `generate_v2_vectors.py`,
`check_v2_reference.py`, `lethe_v2_vectors.json`, `V2ProtocolTest.kt`,
`issuer_cli.py`, the Tamarin draft (clearly marked unverified), raw
benchmark CSVs/JSON and archived test XML/logs.

## 7. Benchmark methodology

**What to measure (JVM/hardware).**

| Metric | Definition | How |
|---|---|---|
| Tap sign/verify latency | ms per `TapCodecV2.signMessage` / `audit` | `System.nanoTime()` around calls, warmup 2 000 iterations, report median/p95 over ≥ 10 000 iterations (JVM) |
| Handshake latency | ms `bootstrapTap` + `receiveTap` + `completeHandshake` in-memory | same harness; includes X25519 + 3 HKDF + 2 Ed25519 sign + 2 verify |
| Seal/open throughput | MB/s for `sealBytes`/`openBytes` and `sealFile`/`openFile` | file sizes 0 B, 1 B, 65 536 B, 65 537 B, 1 MiB, 10 MiB, 100 MiB; ≥ 10 repetitions, discard first 2; report median and IQR |
| Per-chunk cost | time per 64 KiB frame including HKDF + GCM + AAD | derived from throughput and chunk count; verify with instrumented loop |
| Peak memory | heap delta around `sealBytes`/`openBytes` for 100 MiB | `Runtime.totalMemory − freeMemory` after GC, or Android Studio profiler on device; note `openBytes` holds plaintext |
| Staging cost | `verifyStaged` ms/MB (streaming file path) | separate from `openFile` |
| Envelope/policy | `PccpV2.seal`, `fromJson`, `verifySignature`, `enforcePolicy` µs | 10 000 iterations |
| TERA | `createRecord` sign + `parseAndVerify` verify µs; NFC read/write wall time on hardware | JVM for crypto; phone stopwatch/logcat for NFC |
| CoRDe | `createVerifier` and `classify` ms at 120 000 iterations | JVM and phone; also sweep iterations 10k/60k/120k/200k |
| Erasure checks | observed: final view destroys slot; second access denied; Keystore alias absent; duress destroys all real slots except single decoy and shows only decoy | emulator instrumentation (already 39/39) and phone run; record pass/fail and timestamps |
| Two-phone E2E | tap→handshake→seal→send→stage→accept→view→destroy wall time, per file size | stopwatch/logcat timestamps with `SystemClock.elapsedRealtimeNanos()`; at least 30 runs per size |

**Protocol.** Warm up; pin CPU governor if possible (record it); record
device model, Android API, SoC, RAM, app build hash, Keystore security level
reported (`KeyInfo`), file size, chunk count, run index, timestamp, cold/warm
state. Report medians with min/max and IQR; do not report single runs.
Separate **core/JVM** numbers from **phone** numbers and **emulator** numbers.
Battery/thermal: keep screen on, note charging state, discard runs with
thermal throttling or record temperature.

**Statistical honesty.** Latency/throughput are descriptive; no significance
test is needed for deterministic primitives, but report distribution and
sample size. Attack battery results are deterministic pass/fail, not
statistics. Two-phone timings include radio/NFC variability; report range.

## 8. Tonight: two phones + NTAG215 rings (measurement plan)

**Setup.** Two physical Android phones (the two test devices), two NTAG215 tags
(or more for clone/rollback tests), debug build (factory-enabled; or release
with imported factory-provisioned rings), USB logging enabled, fixed labels
(`alpha`/`bravo`), both phones' clocks synced to network time and recorded
(offset in ms). Do **not** use real secrets; use generated test files. Record
every run in the CSV/JSON schema in `EVALUATION_PLAN_V2.md` §7.

**Sequence (≈ 60–90 min).**

1. **Provisioning / ring write.** Provision ring records and TERA counter=0
   onto tags (Device → Write ring + TERA to NFC tag); record NFC write time
   and read-back success; note tag UID (public) and whether read-back matched.
   Repeat 5× per tag.
2. **NFC pin read.** Each phone reads the other's ring + TERA over NFC
   (Transfer → Read the other phone's ring); record read latency, AOTBC inputs
   (tap_ms/motion_var/retries/attestation), success/failure, placement notes.
3. **Handshake.** Tap1/Tap2 over the link; record tap sign/audit time,
   handshake total, and verify both sides derive identical session id/keys
   (compare a hash of `sessionId` only — never log keys).
4. **Flight.** For sizes 0 B, 1 B, 64 KiB, 64 KiB+1, 1 MiB, 10 MiB (and
   100 MiB if time/battery allow): seal on sender, send, stage, accept,
   open; record seal ms, send ms, stage ms, open ms, total, chunk count,
   ciphertext bytes, throughput; repeat ≥ 10 per size (≥ 30 for 1 MiB/10 MiB
   if time).
5. **View + erasure.** View once with `max_views=1`; record view latency,
   second-access denial text/exception, whether slot/wrapping alias is gone
   (debug log), and whether plaintext cache was cleared. Repeat 5×.
6. **Policy cases.** Time-locked (`not_before` future) — verify receiver
   accepts/stages and view shows "policy not yet valid (time-locked)" before
   the time and succeeds after; expired; wrong recipient; multi-policy
   selection; max_views=2 then 3rd denied; record outcome and time-to-deny.
7. **Attack spot-checks on device.** Tampered frame, reordered frame,
   truncated file, forged manifest MAC, policy edit, wrong session, replay
   tap, stale tap, AOTBC < 0.7, TERA missing/rollback. Record rejection
   message and that no plaintext file was created.
8. **TERA clone/rollback.** Copy tag before attestation, self-attest to
   increment (Device → Attest ring), present old copy to peer pin: expect
   rollback rejection; note the clone window and any NFC read failures.
   Record both counters.
9. **CoRDe.** Set real PIN + duress PIN + single designated decoy; enter
   duress PIN: record real-slot destruction (debug), decoy-only UI, absence of
   real plaintext, neutral notices; then enter real PIN on a fresh package and
   record normal open; also test corrupt-state fail-closed if feasible.
10. **Crash/retry.** Kill app mid-open or mid-destroy; relaunch; verify no
    partial plaintext accepted and cleanup retry behavior. Record outcome.

**Recording template (CSV columns).** `run_id, date_utc, phone_model,
android_api, soc, app_build, keystore_level, role(sender/receiver), peer_model,
tag_id, tag_type, file_name, file_bytes, chunk_count, phase, start_ms,
end_ms, duration_ms, result(ok/fail/reject), error_code, notes, clock_offset_ms,
nfc_distance_note, thermal_note, battery_pct`. Use `start_ms/end_ms` from
`elapsedRealtimeNanos()/1e6` for durations and wall-clock UTC for ordering;
never log secret keys, PINs or plaintext.

**What to bring back.** Raw CSV per run (or JSON lines), a short README with
phone/build details and photos of the setup (optional), logcat snippets for
failures, and a one-page summary table of medians/ranges. If hardware fails
or a mechanism cannot be exercised (e.g. no NFC), say so explicitly and
record "not tested (hardware unavailable)" rather than a pass.

## 9. What the paper must not claim yet

> Note: the v1 root Python reference fixture was fixed after the audit (`lethe_self_test.py` 15/15); that is historical v1 evidence, not v2 security evidence.

- No "novel mechanisms", "six new mechanisms", "new cryptography", or novel
  primitive claim: standard composition of known art; low novel delta.
- No "formally verified" / "Tamarin-proven" / "game-based proof" until a
  clean archived Tamarin run and formally defined games/proofs exist (the
  current model is an unrun draft; no games/proofs are defined).
- No "measured AOTBC relay resistance" / distance bounding / admission
  security; AOTBC is sender-reported, spoofable, arbitrary weights, and has
  **no empirical calibration**.
- No "two-phone NFC/TERA/AOTBC/Wi-Fi Direct validated" or performance results
  until the physical hardware run and measurements exist; current evidence is
  JVM + emulator (no NFC, no Wi-Fi Direct) + Python vectors. No measurements
  have been collected.
- No claim that CoRDe is undetectable/coercion-proof or that the UI hides all
  indicators; it is procedural with disclosed static-copy/log/Dev limits.
- No "TERA prevents cloning"/"tamper-evident" without definition; TOFU first
  contact, equal counters accepted, clone window, plain prefs.
- No "forward-secret"/"FSKE key evolution"; per-chunk HKDF only, masterKey
  persisted wrapped in KeySlot.
- No "production issuer custody" or issuer trust anchor — the pinned issuer
  public key derives from the public test seed; release assets contain public
  v1/v2 vector test seeds; release is debug-signed.
- No "physically erased" / plaintext erasure / NIST SP 800-88 / TEE /
  StrongBox / post-quantum / unhackable; viewer plaintext cache remains until
  cleared and key destruction is crypto-erase style.
- No "independent review" — internal same-model AI-assisted review.
- No stale counts; the baseline counts were 85/85 JVM, 39/39 instrumentation
  (pre-R1, emulator), 33/33 Python, 22/30/14 self-test suites, 14 vector
  checks, lint 0 errors/13 warnings. **Final post-remediation counts/hashes
  are synced in TESTING/STATUS; use those, not these baselines, in any
  submission.**

## 10. Required work before any research-paper claim

1. **Hardware evaluation:** run the two-phone + NTAG215 protocol in
   `HARDWARE_TEST_GUIDE.md`/`EVALUATION_PLAN_V2.md`; report NFC/TERA/AOTBC/
   Wi-Fi Direct results, failures, raw data and phone/build details.
2. **Empirical AOTBC study and/or redesign:** calibrate weights/threshold;
   either redesign around receiver-side/authenticated proximity evidence (not
   currently implemented) or present it explicitly as telemetry; test
   spoofing resistance claims (currently none).
3. **Comparative baselines and performance measurements:** v1 vs v2 overhead,
   throughput/latency/memory/energy on device, against at least standard
   streaming-AEAD/transfer baselines; no numbers exist yet.
4. **Formal model and proofs:** define game-based (or clearly scoped symbolic)
   properties, complete and run the Tamarin model (or another prover),
   archive version/command/output/per-lemma results, and prove obligations;
   currently no lemma is proved and no games are formally defined.
5. **CoRDe user/coercion study** (and/or usability evaluation), plus fix
   remaining UI/log/static-copy leaks and PIN policy/throttling.
6. **Address the audit's remaining correctness/privacy findings** (see
   `AUDIT_SUMMARY_V2.md` and `STATUS.md`): issuer trust anchor/rotation,
   plaintext cache handling/FLAG_SECURE, TERA storage/tag locking, Home locked
   leak/gating, orphan-sweep tests, exact counts, and release provisioning.
7. **Novelty/prior-art positioning:** honestly compare with Tink/age
   streaming AEAD, JOSE/COSE/JCS, FIDO/TPM counters, duress/decoy vaults,
   Keystore crypto-erase, offline CA pinning and the v1 precursor; if no
   non-obvious technical effect survives, target an engineering/systematisation
   or tool track rather than a top-tier security venue.
