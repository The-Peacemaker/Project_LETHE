# LETHE v2 — Paper Notes, Contributions and Evaluation Narrative

Working notes for the conference paper. Claims are deliberately split into
**Implemented/Checked** (JVM + instrumentation on an API 34 emulator + Python
vectors), **Statically/empirically evaluated**, **Specified**, and
**Not yet verified** (see `SECURITY_V2.md`, preamble). **Formally verified:
none** — the Tamarin model is a draft and has not been machine-checked. Do not
move an item up a level without the evidence named in
`EVALUATION_PLAN_V2.md`.

## 1. One-paragraph positioning

LETHE is an offline-first, tap-mediated ephemeral file-transfer protocol in
which a physical NFC tag ("ring") binds a device identity, two signed taps
establish an ephemeral session, and a policy-bound encrypted flight is
released under a view-limited, crypto-erased vault. The v1 prototype and its
Android port established feasibility and exposed a punch list: missing
transcript domain separation, unkeyed manifest, empty AAD, random nonces, no
per-chunk key schedule, lazy erasure timing, app-layer-only policy binding,
caller-supplied admission scores, and no attestation/coercion mechanisms. v2
is a protocol revision that closes those gaps in a fully wired, hardware-only
Android product flow and adds six named mechanisms, while keeping the v1 wire
formats and vectors intact for reproducibility. The paper's claim is **not**
"new cryptography": it is a systematised construction, an explicit threat
model, a cross-language implementation with emulator instrumentation and an
honest evaluation plan, with formal verification left as a clearly labelled
draft/future step and physical two-phone validation still pending.

## 2. Contributions

### C1 — Construction v2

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
   remember nonce (`HandshakeV2.audit`); measured AOTBC formula
   (`V2.aotbcScore`) with mandatory `meta.aotbc`, component consistency,
   `trust_score` finite in `[0,1]` matching recomputed score, fail-closed 0.7.
4. **Challenge response (Tap2)** (§2.1): receiver signs
   `LETHE-RESPONSE-v2 ‖ tap1Hash32 ‖ challenge ‖ receiver_id ‖ receiver_ring
   ‖ session`; Tap2 carries the response inside its own signed transcript
   (`TapCodecV2.canonicalResponse`, `verifyResponse`).
5. **Key schedule** (§3): X25519 shared (zero checks) → HKDF-SHA256
   master/manifest/receipt with session salt and distinct domains; per-chunk
   FSKE key with `BE32(index) ‖ BE32(totalChunks)` (`KeysV2.kt`).
6. **FSKE flight** (§4): AES-256-GCM per 64 KiB chunk, deterministic nonce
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
   eager slot destruction on final view, TERA attestation, CoRDe duress/decoy
   branch with single designated decoy and real-key destruction — all wired
   into the v2 UI (`VaultStoreV2`, `NfcScreen`, `VaultScreen`,
   `SettingsScreen`, `LetheViewModel`).

**Six mechanisms** (the "what is new in v2" list):

| Mechanism | One-line definition | Code | Status |
|---|---|---|---|
| **AOTBC** (Admission-gated Out-of-band Tap-Bound Check) | Measured admission score from tap duration, motion variance, retries and TERA attestation; recomputed and fail-closed at 0.7; mandatory `meta.aotbc`; excluded from KDF so it cannot split keys | `V2.aotbcScore`, `AotbcInput`, `HandshakeV2.audit`, `AotbcCollector` | Implemented/Checked on JVM + emulator; physical tap pending; inputs sender-reported, admission heuristic only, not a relay/distance proof |
| **PCCP** (Policy-Controlled Ciphertext Package) | Signed multi-policy/time-lock/recipient envelope whose digest is recomputed and bound into every chunk AAD and whose session id is bound to the handshake | `PolicyV2.kt`, `PccpV2` | Implemented/Checked (JVM + emulator); time-lock accepted at receipt and enforced at view; multi-policy additional recipients selected in core/vault tests, two-phone UI binds primary to peer ring key |
| **FSKE** (Forward-Secure Key Evolution / per-chunk key schedule) | Per-chunk HKDF key derived from `masterKey`, session id, index and total; wiped after use; no long-lived subkey | `KeysV2.chunkKey`, `TransferV2.sealFrame` | Implemented/Checked |
| **TERA** (Tamper-Evident Ring Attestation) | Second 105-byte NDEF record carrying a device-signed monotonic counter bound to ring hash; self-attest equality and peer-pin `≥ lastSeen` detect rollback/clone copies | `TeraV2.kt`, `NfcRing.kt`, `TeraStore.kt`, `NfcScreen.kt` | Implemented/Checked (JVM + emulator store); physical NTAG215 two-record read/write pending; clone window disclosed |
| **CoRDe** (Coercion-Resistant Decryption) | Real and duress PIN verifiers (PBKDF2-HMAC-SHA256, 120k default); constant-work classification; DURESS destroys every real KeySlot except the single designated decoy (orphan sweep) and shows only the decoy without revealing real keys; corrupt state fails closed | `CoRDe.kt`, `CoRDeStore.kt`, `VaultStoreV2.markDecoy/destroyAllExceptDecoy`, UI | Implemented/Checked (JVM + emulator instrumentation incl. corrupt fail-closed, single decoy, duress retry); physical phone/coercion study pending; not undetectable if real PIN coerced |
| **External issuer split** | Factory holds issuer private key offline; verifier builds pin only the 32-byte public key; debug factory seed is public test material and absent from release APK | `tools/issuer_cli.py`, `PocIssuer`, `IssuerV2`, `BuildConfig`, `DeviceScreen` | Implemented/Checked (build config + DEX inspection); production custody/HSM future work |

**v2 hardening (delta vs v1):** domain-separated `canonV2` with length
prefixes; full-transcript response; session id in tap meta and envelope;
164-byte AAD; HMAC manifest and receipt; deterministic nonces; per-chunk
FSKE; strict JSON decoding and canonical JSON parity with CPython; atomic
file open with temp cleanup; streaming `verifyStaged` discard sink; version/
frame version `0x02`; explicit failure of v1/v2 signature interchange;
pre-accept GCM verification before receipt ACK.

### C2 — Threat model and audit

- Game-based/symbolic property definitions P1–P8
  (`THREAT_MODEL_V2.md`): mutual authentication/agreement, key secrecy,
  AEAD/stream integrity, policy authorization, replay/freshness, erasure
  state, TERA monotonicity, CoRDe duress behaviour.
- Explicit attacker model (Dolev–Yao + computational assumptions) and an
  explicit out-of-scope list (device compromise, malicious endpoint, relay,
  side channels, flash sanitisation, quantum, production custody).
- Independent security/conformance review (`docs/REVIEW_V2_FINAL.md`: PASS
  WITH FIXES; core conformance verified). Findings were fixed: single-decoy
  invariant and orphan sweep (H1), duress UI/log hiding (H2), time-lock
  delivery (H3), release seed removal (H4), CoRDe corrupt fail-closed (M1),
  lock/duress scrub (M2), mandatory AOTBC (M3), PIN saved-state removal (M4),
  constant-work CoRDe classify (M5), manifest-key schedule enforcement,
  streaming `verifyStaged`, policy-digest recomputation, release verifier
  hiding of factory-only legacy suites. Post-review R1: disabling
  CoRDe/vault lock from Settings requires re-entering the real PIN
  (`LetheViewModel.disableCoRDe`; duress/wrong PIN rejected without disabling
  or unlocking); review updated to PASS. Instrumentation 39/39 was recorded
  before this UI-only R1 change; JVM 85/85 re-run after R1; lint 0 errors;
  release seed scan hits=[].
- Mapping of the 32 scripted attacks and 26 invariants to mechanisms and
  properties; honest list of what the battery does not cover. Present
  audit findings and fixes as implementation engineering, not protocol breaks.

### C3 — Implementation and evaluation

- Android/Kotlin v2 core (`core/v2/`: 8 files), data layer (`PocIssuer`,
  `RingStore`, `NfcRing`, `TeraStore`, `AotbcCollector`, `CoRDeStore`,
  `VaultStoreV2`), link (`RealSessionV2`), and fully wired v2 UI
  (`HomeScreen`, `TransferScreen`, `NfcScreen`, `DeviceScreen`,
  `VaultScreen`, `SettingsScreen`, `DevScreen`, `LetheViewModel`,
  `AppContainer`). `CeremonyScreen.kt` and `domain/CeremonyRunner.kt` were
  deleted; no single-phone simulation and no peer ring-paste fallback in the
  product UI; v1 `core/`, `RealSession.kt`, `VaultStore.kt` remain only for
  legacy tests/reference.
- JVM test suite: **85/85** (`V2ProtocolTest` 58 = 26 invariants + 32 attacks;
  `V2SelfTestTest` 3 methods → 22/22 invariants, 30/30 attacks, 14/14 vector
  checks; `RealSessionV2Test` 10; `DataV2Test` 7; v1 legacy `CoreProtocolTest`
  4 + `RealSessionTest` 3).
- Emulator instrumentation: **39/39** on API 34
  (`smarterphone-test(AVD) - 14`; recorded before the UI-only post-review R1
  change; JVM 85/85 re-run after R1; lint 0 errors; release seed scan
  hits=[]): Keystore identity/wrapping 4, v1 vault 11,
  v1 loopback 1, v2 data 7 (incl. CoRDe corrupt-state fail-closed), v2 vault
  15 (incl. single-decoy invariant, failed-duress retry, time-lock denial
  without slot consumption, erasure/expiry/tamper), v2 two-phone loopback over
  real sockets 1. Emulator has no NFC and did not test Wi-Fi Direct.
- Pure-Python reference (`tools/reference_v2.py`), harness
  (`tools/check_v2_reference.py`, 33/33), deterministic vector generator
  (`tools/generate_v2_vectors.py`) producing `lethe_v2_vectors.json`
  (816,305 B, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`;
  groups: schema, test_issuer, rings, identities, aotbc, taps, session,
  flight, pccp, tera, corde) with byte-identical copies under `tools/vectors/`,
  `app/src/main/assets/` and `app/src/test/resources/`.
- Cross-language conformance: Kotlin and Python produce byte-identical
  canonical JSON, tap transcripts, responses, keys, frames, envelope,
  manifest/receipt MACs, TERA record and CoRDe verifier fixtures. The vector
  fixture issuer is separate from the debug factory issuer and is not pinned
  by the verifier.
- Build artifacts (2027-01-01): debug APK 22,355,486 B SHA-256
  `21B9DBBBB16E8CA4D199AAFB4BA90BC5CE353BD94E50D34DF36C78437793A823`
  (factory build, contains documented test seed); release APK 14,864,391 B
  SHA-256 `2159172973B958165CFF2514FCA892BC667CBC8AC9714111122B948918329B23`
  (verifier-only, no factory seed bytes/hex in DEX, hides v1 legacy suites
  requiring factory provisioning; still debug-signed for POC). Lint: 0 errors,
  13 warnings.
- Physical two-phone NFC/TERA/AOTBC/Wi-Fi Direct evaluation is **pending**
  (the two test phones + two NTAG215 rings); emulator evidence covers Keystore,
  vault/CoRDe and loopback TCP only.

### C4 — Reproducibility

- Deterministic, public test fixtures (no production secret key material);
  vectors regenerable by one command; three copies checked by the harness.
- JVM tests, Python harness and instrumentation results are archived under
  `docs/test-results/`; CI workflow `.github/workflows/ci.yml` runs Python
  reference + vector determinism and Android JVM tests + debug/release APK
  builds.
- Offline benchmark harness spec and raw-data schema in
  `EVALUATION_PLAN_V2.md`; two-phone measurement protocol for the two test devices
  and NTAG215 rings.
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
| Chunk keys | single session key | FSKE per-chunk HKDF key (`index`, `total`) |
| Manifest | unkeyed SHA-256 (signed by envelope at app layer) | HMAC-SHA256 with `manifestKey`, verified before release |
| Receipt | unauthenticated ACK (v0.2 review) | HMAC-SHA256 with `receiptKey`, constant-time verify |
| Open/cleanup | temp→verify→rename (late hardening) | temp sibling + atomic move + streaming discard-sink `verifyStaged`, temp deleted on failure |
| Admission | caller-supplied score ≥ 0.7 | mandatory `meta.aotbc`; formula recomputed from signed components, consistency ±0.0005, `trust_score` ∈ [0,1], fail-closed; still excluded from KDF |
| Attestation / duress | roadmap | TERA two-record NDEF + counter store + CoRDe PIN/duress/decoy wired in UI; physical NTAG215 run pending |
| Issuer | embedded `PocIssuer` demo keypair | `PocIssuer`/`IssuerV2` pinned pub; debug factory seed only (public test material), release verifier-only with no seed in APK; `issuer_cli.py` offline factory |
| Evidence | 15 invariants + 15 attacks + 8 vector groups | 26 invariants + 32 attacks + 10 vector groups + 14 vector checks + 33 Python checks + 85 JVM + 39 emulator instrumentation; Tamarin draft only (not checked) |
| Formal verification | none | none (Tamarin draft not machine-checked) |

### 3.2 Related work (characterisations to verify against the cited papers before submission)

Bibliographic details and precise claims must be checked against the
papers themselves; the table records only the contrast the paper can safely
draw.

| Work / system | Mechanism | Contrast with LETHE v2 |
|---|---|---|
| Maarouf 2024 (LETHE precursor) | Offline tap-mediated transfer, ring identity, PCCP, lazy KeySlot, AOTBC placeholder | v2 adds domain-separated transcripts, full-transcript response, FSKE, AAD, keyed manifest, TERA, CoRDe, external issuer; v2 keeps the nine-phase skeleton |
| Darwish 2026 | (verify exact scope in bibliography) proximity/transfer security proposal | LETHE v2's delta is the concrete binding of policy digest and session into AEAD AAD plus tag-counter attestation; avoid claiming superiority without shared metrics |
| Ember 2026 | (verify exact scope) ephemeral/offline sharing design | LETHE v2 differs in hardware-rooted ring identity via NTAG215 and crypto-erase vault semantics; compare assumptions, not just features |
| AirDrop / Quick Share | Proximity-based transfer with device authentication and link encryption | LETHE targets offline, no-account, no-cloud, crypto-erase and policy-bound sharing; v2 is not a proximity-distance proof and does not claim relay resistance |
| Signal (sealed sender / disappearing messages) | End-to-end messaging, authenticated key exchange, deletion semantics | LETHE is file-centric, tap-bootstrapped and hardware-pinned; CoRDe/TERA have no direct Signal analogue; Signal's deletion is client-side, like LETHE's plaintext caveat |

## 4. Abstract-safe paragraph (draft)

> We present LETHE v2, a revision of an offline, tap-mediated file-transfer
> protocol that binds a device identity to a public NFC ring, establishes an
> ephemeral session through two signed taps, and releases policy-bound
> encrypted files under a view-limited, crypto-erased vault. v2 hardens the
> v1 construction with domain-separated transcripts, full-transcript
> challenge responses, session- and policy-bound AEAD context, per-chunk
> key derivation, authenticated manifest and receipt, deterministic nonces,
> atomic file opening, and three additional mechanisms: a measured admission
> score (AOTBC), a monotonic ring-counter attestation (TERA), and a
> duress-PIN decoy branch (CoRDe), together with an offline factory issuer
> split. We give a game-based and symbolic threat model, an implementation
> in Kotlin with a fully wired Android flow and a byte-compatible Python
> reference with deterministic test vectors, and a reproducible evaluation
> plan covering correctness, adversarial cases, emulator instrumentation,
> performance and pending two-phone measurements. We do not claim formal
> verification; a Tamarin model is included only as an unverified draft.

Avoid in the abstract: "secure", "unhackable", "post-quantum",
"hardware-backed", "formally verified", "NIST-compliant", "relay-resistant",
"prevents cloning", "coercion-proof". Use "rejects the scripted attacks",
"detects rollback at the next attestation", "is intended to", "within the
stated threat model".

## 5. Limitations paragraph (draft, must accompany results)

> LETHE v2 is a research prototype. Its guarantees assume an uncompromised
> device and a cooperating receiver runtime; malware with app-process
> access, a malicious receiver that bypasses the policy gate, physical relay,
> side channels, flash-level recovery and quantum adversaries are out of
> scope. AOTBC inputs are measured on the sender's phone and signed into the
> tap, so the score is an admission heuristic rather than a relay or
> distance-bounding defence. TERA detects a stale or rolled-back tag copy at
> the next self-attestation or peer pin but does not prevent a simultaneous
> clone and does not replace the device private key. CoRDe is procedural:
> revealing the real PIN yields the real vault, the decoy must be plausible
> to a coercer, and the UI is a research prototype; corrupt CoRDe state fails
> closed. All cryptography is classical (Ed25519, X25519, HKDF-SHA256,
> HMAC-SHA256, AES-256-GCM); memory zeroisation is best-effort; deletion is
> crypto-erase style, not physical NAND sanitisation, and no NIST SP 800-88
> or TEE/StrongBox claim is made. The v2 protocol is implemented and tested
> in the Android flow (85 JVM tests, 39 emulator instrumentation tests, 33
> Python checks, 14 cross-language vector checks), but physical NFC
> NTAG215/TERA/AOTBC/Wi-Fi Direct validation on two phones is still pending.
> The Tamarin model is an unverified draft; no formal verification has been
> performed.

## 6. Suggested paper structure

1. Introduction: problem, threat model teaser, contributions C1–C4.
2. Background: NFC/NTAG215, Android Keystore, LETHE v1 nine phases, v1 gaps.
3. Threat model: assets, attacker, P1–P8, out-of-scope.
4. LETHE v2 construction: nine phases with figures; six mechanisms; formats.
5. Security analysis: reduction-style arguments per property, then the
   Tamarin draft and its explicit unverified status; audit findings and fixes.
6. Implementation: Kotlin core + wired Android flow, Python reference,
   vectors, platform notes, release issuer split.
7. Evaluation: correctness battery, cross-language conformance, emulator
   instrumentation, performance, two-phone latency/throughput, erasure/
   duress/TERA checks; limitations.
8. Related work and comparison table.
9. Conclusion and future work (Tamarin run, measured AOTBC on hardware, PQ
   hybrid, physical NFC/TERA validation, recovery flow, production custody).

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

- No "formally verified" / "Tamarin-proven" until a clean, archived Tamarin
  run exists (the current model is a draft and tamarin-prover was unavailable).
- No "measured AOTBC relay resistance" / distance bounding; physical AOTBC
  measurements are still pending.
- No "two-phone NFC/TERA/AOTBC/Wi-Fi Direct validated" until the physical
  hardware run exists; current evidence is JVM + emulator (no NFC, no Wi-Fi
  Direct) + Python vectors.
- No claim that CoRDe is undetectable if the real PIN is coerced or that the
  UI is coercion-proof; it is a research prototype with disclosed limits.
- No "production issuer custody" — release is verifier-only and seed-free but
  pins the documented test issuer public key and is debug-signed.
- No "physically erased" / NIST SP 800-88 / TEE / StrongBox / post-quantum /
  unhackable.
- No "all 57 tests pass" or stale counts; the final counts are 85/85 JVM,
  39/39 instrumentation, 33/33 Python, 22/30/14 self-test suites, 14 vector
  checks, lint 0 errors/13 warnings.
