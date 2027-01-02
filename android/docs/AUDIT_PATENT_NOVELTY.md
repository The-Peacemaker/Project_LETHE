# Adversarial Audit — Patent Novelty, Prior Art, and Research Claims (LETHE v2)

**Date:** 2027-01-01
**Scope:** `docs/PATENT_DISCLOSURE_V2.md`, `docs/PAPER_NOTES_V2.md`, `docs/SECURITY_V2.md`,
`docs/THREAT_MODEL_V2.md`, `docs/PROTOCOL_V2.md`, `docs/STATUS.md`,
`docs/HARDWARE_TEST_GUIDE.md`, `docs/REVIEW_V2_FINAL.md`, and the actual
`core/v2`, `data`, `link`, `ui` code.
**Nature:** Technical/novelty critique by an adversarial reviewer, not a lawyer.
Nothing here is a legal opinion, patentability conclusion, or freedom-to-operate
analysis. No code was modified.

---

## 0. Bottom line up front

**Honest novelty delta: low.** LETHE v2 is a competent, unusually well-tested
**engineering hardening and integration** of standard cryptographic and mobile
primitives (Ed25519, X25519, HKDF-SHA256, HMAC-SHA256, AES-256-GCM, PBKDF2,
Android Keystore, NFC NDEF, signed JSON envelopes). Every named mechanism
decomposes into known art plus a specific byte layout or application-level
policy rule. The combination is a predictable composition of known elements
with expected effects; I see no new cryptographic construction, no new hardness
assumption, no non-obvious technical effect, and no evidence of a surprising
result. The strongest honest claim is **a specific, reproducible protocol
artifact and engineering hardening case study**, not a new invention or a
research paper with formal/empirical security results.

**Patent:** Not worth pursuing **as claimed** (broad omnibus method claim 1).
It faces high §101 (abstract idea / generic computer + standard crypto) and
§103 (obvious combination) risk, and several affirmative statements do not
match the code. A narrow provisional filing is only defensible after a real
prior-art search and after fixing claim/code mismatches; **defensive
publication is the more rational default** for this artifact. See §5.

**Paper:** Not a defensible top-tier security research paper as currently
framed. There is **no formal security model with proofs** (the Tamarin file is
an explicit un-machine-checked draft), **no hardware evaluation** (physical
NFC/TERA/AOTBC/Wi-Fi Direct never run), **no comparative baselines**, **no user
study**, and **no performance results** (only a benchmark plan). It is an
engineering/systematization/tool report at best. Headline contributions and
the abstract must be downgraded. See §4.

**Credit where due:** The disclosure and notes contain extensive, honest
limitations and disclaimers (e.g., `PATENT_DISCLOSURE_V2.md:3-11,62-71`;
`PAPER_NOTES_V2.md:391-408`; `SECURITY_V2.md:159-177`; `STATUS.md:56-70`).
The problem is that the affirmative **title, summary, candidate claims, and
paper contributions/abstract** still frame standard composition and
implementation hardening as novel mechanisms, and a few affirmative claims
are contradicted by code.

---

## 1. Mechanism-by-mechanism decomposition

Legend: **Implemented** = code exists and is exercised by the cited tests;
**Known art** = standard published technique; **New/actual delta** = what is
not already standard; **Assessment** = novelty/obviousness view.

### 1.1 AOTBC — "Admission-gated Out-of-band Tap-Bound Check"

**What is actually implemented**

- Score formula `round3(0.20*s_dur + 0.20*s_mot + 0.20*s_ret + 0.40*s_att)`
  with duration plateau 80–1500 ms, `s_mot = 1/(1+4*motion_var)`,
  `s_ret = max(0, 1-0.15*retries)`, `s_att ∈ {0,1}`:
  `core/v2/V2.kt:126-150`; input schema `V2.kt:167-221`.
- Audit gate: mandatory `meta.aotbc`; `trust_score` finite in `[0,1]`;
  recompute score and require `|score - trust_score| < 0.0005`; reject `< 0.7`:
  `core/v2/HandshakeV2.kt:370-416`; decode validation
  `core/v2/TapV2.kt:287-337`. Score never enters HKDF.
- Android measurement helper: accelerometer magnitude variance over samples
  (`data/AotbcCollector.kt:92-136`); missing accelerometer returns variance
  `1.0` (conservative).
- Product UI measures duration as the wall time from NFC `ReaderCallback`
  entry until after NDEF read + issuer/TERA verification; sets
  `attestation = true` unconditionally on that path:
  `ui/NfcScreen.kt:191-210`. Retries increment on failed reads
  (`NfcScreen.kt:332`) and reset when the screen is reopened.
- The AOTBC used in Tap1/Tap2 is the peer-ring read measurement stored in
  `transfer.peerAotbc` and passed into the handshake:
  `ui/LetheViewModel.kt:1253-1255,1268-1281,1324-1331`;
  `link/RealSessionV2.kt:162-166,346,379-383`.

**Standard known art**

- Sender-reported quality/risk scores, accelerometer variance, tap timing,
  retry penalties, and threshold admission gates are ordinary heuristic
  scoring. "Attestation" is a boolean; binding a boolean to a valid signed
  tag read is ordinary application logic.
- Signed tap transcripts and freshness/nonce checks are standard authenticated
  handshake practice (TLS 1.3, Noise, SIGMA).

**Genuinely new (if anything)**

- Only the exact coefficients, the specific JSON field names, and the decision
  to put the score in signed metadata while excluding it from the KDF. That is
  an arbitrary parameter choice / implementation detail, not a new mechanism.
- Coupling "missing TERA ⇒ `attestation=false` ⇒ score ≤ 0.6" is a UI/flow
  rule, not a core protocol property.

**Assessment / claim-vs-code**

- **Not a relay/distance-bounding defense**; inputs are generated and signed by
  the same party that asserts them. The receiver recomputes the formula but
  cannot verify the physical measurement. A malicious sender can claim
  favorable values; the docs admit this (`SECURITY_V2.md:189-197`;
  `STATUS.md:65`; `PATENT_DISCLOSURE_V2.md:62-65`).
- **"Measured" is misleading in the headline.** Product measurement is NDEF
  read/processing latency, not tap duration; accelerometer variance is over
  the whole screen-open sampling window, not the tap window
  (`ui/NfcScreen.kt:188-210`; `AotbcCollector.kt:35-67`).
- **Core API defaults are favorable and bypass the "measured" story.**
  `LetheDeviceV2.DEFAULT_AOTBC = AotbcInput(420.0, 0.02, 0, true)` scores
  `0.9852` (`HandshakeV2.kt:433`); `bootstrapTap`/`receiveTap` default to it
  (`HandshakeV2.kt:117,163`); `RealSessionV2.runReceiver` defaults
  `receiverAotbc` to it (`RealSessionV2.kt:346`). The product ViewModel passes
  real values, but the core API permits unmeasured defaults.
- **`attestation` is not tied to TERA in core.** `audit` trusts the signed
  boolean (`HandshakeV2.kt:370-416`; `SECURITY_V2.md:342-345`). The
  "absence of valid attestation caps score" claim (claim 7) is only a UI/flow
  obligation, not a core method step.
- A device with no accelerometer still passes with TERA: variance 1.0 gives
  score `0.84` (review notes `REVIEW_V2_FINAL.md:162`).

### 1.2 PCCP — "Policy-Controlled Ciphertext Package"

**What is actually implemented**

- Policy object fields `max_views`, `not_before`, `expires_at`, `recipient`,
  `recipient_pub`, `destruction`, `note`: `core/v2/PolicyV2.kt:28-129`.
- Policy digest `SHA256("LETHE:v2:policy" || CanonicalJson({policy, policies}))`:
  `PolicyV2.kt:310-317`; recomputed and compared in every `enforcePolicy`
  overload: `PolicyV2.kt:521-539`.
- Signed envelope: canonical unsigned map with `session_id`, `policy_digest`,
  `integrity_hash`, `manifest_mac`, sizes, policy set; Ed25519 signature over
  `"LETHE:PCCP:v2" || 0x00 || canonical JSON`: `PolicyV2.kt:137-299`.
- Enforcement order: signature → recomputed digest → session binding → policy
  selection (first matching `recipient_pub` or wildcard/label) → `max_views ≥ 1`
  → `not_before` → `expires_at` → `destruction == "cryptographic_erasure"`:
  `PolicyV2.kt:521-566`; selection `PolicyV2.kt:497-514`.
- AAD binding: `policyDigest` is included in every chunk's 164-byte AAD:
  `core/v2/TransferV2.kt:68-95,731-766`.
- Receipt-time time-lock acceptance: receiver passes
  `receiptNow = max(clock(), not_before)` into `enforcePolicy`, so future
  `not_before` is accepted/staged while expiry still rejects:
  `link/RealSessionV2.kt:428-442`. View-time denial without consuming or
  destroying the slot: `PolicyV2.kt:552-555`; `data/VaultStoreV2.kt:575-596`.
  Expired signed policy destroys the slot: `VaultStoreV2.kt:579-593`.
- Multi-policy creation/signing/selection exists in core and tests; the
  two-phone UI binds the primary policy to the pinned peer key and the receiver
  selects the primary (`STATUS.md:68`; `PATENT_DISCLOSURE_V2.md:69-71`).

**Standard known art**

- Signed JSON/capability tokens and canonical JSON signing: JOSE/JWS, COSE,
  PASETO, JCS (RFC 8785), Macaroons/Biscuit-style policy tokens, X.509/PKI
  policy extensions, signed manifests.
- AEAD with context-bound AAD (TLS 1.3, age, Tink streaming AEAD, libsodium
  secretstream) is standard; binding a policy digest into AAD is an obvious
  application of AAD context binding.
- "Time-lock" here is only a signed timestamp predicate evaluated against a
  local wall clock. It is **not** a cryptographic time-lock (no time-lock
  puzzle, VDF, or timed-release encryption). Receipt/accept bypasses it by
  design via `max(now, not_before)`; a modified client or wrong clock bypasses
  it entirely.
- Multi-policy selection by recipient public key is ordinary access-control
  list matching.

**Genuinely new (if anything)**

- The specific byte layout, exact domain strings, the policy-set JSON shape,
  and the engineering decision to recompute the policy digest in every
  enforcement overload. The latter is a **bug-fix/hardening invariant**
  (the review found a path where a validly signed envelope could carry a
  mismatched digest; `REVIEW_V2_FINAL.md` and `PolicyV2.kt:531-539`), not a
  new invention.

**Assessment / claim-vs-code**

- The implementation matches the patent's descriptive paragraphs for policy
  binding, digest recomputation, time-lock delivery, and view-time denial.
- **Product-flow reachability:** additional recipient policies are not
  selectable in the two-phone product flow; only core/vault tests exercise
  them (`STATUS.md:68`). Dependent claim 2 is supported by core code/tests but
  not by the shipped UI.
- **View-limit nuance:** `enforcePolicy` only checks `policy.maxViews >= 1`;
  actual remaining views are enforced by the KeySlot budget fixed at
  ingest/create from the selected policy (`VaultStoreV2.kt:853-859`,
  `core/KeySlot.kt:99-109`). With differing per-policy `max_views`, a
  different selected policy at view time does not re-derive the slot budget.
  This is an implementation gap against "every policy enforcement path"
  wording, though the product flow uses one primary policy.
- **"Time-lock" over-branding:** should be described as "signed
  not-before/expiry policy predicate enforced against local clock", not a
  cryptographic time-lock.

### 1.3 FSKE — "Forward-Secure Key Evolution / per-chunk key schedule"

**What is actually implemented**

- `masterKey = HKDF-SHA256(X25519 shared, salt=sessionId, info="LETHE:v2:master")`;
  `manifestKey`/`receiptKey` derived from `masterKey` with distinct domains:
  `core/v2/KeysV2.kt:53-64`.
- Per-chunk key `HKDF-SHA256(masterKey, salt=sessionId,
  info="LETHE:v2:FSKE" || BE32(index) || BE32(totalChunks))`:
  `KeysV2.kt:76-90`.
- Deterministic nonce `sessionId[0..3] || BE32(index) || BE32(0)`:
  `TransferV2.kt:61-65`; AES-256-GCM per 64 KiB chunk with chunk key, nonce,
  AAD: `TransferV2.kt:731-766`; per-chunk key derived on demand and wiped after
  use: `TransferV2.kt:742-765,805-820`.
- **The master key is retained** in the package KeySlot for the package's
  lifetime and is the IKM for every chunk key:
  `VaultStoreV2.kt:309-315,607-613,853-859`; `KeySlot.kt:81-110`.
  There is no hash-chain/ratchet step, no deletion of past chunk keys needed
  to derive future keys, and no key evolution state. `grep` finds no
  "ratchet"/"evolve" logic in `core/v2`; the only occurrences of "FSKE" are
  domain-string/comment names.

**Standard known art**

- HKDF-SHA256 key schedule with domain separation: standard (RFC 5869).
- Chunked AEAD with per-segment keys derived from a master/file key, index,
  and total/segment count, plus deterministic nonces, is **directly**
  established art: Tink streaming AEAD (`AES-GCM-HKDF-STREAMING` derives
  per-segment keys with HKDF from the key, nonce prefix and segment number),
  age STREAM (chunked AEAD with counter-derived nonces), TLS 1.3 record
  protection (per-record nonce from sequence number), libsodium secretstream.
- Ephemeral X25519 ECDHE gives session-level forward secrecy against
  long-term identity-key compromise; that is standard (TLS/Noise/Signal).
- Wiping derived keys after use is standard best-effort hygiene.

**Genuinely new (if anything)**

- Only the exact info-string layout and choice to include `totalChunks` in the
  HKDF info (prevents cross-total key reuse). That is a small domain-separation
  detail, not forward-secure key evolution.

**Assessment / claim-vs-code**

- **"Forward-Secure Key Evolution" is a misnomer and an overclaim.**
  `PAPER_NOTES_V2.md:80` labels it "Forward-Secure Key Evolution"; the code
  is deterministic per-chunk derivation from a retained master key. Compromise
  of `masterKey` (or the wrapped KeySlot) yields every chunk key; compromise
  after the flight does not give forward secrecy because the master key
  persists in the vault. There is no ratchet. Signal's Double Ratchet provides
  actual forward secrecy/post-compromise security by evolving/deleting chain
  keys; this code does not. The patent title says "Per-Chunk Key Evolution"
  and claim 1 only recites per-chunk HKDF, which is accurate; but the
  "FSKE" expansion and paper table are not.
- **"No long-lived subkey"** (`PAPER_NOTES_V2.md:80`) is technically true for
  chunk keys but misleading because the long-lived `masterKey` is stored in
  the KeySlot and derives all of them.

### 1.4 TERA — "Tamper-Evident Ring Attestation"

**What is actually implemented**

- 105-byte NDEF MIME record `application/vnd.lethe.tera`:
  `version(1)=0x02 || owner_id(16) || SHA256(ring)[:16] || counter(8 BE) ||
  Ed25519_device_sig(64)`; signature preimage domain-separated:
  `core/v2/TeraV2.kt:28-120`; `PROTOCOL_V2.md:328-363`.
- Two-record NDEF read/write with strict validation and read-back:
  `data/NfcRing.kt:84-119,138-173`; UI write/attest/read modes:
  `ui/NfcScreen.kt:256-325`.
- Local counter store keyed by `ring_hash16`; `last_seen` is monotonic max;
  `own_counter` is local:
  `data/TeraStore.kt:20-52`.
- Owner self-attest: tag counter must equal local counter, then increment,
  sign, write, read back, update local:
  `TeraV2.kt:136-149`; `NfcScreen.kt:289-313`.
- Peer pin: tag counter must be `>= lastSeenCounter`:
  `TeraV2.kt:151-166`; `LetheViewModel.kt:903-926`.
- Core handshake does not check TERA at all; `attestation` is a signed boolean
  (`HandshakeV2.kt:370-416`). The "missing TERA ⇒ attestation=false" rule is
  enforced only by the UI requiring a TERA read before pinning
  (`NfcScreen.kt:205-210`; `STATUS.md:65`; `SECURITY_V2.md:342-345`).

**Standard known art**

- Signed counters / anti-rollback counters are standard: FIDO/WebAuthn
  authenticator `signCount` clone detection, TPM NV monotonic counters,
  YubiKey/OTP counters, secure-element counters, signed counter records in
  anti-cloning literature.
- NDEF MIME records on NTAG215 are standard NFC tag usage. NTAG215 has no
  hardware monotonic counter; the tag is rewritable and copyable. A signed
  counter stored on a rewritable tag is just a signed value; rollback
  detection depends entirely on app-private local state.
- Device-key signing over a domain-separated payload is standard Ed25519
  usage.

**Genuinely new (if anything)**

- The specific two-record layout and binding the counter to `ring_hash16` plus
  the owner-equality vs peer-`>=` rule, and the UI coupling "no TERA ⇒ cap
  AOTBC below threshold." These are specific application conventions, not a
  new attestation primitive. "Tamper-evident" is a branding overclaim: the
  tag is not physically tamper-evident; a clone/rollback is detectable only
  at the next local check, and a simultaneous clone or a clone at the
  last-seen counter passes.

**Assessment / claim-vs-code**

- Code matches the descriptive text for layout, owner equality, peer
  non-decreasing pin, and clone-window caveat.
- **Not clone prevention:** clone window acknowledged
  (`PATENT_DISCLOSURE_V2.md:64-65`; `SECURITY_V2.md:198-204`;
  `STATUS.md:66`; `PAPER_NOTES_V2.md:81`). A clone at counter `c` passes peer
  pin if `lastSeen <= c`; peer pin only rejects a lower counter. No hardware
  counter, no write-once lock, no tag tearing/endurance testing; physical
  NTAG215 behavior is unvalidated (`STATUS.md:59`).
- **"Tamper-Evident" name** should be downgraded to "signed ring-counter
  record with local rollback check" (or similar).

### 1.5 CoRDe — "Coercion-Resistant Decryption"

**What is actually implemented**

- `PinVerifier{salt16, iterations, hash32}` using PBKDF2-HMAC-SHA256,
  constant-time compare: `core/v2/CoRDe.kt:19-77,145-174`.
- `classify` evaluates both real and duress verifiers unconditionally;
  DURESS wins on collision: `CoRDe.kt:220-231`.
- Store fails closed on corrupt state: `isEnabled` returns true when state key
  exists but unreadable; `classify` returns NONE:
  `data/CoRDeStore.kt:35-54,84-97`.
- Setup requires distinct real/duress PINs and a non-blank decoy id:
  `CoRDe.kt:176-204`; `CoRDeStore.kt:63-74`.
- Duress path destroys every package KeySlot except the designated decoy,
  including orphan `.slot` files; confirms each deletion:
  `VaultStoreV2.kt:919-956,973-1034`; `SealedKeySlotStore.kt:278-312`.
- `unlockVault(DURESS)` calls `destroyAllExceptDecoy(decoyId)`, scrubs
  cache/pending keys/staged ciphertext, sets `vaultUnlocked=true`,
  `vaultDuress=true`; it **does not auto-open the decoy package**:
  `ui/LetheViewModel.kt:731-777`. UI filters `visiblePackages` to the decoy
  id: `ui/LetheUiState.kt:170-178`. The user must still open the decoy.
- Disable-lock requires the real PIN: `LetheViewModel.kt:685-729`.
- PIN fields use `remember` not `rememberSaveable` (per `STATUS.md:23` and
  `REVIEW_V2_FINAL.md:210`); static copy still mentions CoRDe/duress in some
  screens (review residual R2, `REVIEW_V2_FINAL.md:225`).

**Standard known art**

- PBKDF2-HMAC-SHA256 PIN verifiers with random salts: standard (NIST SP 800-132
  style; though PBKDF2 is not memory-hard).
- Duress PIN / decoy vault / plausible-deniability storage is long-standing
  prior art (duress alarm codes, hidden/decoy volumes, plausible-deniability
  vault apps, coercion-resistant authentication literature). Constant-work
  checking of both verifiers is ordinary timing-side-channel hygiene.
- Crypto-erasure by deleting a non-exportable Keystore wrapping key is
  standard Android Keystore practice / crypto-shredding (NIST SP 800-88
  cryptographic erase concept); deleting all real keys except a decoy is
  application logic.
- "Single designated decoy invariant" and orphan-slot sweep are defensive
  engineering invariants, not a new mechanism.

**Genuinely new (if anything)**

- The specific invariant that the authoritative decoy is a single id and all
  other slots (including orphans) are deleted, plus the specific PBKDF2
  state schema and fail-closed store behavior. These are good engineering
  details, not a novel cryptographic mechanism. The name "CoRDe" and
  "coercion-resistant" overstate: it is procedural; revealing the real PIN
  yields the real vault; decoy plausibility is the user's job; no coercion
  usability study.

**Assessment / claim-vs-code**

- **Patent/paper says "opens the decoy package"** (`PATENT_DISCLOSURE_V2.md:156-160,299,327-332,413`;
  `PAPER_NOTES_V2.md:82` says "shows only the decoy"). Code does **not**
  auto-open/decrypt the decoy; it only unlocks the vault and filters the list
  to the decoy (`LetheViewModel.kt:751-760`; `LetheUiState.kt:170-178`).
  This is a concrete claim-vs-code mismatch in dependent claim 8 and §5.9.
- **"Undetectable" / coercion-proof** is not claimed in the final ledger
  (`SECURITY_V2.md:171`), but the mechanism name and headline still invite
  that reading. Coercion revealing real PIN defeats it; UI/static copy,
  timing, and app-private storage are outside the guarantee.
- **Orphan aliases:** code sweeps orphan `.slot` files, not Keystore aliases
  with no `.slot` file (`REVIEW_V2_FINAL.md:226`). An alias alone has no
  wrapped master key, but the claim "including orphan keyslots" should be
  read narrowly as orphan slot files.
- **Corrupt state fail-closed** is implemented, but `PinVaultState.fromJson`
  still accepts missing/non-number `version` and enabled state with null
  decoy id (`REVIEW_V2_FINAL.md:214,228`; `CoRDe.kt:108-131`). Minor.

### 1.6 External issuer / v2 hardening

**What is actually implemented**

- Issuer keypair/provisioning script models an offline factory:
  `tools/issuer_cli.py`; ring is 128 B with 64-byte issuer signature:
  `PROTOCOL_V2.md:34-66`.
- Verifier builds pin only the 32-byte issuer public key via BuildConfig;
  debug/factory builds (`LETHE_FACTORY_MODE=true`) carry the documented test
  seed; release builds have empty seed and refuse provisioning:
  `core/v2/KeysV2.kt:104-189`; `data/PocIssuer.kt:21-107`.
- Release DEX seed scan found no factory seed; release is verifier-only and
  imports factory-provisioned rings; release is still debug-signed and pins
  the documented test issuer public key:
  `PATENT_DISCLOSURE_V2.md:55-61`; `STATUS.md:25,57-58`.
- Release assets still contain the separate vector-fixture issuer private seed
  (`8df43a26…60e2`) in `lethe_v2_vectors.json`; it is not the pinned factory
  key and cannot mint accepted rings (`STATUS.md:57`; `REVIEW_V2_FINAL.md:229`).

**Standard known art**

- Offline CA/issuer key signing device certificates/identities; verifier pins
  issuer public key; production private key kept offline/HSM; debug/test
  builds use test keys. This is standard PKI/code-signing/provisioning
  practice. Build-time key split is standard release engineering.
- Recovery hash `SHA256(recovery_code)[:16]` is standard; no recovery flow is
  implemented (`STATUS.md:70` deviation 14).

**Genuinely new (if anything)**

- Nothing at the mechanism level. The delta vs v1 is moving a demo keypair out
  of the app into BuildConfig/debug-only and pinning a public key. That is
  good hygiene, not invention. There is **no HSM implementation**; the
  "offline production factory" is a Python model and future work
  (`PATENT_DISCLOSURE_V2.md:126-128`; `STATUS.md:57`).

**Assessment / claim-vs-code**

- Claim 10 says "a factory issuer private key is held offline and verifier
  builds contain only the issuer public key and no factory private seed."
  Release contains no factory seed, but (a) "held offline" is a process
  claim, not implemented/verified by code; (b) release assets contain a
  different test fixture private seed, so "contain only the issuer public
  key" is literally inaccurate unless scoped to "no factory issuer private
  seed"; (c) debug builds contain the factory seed by design. Narrow the
  wording.

### 1.7 v2 hardening (other claimed deltas)

- Domain-separated `canonV2` with length-prefixed fields:
  `core/v2/TapV2.kt:34-60`; full-transcript response over
  `SHA256(canonV2(tap1)) || challenge || receiver_id || receiver_ring ||
  session`: `TapV2.kt:244-285`; verification in
  `HandshakeV2.kt:276-289`. Standard SIGMA/Noise/TLS-style transcript binding.
- Key schedule and FSKE: see §1.3. Standard HKDF + chunked AEAD.
- 164-byte AAD with session, both public keys, policy digest, filename hash,
  index, total: `TransferV2.kt:68-95`. Standard context binding; exact tuple
  is application-specific but obvious.
- Manifest HMAC and receipt HMAC:
  `TransferV2.kt:100-176`; standard keyed MACs over metadata.
- Streaming pre-accept verification with discard sink:
  `TransferV2.kt:325-467`; `RealSessionV2.kt:525-556`; standard
  verify-before-ack/streaming hygiene. `openFile` atomic temp+rename:
  `TransferV2.kt:587-671,1009-1026`; standard atomic write pattern.
  Note `openFile` writes decrypted chunks to temp before later tags are
  verified (`REVIEW_V2_FINAL.md:134`), though it does not release/rename
  until all tags pass.
- Policy-bound crypto-erasure: per-package Keystore AES key wraps the KeySlot;
  final view deletes the wrapping key and verifies alias absence, overwrites
  64 bytes of the slot file, unlinks:
  `data/SealedKeySlotStore.kt:30-46,54-81,291-312,317-327`;
  `data/KeystoreCrypto.kt:30-85,88-114`; `VaultStoreV2.kt:599-701`;
  `core/KeySlot.kt:112-146`. Standard crypto-shredding / Android Keystore key
  deletion; "policy-bound" is the application rule that a signed policy gates
  the deletion. Not physical NAND sanitization; Keystore may be software
  (`STATUS.md:63`; `REVIEW_V2_FINAL.md:164`).
- Session binding: signed `session_id` in envelope, checked against keys and
  AAD; standard.
- Multi-policy: core only in product flow; see §1.2.
- "Policy digest recomputation in every enforcePolicy": bug-fix/hardening
  invariant, not new invention.

---

## 2. Patent disclosure review (PATENT_DISCLOSURE_V2.md)

### 2.1 Is the disclosure honest about prior art?

**Mostly self-aware, but incomplete and still framed around candidate
inventions.** Positive: strong disclaimers (`:3-11`), explicit known limits
(`:62-71`), "to be validated" prior-art table (`:305-313`), explicit
admission that AEAD/AAD/per-chunk keys, NDEF counters, duress PINs, and
domain-separated transcripts are known (`:455-482`), no "unhackable" language,
no novelty/patentability assertion. Negative:

- The prior-art table only names Maarouf 2024 (own precursor), Darwish 2026
  "(verify)", Ember 2026 "(verify)", AirDrop/Quick Share, Signal. It omits the
  most relevant standard art: **Tink streaming AEAD / age STREAM** (per-chunk
  key derivation + deterministic nonce + AAD), **JOSE/COSE/PASETO/JCS**
  (signed canonical JSON envelopes), **FIDO/WebAuthn signCount / TPM NV
  counters / YubiKey counters** (signed monotonic counters for clone/rollback
  detection), **Android Keystore key deletion / crypto-shredding**, **duress
  PIN / hidden/decoy vaults**, **offline CA / certificate pinning**, **TLS
  1.3 / Noise / SIGMA** (transcript binding), **Signal Double Ratchet**
  (contrast: LETHE FSKE is not a ratchet). A patent examiner or reviewer will
  find these immediately.
- "Candidate inventive concepts" (`:315-336`) still present standard
  composition as candidate invention: policy-digest-in-AAD + per-chunk HKDF +
  deterministic nonce (Tink/age/TLS-like), two-record NDEF signed counter
  (FIDO/TPM-like), duress PIN + decoy + key destruction (known duress/decoy
  vaults + crypto-erase), full-transcript challenge response (SIGMA/Noise/TLS
  1.3). The disclosure says "for attorney assessment, not assertions," which
  helps, but the framing overstates the delta.
- Own prior disclosure: v1 docs/STATUS and "Maarouf 2024 (LETHE precursor)"
  are acknowledged as prior publication risk (`:475-482`), good. But the
  current repo/docs themselves may already be public/committed; any public
  disclosure before filing can destroy novelty in many jurisdictions. Check
  git history/confidentiality.
- No actual prior-art search has been done; all characterizations are
  "project notes" (`:9-11`).

### 2.2 Claim drafting risks

**Independent claim 1 (`:340-373`)**

- **Omnibus combination claim.** It recites essentially the entire protocol
  (handshake, key schedule, per-chunk AEAD, policy envelope, manifest MAC,
  verification, erasure) in one method claim. This maximizes §101/§103
  exposure: each limitation is known, the combination does predictable things,
  and there is no asserted unexpected technical effect. A single missing
  limitation may distinguish over prior art only by arbitrary byte layout,
  which is weak.
- **Mixed-actor method claim.** Steps are performed by sender, receiver, and
  "each device" in one claim. This raises divided-infringement and clarity
  issues and makes the claim hard to assert against a single actor.
- **Claim/code inconsistency:** claim 1 says the first signed transcript
  comprises "...a canonical encoding of metadata, and optionally a challenge
  response" (`:346-347`). Code forbids Tap1 from carrying a response
  (`TapV2.kt:118,208`: "tap1 must not carry a response"). The response is in
  Tap2. Remove "optionally a challenge response" from the first transcript.
- **"Recomputed policy-set digest"** in claim 1 is fine (code enforces it in
  `enforcePolicy`), but the claim does not mention the policy digest is
  recomputed in every enforcement overload; that is a dependent/hardening
  detail.
- **"Destroying a per-package wrapping key upon a final permitted view"** is
  implemented (`VaultStoreV2.kt:599-701`; `SealedKeySlotStore.kt:291-312`),
  but it is standard crypto-erase; as a claim element it adds little.
- **"Each chunk authentication tag before releasing plaintext"** is
  implemented via pre-accept `verifyStaged` (`RealSessionV2.kt:525-556`);
  note `openFile` writes temp plaintext before later tags but does not release
  until success (`REVIEW_V2_FINAL.md:134`).

**Dependent claims 2–10**

| Claim | Support / issue |
|---|---|
| 2 — multi-policy selection | Core `selectPolicy` implemented (`PolicyV2.kt:497-514`); product UI always selects primary because peer ring key is pinned (`STATUS.md:68`). Supported in core/tests, not product flow; enablement is okay but commercial embodiment is narrower. |
| 3 — max views/not-before/expiry/destruction; future not-before accepted at receipt | Implemented (`PolicyV2.kt:549-565`; `RealSessionV2.kt:428-442`; `VaultStoreV2.kt:575-596`). "Time-lock" is only a local-clock timestamp predicate; clarify. |
| 4 — exact nonce layout | Implemented (`TransferV2.kt:61-65`); trivial implementation detail, easy design-around, obvious in view of chunked AEAD nonce conventions. |
| 5 — exact AAD layout | Implemented (`TransferV2.kt:68-95`); trivial byte-layout claim, obvious context binding. |
| 6 — TERA NDEF record, owner equality, peer ≥ | Implemented (`TeraV2.kt:28-166`; `NfcRing.kt:84-173`; `TeraStore.kt:20-52`). Counter is signed value on rewritable tag, not hardware monotonic; "tamper-evident" overstates. Clone window admitted. |
| 7 — AOTBC recompute/compare/threshold/excluded KDF/mandatory/attestation caps score | Core implements recompute/compare/threshold/excluded/mandatory (`HandshakeV2.kt:370-416`; `TapV2.kt:287-337`). "Absence of valid attestation record caps score below threshold" is **not** enforced in core; only UI requires TERA and sets `attestation=true` (`NfcScreen.kt:205-210`; `SECURITY_V2.md:342-345`). Core trusts signed boolean and defaults to favorable `DEFAULT_AOTBC`. Narrow/clarify. |
| 8 — PBKDF2 real/duress, both evaluated, duress priority, destroy all except single decoy including orphans, **opens the decoy** | Classification and destruction implemented (`CoRDe.kt:220-231`; `VaultStoreV2.kt:973-1034`). **"Opens the decoy package" is not implemented** as an automatic step: `unlockVault` only sets `vaultUnlocked/vaultDuress` and filters the list (`LetheViewModel.kt:751-760`; `LetheUiState.kt:170-178`); user must open it. Claim must say "exposes/makes available only the designated decoy package" or code must auto-open. Orphan sweep covers `.slot` files, not orphan Keystore aliases with no file (`REVIEW_V2_FINAL.md:226`). |
| 9 — pre-acceptance discard-sink pass; temp sibling + atomic rename | Implemented (`TransferV2.kt:325-467,587-671`; `RealSessionV2.kt:525-556`). Standard streaming verify + atomic write; weak novelty. |
| 10 — offline factory key; verifier builds contain only issuer public key and no factory seed; 128-byte ring | Release has no factory seed and pins issuer public key (`KeysV2.kt:104-189`; `PocIssuer.kt:21-107`); release is debug-signed and pins documented test key (`PATENT_DISCLOSURE_V2.md:55-61`); "held offline" is not implemented/verified (only `issuer_cli.py` model; no HSM); release assets contain vector-fixture issuer private seed (`STATUS.md:57`; `REVIEW_V2_FINAL.md:229`), so "contain only issuer public key" is inaccurate unless scoped. Standard PKI provisioning, not invention. |

**§101 / §103 / §112 assessment**

- **§101:** High risk. Claim 1 is a method of transferring/authenticating data
  using generic computer and standard crypto steps, with policy rules; likely
  characterized as an abstract idea implemented on generic hardware. The
  specific technical improvements (if any) are routine crypto hygiene, not an
  improvement in computer functionality. A narrow claim tied to a specific
  NFC tag/Keystore hardware interaction might help, but still weak.
- **§103:** High risk. All elements are known; the combination produces
  expected effects (confidentiality, integrity, authentication, policy
  enforcement, erasure). No unexpected result, no secondary considerations
  evidenced. Tink streaming AEAD + JOSE/COSE + FIDO signCount + duress/decoy
  vault + Keystore crypto-erase + offline CA pinning is a strong obviousness
  combination.
- **§112(a) enablement/written description:** Protocol spec and code are
  detailed for the core, which helps. But affirmative claims overreach code:
  claim 8 "opens decoy" not implemented; claim 7 attestation/TERA link only
  UI; claim 10 "held offline"/"only issuer public key" not literally true;
  claim 1 "optional response in first transcript" not implemented; "time-lock"
  semantics need definition; "policy-bound cryptographic erasure" needs clear
  definition (wrapping-key deletion, not physical erase). Hardware behavior
  (NFC/TERA/AOTBC) is unvalidated.
- **§112(b) indefiniteness:** "policy-bound", "cryptographic erasure",
  "ring image binding an issuer-attested device public key", "final permitted
  view" are definable from spec, but "forward-secure" (in paper/title/FSKE
  label) is not supported; avoid in claims. Mixed-actor method claim adds
  clarity/enforcement problems.

**What needs attorney/prior-art search**

- Search at minimum: Tink streaming AEAD / AES-GCM-HKDF-STREAMING; age STREAM;
  libsodium secretstream; TLS 1.3 record protection; JOSE/JWS/COSE/PASETO/JCS;
  FIDO/WebAuthn signCount; TPM NV monotonic counters; YubiKey counters; NFC
  NDEF/NTAG215 anti-cloning; Android Keystore key deletion/crypto-shredding;
  duress PIN/decoy/hidden volume prior art; offline CA/certificate pinning;
  Signal Double Ratchet; LETHE v1/Maarouf 2024 and any Darwish/Ember papers
  (verify citations).
- Also check public disclosure dates (repo commits, docs, any arXiv/paper
  submission) and employer/university IP obligations.

---

## 3. Paper claims review (PAPER_NOTES_V2.md)

### 3.1 What is actually supported

- A concrete v2 protocol spec and Android/Python implementation, wired into
  an Android flow, with deterministic cross-language vectors and a large
  engineering test suite: `PAPER_NOTES_V2.md:121-163`; `STATUS.md:5-30`.
- Implementation-level threat model/property definitions P1–P8 and a claim
  ledger with explicit limits: `THREAT_MODEL_V2.md:100-...`;
  `SECURITY_V2.md:159-177`. **But these are definitions/obligations, not
  proofs.**
- An internal read-only source audit that found and tracked real
  implementation bugs (H1–H4, M1–M6, R1), now fixed and re-verified for JVM
  and lint; instrumentation 39/39 was recorded before the UI-only R1 change
  and not re-run (`REVIEW_V2_FINAL.md:7,201,262`; `STATUS.md:22`).
- Reproducibility artifacts: vectors, Python harness, tests, APKs; hardware
  evaluation protocol pending (`PAPER_NOTES_V2.md:165-179`;
  `HARDWARE_TEST_GUIDE.md:7`).

### 3.2 What is not supported (must not be claimed)

- **No formal security model/proofs.** `verification/tamarin/lethe_v2.spthy:4-6`
  says "STATUS: DRAFT -- NOT YET MACHINE-CHECKED ... No lemma ... has been
  proved." `THREAT_MODEL_V2.md:3-11` says no property is formally verified.
  The paper structure promises "reduction-style arguments per property"
  (`PAPER_NOTES_V2.md:270-271`), but no reductions exist; §2.2 only lists
  assumptions. The abstract's "game-based and symbolic threat model"
  (`PAPER_NOTES_V2.md:228`; also `:95`) is unsupported: the document is
  symbolic property definitions, not game-based definitions or proofs.
- **No hardware evaluation.** Physical NFC/NTAG215/TERA/AOTBC/Wi-Fi Direct
  never run (`STATUS.md:59`; `HARDWARE_TEST_GUIDE.md:7`); emulator has no NFC
  and did not test Wi-Fi Direct (`STATUS.md:60`). "Hardware-only" in the notes
  means "no single-phone simulation in the product UI", not "validated on
  hardware"; easily misread.
- **No comparative baselines.** No comparison against Signal/age/Tink/AirDrop
  /Quick Share/other offline transfer systems beyond a qualitative table with
  "(verify)" citations (`PAPER_NOTES_V2.md:202-214`). No shared metrics, no
  security comparison, no performance comparison.
- **No user study.** CoRDe coercion/usability explicitly untested
  (`SECURITY_V2.md:205-212`; `PAPER_NOTES_V2.md:251-253`).
- **No performance results.** Only a benchmark methodology plan
  (`PAPER_NOTES_V2.md:298-327`); no measured medians/throughput. "Evaluation"
  in C3 is correctness tests/conformance, not empirical security or
  performance evaluation.
- **"Independent" review** is an internal source audit by the project
  (`REVIEW_V2_FINAL.md:1,5`), not an external independent audit. Call it an
  internal audit/review, not independent.
- **Six "new mechanisms"** are not new; see §1. The paper's own positioning
  says "not new cryptography" (`PAPER_NOTES_V2.md:23-27`), which is honest, but
  then C1/table and abstract present "six named mechanisms" and "v2 adds ..."
  as contributions. That tension must be resolved by calling them design
  elements/engineering hardening.

### 3.3 Severity-rated overclaim table

| Severity | Claim (exact location) | Code/evidence reality | Required correction |
|---|---|---|---|
| **Critical** | "FSKE (Forward-Secure Key Evolution)" (`PAPER_NOTES_V2.md:80`; "Forward-Secure" in name; patent title "Per-Chunk Key Evolution" `PATENT_DISCLOSURE_V2.md:75-76`) | `KeysV2.chunkKey` is deterministic HKDF(masterKey, sessionId, "FSKE"‖index‖total); `masterKey` retained in KeySlot (`KeysV2.kt:76-90`; `VaultStoreV2.kt:309-315,607-613,853-859`); no ratchet/evolution; no forward secrecy against master-key compromise. | Rename to "per-chunk key derivation" / "per-chunk key schedule"; remove "forward-secure"/"evolution" unless a real ratchet is implemented. Claim only per-chunk HKDF (already what claim 1 says). |
| **Critical** | "CoRDe ... opens the decoy package" / "opens the decoy without releasing real keys" (`PATENT_DISCLOSURE_V2.md:156-160,299,327-332,413`; claim 8 `:409-414`) | `unlockVault(DURESS)` destroys real slots and sets `vaultUnlocked=true`, `vaultDuress=true`; no `viewPackage`/auto-open (`LetheViewModel.kt:751-760`); UI only filters visible list (`LetheUiState.kt:170-178`). | Change claim/text to "exposes only the designated decoy package" or implement auto-open. Also don't say "undetectable"/"coercion-proof"; it is procedural. |
| **Critical** | Abstract/contributions: "We give a game-based and symbolic threat model" (`PAPER_NOTES_V2.md:228,95`); paper structure promises "reduction-style arguments per property" (`:270-271`) | `THREAT_MODEL_V2.md` contains symbolic property definitions and assumptions, no games, no reductions, no proofs; Tamarin draft not machine-checked (`verification/tamarin/lethe_v2.spthy:4-6`; `THREAT_MODEL_V2.md:3-11`). | Remove "game-based" and "reduction-style"; say "symbolic property definitions/obligations and an unverified Tamarin draft". Do not claim formal security analysis. |
| **High** | "AOTBC ... measured ... admission gate" and "recomputes a score from signed tap duration, motion variance, retries and attestation" (`PATENT_DISCLOSURE_V2.md:133-136,201-206`; claim 7 `:402-407`; `PAPER_NOTES_V2.md:78`) | Inputs are self-reported/signed by the same party; core recomputes formula only; `attestation` boolean not tied to TERA in core (`HandshakeV2.kt:370-416`); core defaults favorable `DEFAULT_AOTBC` (`HandshakeV2.kt:433`; `RealSessionV2.kt:346`); UI duration is NDEF read time and motion variance over screen-open window (`NfcScreen.kt:188-210`; `AotbcCollector.kt:35-67`); no accelerometer still passes at 0.84 (`REVIEW_V2_FINAL.md:162`). | Call it "sender-reported admission heuristic"; do not say "measured" without qualification; state it is not relay/distance bounding and not independently verified. For claim 7, scope "absence of attestation caps score" to UI/flow or implement TERA binding in core. Remove core default favorable input or document test-only. |
| **High** | "TERA (Tamper-Evident Ring Attestation)" "detect rollback/clone copies" (`PAPER_NOTES_V2.md:81`; `PATENT_DISCLOSURE_V2.md:153-155`; claim 6 `:395-400`) | Signed counter in rewritable NDEF record; no hardware monotonic counter; detection depends on app-private `lastSeen`/`ownCounter`; clone at equal counter or simultaneous clone passes; clone window admitted (`TeraV2.kt:28-166`; `TeraStore.kt:20-52`; `STATUS.md:66`; `SECURITY_V2.md:198-204`). | Rename "signed ring-counter record with local rollback check"; say "detects stale/rolled-back copies at next local check"; never "prevents cloning"/"tamper-evident" without definition. |
| **High** | "CoRDe (Coercion-Resistant Decryption)" / "coercion-resistant branch" (`PAPER_NOTES_V2.md:82`; `PATENT_DISCLOSURE_V2.md:156-160,327-332`; title) | Procedural duress PIN + decoy; real PIN coercion defeats it; decoy plausibility user responsibility; no user/coercion study; UI static copy still mentions CoRDe/duress (review R2 `REVIEW_V2_FINAL.md:225`); only PBKDF2 cost. | Call it "duress-PIN decoy branch (procedural)"; state limits; no "coercion-resistant" as a guarantee; avoid "undetectable". |
| **High** | "External issuer split ... factory holds issuer private key offline ... verifier builds pin only public key" / "production custody/HSM" (`PAPER_NOTES_V2.md:83`; `PATENT_DISCLOSURE_V2.md:124-128,168-184,422-425`) | No HSM/production custody; only `issuer_cli.py` model; debug build embeds public test seed; release pins documented test public key and is debug-signed (`PATENT_DISCLOSURE_V2.md:55-61`; `STATUS.md:57-58`); release assets contain vector-fixture private seed (`REVIEW_V2_FINAL.md:229`). | Call it "debug factory / release verifier build split with a pinned test issuer key"; production HSM/offline custody is future work. Narrow claim 10 wording. |
| **High** | "Policy-bound cryptographic erasure" / "destroys ... key" as a novel contribution (`PATENT_DISCLOSURE_V2.md:161-164,283-289`; `PAPER_NOTES_V2.md:68-72`) | Deletes per-package Android Keystore AES wrapping key (alias absence check), overwrites 64 bytes and unlinks wrapped slot (`SealedKeySlotStore.kt:291-312`); Keystore may be software; no physical NAND sanitization (`STATUS.md:63`; `REVIEW_V2_FINAL.md:164`). This is standard crypto-shredding + policy gating. | Describe as "policy-gated deletion of a per-package Keystore wrapping key (crypto-erase style)"; no physical-erasure/NIST/TEE claim; novelty is at most the specific policy integration. |
| **High** | "Independent security/conformance review ... PASS" (`PAPER_NOTES_V2.md:102-114`; `REVIEW_V2_FINAL.md:1,7`) | Internal read-only source audit; found H1–H4/M1–M6/R1 and was updated; instrumentation 39/39 predates R1 and not re-run; no external audit (`REVIEW_V2_FINAL.md:5,201,262`). | Call it "internal source audit/review"; report findings/fixes as engineering; don't imply third-party validation. |
| **Medium** | "Six mechanisms (the 'what is new in v2' list)" (`PAPER_NOTES_V2.md:74-83`; `PATENT_DISCLOSURE_V2.md:34-35,315-336`) | PCCP/AOTBC existed as v1 precursor concepts (own table `PATENT_DISCLOSURE_V2.md:309`); v2 adds policy digest/time-lock/multi-policy, measured formula, per-chunk HKDF, signed counter, duress logic, build split. All are known-art applications/hardening. | Call them "design elements / engineering hardening"; claim contribution as concrete protocol/implementation + reproducible tests, not new mechanisms. |
| **Medium** | "PCCP multi-policy ... additional recipients" (`PATENT_DISCLOSURE_V2.md:145-149,266-269`; claim 2 `:375-378`) | Core/tests support selection; product two-phone UI binds primary to pinned peer key and receiver selects primary (`STATUS.md:68`; `LetheViewModel.kt:1258-1267`); view budget fixed at ingest-selected policy (`VaultStoreV2.kt:853-859`). | State multi-policy is core/test-reachable, not product-flow; fix view-budget gap if claiming general policy enforcement. |
| **Medium** | "Time-lock" (`PATENT_DISCLOSURE_V2.md:145-149,263-265`; `PAPER_NOTES_V2.md:79`) | Signed `not_before`/`expires_at` checked against local wall clock; receipt passes `max(now, not_before)` (`RealSessionV2.kt:428-442`); no cryptographic time-lock; local clock/app bypass out of scope. | Call it "signed not-before/expiry policy predicate"; disclose receipt acceptance is a cooperative runtime rule and time is local-clock based. |
| **Medium** | "Claim 1 first transcript ... optionally a challenge response" (`PATENT_DISCLOSURE_V2.md:346-347`) | Code forbids Tap1 response (`TapV2.kt:118,208`); response is in Tap2. | Remove "optionally a challenge response" from first transcript claim. |
| **Medium** | "No hardware-backed" already disclaimed, but "AndroidKeystore" wording in mechanism table / paper can imply hardware (`PAPER_NOTES_V2.md:68-72`; `SECURITY_V2.md:354-366`) | API 34 emulator reported software; wrapping-key security level not exposed; identity may be wrapped software; `STATUS.md:67`; `REVIEW_V2_FINAL.md:164`. | Keep explicit "Keystore, possibly software; no TEE/StrongBox claim." |
| **Low** | Static UI/help copy still mentions CoRDe/duress/decoy while enabled; "all labels hidden" wording (`REVIEW_V2_FINAL.md:225`; `STATUS.md:23`) | Dynamic UI hides markers and package list; static claim/help copy remains (`REVIEW_V2_FINAL.md:225`; `PAPER_NOTES_V2.md`/`PATENT` H2 claim). | Qualify "hides active-mode markers and package list"; remove static copy if strict indistinguishability claimed. |
| **Low** | "Release verifier build contains only issuer public key" (claim 10) / "no private seed anywhere" | Release contains vector-fixture issuer private seed in assets (`REVIEW_V2_FINAL.md:229`; `STATUS.md:57`); different key, not pinned. | Say "no factory issuer private seed; contains documented non-pinned vector-fixture test key." |

### 3.4 Defensible paper abstract and contributions

**Defensible abstract (engineering/systematization framing):**

> We present LETHE v2, an offline, tap-mediated file-transfer prototype that
> hardens an earlier design with domain-separated signed transcripts, a
> full-transcript challenge response, session- and policy-bound AES-256-GCM
> chunk encryption with per-chunk HKDF-derived keys and deterministic nonces,
> authenticated manifest and receipt MACs, a signed multi-policy envelope with
> view/expiry/not-before predicates, a device-signed ring-counter record with
> local rollback checks, a procedural duress-PIN decoy branch, and an offline
> issuer/verifier build split. We describe the Android implementation and a
> byte-compatible Python reference with deterministic test vectors, report
> the engineering evidence (85 JVM tests, 39 emulator instrumentation tests
> recorded before a UI-only change, 33 Python checks, 32 scripted negative
> cases), and document the limits: AOTBC is a sender-reported admission
> heuristic and not a relay/distance proof; TERA is a signed counter with a
> clone window; CoRDe is procedural and does not resist real-PIN coercion;
> erasure is deletion of a per-package Android Keystore wrapping key, not
> physical sanitization; physical NFC/TERA/AOTBC/Wi-Fi Direct validation is
> pending; and no formal verification is claimed (the Tamarin model is an
> unverified draft). The contribution is an engineering/systematization
> artifact, an explicit threat model and claim ledger, and a reproducible
> evaluation plan—not new cryptographic primitives or a formally verified
> protocol.

**Defensible contribution list (replace C1–C4):**

1. **A concrete v2 protocol specification and implementation** that integrates
   established primitives (Ed25519, X25519, HKDF-SHA256, HMAC-SHA256,
   AES-256-GCM, PBKDF2, Android Keystore, NFC NDEF) with explicit
   context/policy binding and a signed ring-counter record; byte-compatible
   Kotlin/Python implementations and deterministic vectors.
2. **An implementation-level threat model, claim ledger, and negative-test
   battery** (32 scripted attacks, 26 invariants, 33 Python checks, 85 JVM
   tests, emulator instrumentation) plus an internal audit's findings and
   fixes—reported as engineering evidence, not proofs.
3. **Reproducible artifacts and a hardware evaluation protocol** (two-phone
   NFC/TERA/AOTBC/Wi-Fi Direct plan, pending) and a benchmark methodology;
   state clearly that performance/hardware results are not yet collected.
4. **Honest limitations and open problems:** sender-reported AOTBC, TERA clone
   window, procedural CoRDe, crypto-erase vs physical erase, classical crypto,
   no formal verification, production issuer custody.

**Venue/positioning:** workshop/tool/engineering-report track, or a
systematization/experience report. Not a top-tier security paper without
formal proofs, hardware measurements, comparative baselines, and ideally a
user study of CoRDe. If submitting to a security venue, expect reviewers to
reject "six new mechanisms" and "game-based threat model" immediately.

---

## 4. Patent strategy recommendation

1. **Do not file the broad independent claim 1 as drafted.** It is an omnibus
   combination of known primitives; §101/§103 risk is high; mixed-actor method
   claim adds enforcement/clarity issues; "optional response in first
   transcript" is inconsistent with code.
2. **Fix claim/code mismatches before any filing or attorney review:**
   - Remove "optionally a challenge response" from Tap1 claim.
   - Change claim 8 "opens the decoy package" to "exposes only the designated
     decoy package" or implement auto-open.
   - Scope claim 7's "absence of attestation caps score" to the UI/flow or
     bind TERA in core; remove favorable `DEFAULT_AOTBC` from production API
     paths or label test-only.
   - Scope claim 10 to "no factory issuer private seed"; acknowledge release
     test-vector fixture key and debug-signed/test-pinned release; drop
     "HSM"/"production custody" implication.
   - Define "time-lock" as a signed timestamp predicate; define
     "cryptographic erasure" as deletion of the per-package Keystore wrapping
     key (crypto-erase style).
   - Rename FSKE in all filing/paper materials to per-chunk key derivation;
     do not use "forward-secure."
3. **Prior-art search (mandatory before any filing):** Tink streaming AEAD /
   AES-GCM-HKDF-STREAMING, age STREAM, libsodium secretstream, TLS 1.3 record
   protection; JOSE/JWS/COSE/PASETO/JCS signed envelopes; FIDO/WebAuthn
   signCount, TPM NV counters, YubiKey counters; NFC NDEF/NTAG215 anti-clone;
   Android Keystore crypto-shredding; duress PIN/decoy/hidden vaults; offline
   CA/certificate pinning; Signal Double Ratchet; LETHE v1/Maarouf 2024;
   verify Darwish 2026/Ember 2026 citations.
4. **Honest novelty assessment:** At mechanism level, the delta is close to
   zero; the only potentially arguable subject matter is a narrow combination
   of (a) a two-record NFC ring/counter layout coupled to an admission gate,
   or (b) a single-designated-decoy invariant + orphan sweep + Keystore
   wrapping-key deletion tied to signed policy enforcement, or (c) the exact
   policy-digest-in-every-chunk-AAD + per-chunk HKDF + deterministic nonce
   combination. Each is likely obvious over known art; an attorney may still
   find a narrow claim, but the expected value is low relative to cost.
5. **Preferred path: defensive publication.** If the goal is to prevent others
   from patenting the specific construction and to contribute to the field,
   publish the protocol spec, implementation, vectors, tests, and limitations
   with a clear date (after checking employer/university IP obligations and
   any confidentiality). A provisional application only makes sense if an
   attorney, after a real search, identifies a narrow technical claim with a
   concrete unexpected effect; file **before** any arXiv/conference/repo public
   disclosure. A provisional is not examined and creates no enforceable
   rights by itself.
6. **Do not overstate in filing:** no "unhackable", "relay-resistant",
   "formally verified", "tamper-evident" without definition, "coercion-proof",
   "HSM/production custody", "NIST-compliant", "hardware-backed". The current
   disclosure's disclaimers are good; keep them and align the affirmative
   summary/claims.

---

## 5. Final verdict

- **Worth a patent as claimed? No.** The disclosure is a useful technical
  document and is unusually candid about limits, but the claimed inventions
  are standard cryptographic/engineering composition with specific byte
  layouts. Broad claim 1 is likely obvious and abstract-idea vulnerable, and
  several claims do not match code. A narrow provisional is a low-probability
  bet; defensive publication is the better default.
- **Worth a paper as claimed? No.** As a research paper claiming six novel
  mechanisms, a game-based/symbolic threat model, an independent review, and
  evaluation, no: there are no formal proofs, no hardware evaluation, no
  baselines, no user study, no performance results. It can be a defensible
  **engineering/systematization/tool report** after the overclaims in §3.3 are
  removed and the abstract/contributions are rewritten as in §3.4.
- **Honest novelty delta:** v1 → v2 is a substantial **implementation and
  hardening delta** (domain separation, full-transcript response, policy
  digest binding/recomputation, per-chunk HKDF keys + deterministic nonce +
  AAD, keyed manifest/receipt, signed ring-counter record, duress/decoy
  plumbing, fail-closed stores, pre-accept streaming verification, build-time
  issuer split, tests/vectors), but **no new cryptographic mechanism, no new
  security model, and no demonstrated non-obvious technical effect**. The
  specific protocol artifact and its reproducible tests are the real
  contribution; the "six mechanisms" are engineering composition of known
  art.

---

### Key code evidence index

| Mechanism | Primary code evidence |
|---|---|
| AOTBC | `core/v2/V2.kt:126-150,167-221`; `core/v2/HandshakeV2.kt:117,163,329-416,433`; `data/AotbcCollector.kt:35-136`; `ui/NfcScreen.kt:188-210,332`; `ui/LetheViewModel.kt:1253-1255,1324-1331`; `link/RealSessionV2.kt:346` |
| PCCP | `core/v2/PolicyV2.kt:28-129,137-299,310-317,497-566`; `core/v2/TransferV2.kt:68-95`; `link/RealSessionV2.kt:428-442`; `data/VaultStoreV2.kt:575-596` |
| FSKE | `core/v2/KeysV2.kt:53-64,76-90`; `core/v2/TransferV2.kt:61-65,731-766,805-820`; `data/VaultStoreV2.kt:309-315,607-613,853-859`; `core/KeySlot.kt:81-110` |
| TERA | `core/v2/TeraV2.kt:28-166`; `data/NfcRing.kt:84-119,138-173`; `data/TeraStore.kt:20-52`; `ui/NfcScreen.kt:256-325`; `ui/LetheViewModel.kt:903-926` |
| CoRDe | `core/v2/CoRDe.kt:19-77,140-232`; `data/CoRDeStore.kt:22-97`; `data/VaultStoreV2.kt:919-956,973-1034`; `ui/LetheViewModel.kt:629-777`; `ui/LetheUiState.kt:170-178`; `data/SealedKeySlotStore.kt:278-312` |
| External issuer | `core/v2/KeysV2.kt:104-189`; `data/PocIssuer.kt:21-107`; `tools/issuer_cli.py`; `docs/STATUS.md:25,57-58`; `docs/REVIEW_V2_FINAL.md:229` |
| v2 hardening | `core/v2/TapV2.kt:34-60,118,208,244-285`; `core/v2/TransferV2.kt:100-176,325-467,587-671`; `data/SealedKeySlotStore.kt:30-46,54-81,291-312,317-327`; `data/KeystoreCrypto.kt:30-85,88-114`; `link/RealSessionV2.kt:525-556` |
| Evidence limits | `verification/tamarin/lethe_v2.spthy:4-6`; `docs/THREAT_MODEL_V2.md:3-11`; `docs/STATUS.md:56-70`; `docs/HARDWARE_TEST_GUIDE.md:7`; `docs/REVIEW_V2_FINAL.md:7,201,262` |
