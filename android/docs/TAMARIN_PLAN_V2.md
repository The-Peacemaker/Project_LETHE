# LETHE v2 — Tamarin Verification Plan

Status: **DRAFT MODEL EXISTS — NOT MACHINE-CHECKED. No lemma has been proved.**
`verification/tamarin/lethe_v2.spthy` is a syntax-oriented draft written
against the Tamarin multiset-rewrite syntax; it has **not** been parsed,
type-checked, proved or falsified because `tamarin-prover` was unavailable in
the build environment. `run.sh`/`Makefile` exit with status 2 if the tool is
missing; no `output.txt` exists. Nothing in the paper, README, UI, patent
disclosure or claim ledger may say "formally verified", "Tamarin-proven", or
"machine-checked" until the model runs under a pinned Tamarin version and all
intended lemmas are verified (or failures are reported honestly).

**Audit note (2027-01-01):** this is a draft plan/model only; no lemma has been
proved, and no game-based computational definitions or reductions exist
anywhere in the project (`AUDIT_SUMMARY_V2.md`). The model does not attempt to
prove AOTBC spoofing resistance, TERA clone prevention, CoRDe
indistinguishability, issuer trust-anchor validity, or plaintext erasure.

## 1. Scope

Symbolic (Dolev–Yao) model of the **implemented v2 protocol core** as
specified in `docs/PROTOCOL_V2.md` and implemented in `core/v2/*.kt` (plus the
wired app-layer state machines abstracted in §3.7–§3.9):

- provisioning: issuer key, ring (`owner_id`, `device_pub`, `recovery_hash`,
  issuer signature), TERA record at counter 0; issuer private key offline /
  verifier pins public key only;
- Tap1/Tap2 with domain-separated canonical bytes, full-transcript response,
  audit order, freshness, replay FIFO (bounded abstraction), mandatory
  sender-reported AOTBC heuristic (`meta.aotbc` required, `trust_score` range
  and score consistency, threshold 0.7, excluded from KDF; note the model
  abstracts sender-reported values as a pass/fail tag and cannot establish
  physical-tap or relay security);
- X25519 key agreement + HKDF-SHA256 key schedule (master, manifest, receipt,
  per-chunk HKDF subkeys; not forward-secret — master is retained wrapped in
  the KeySlot);
- sealed flight frames: deterministic nonce, 164-byte AAD, AEAD, manifest
  MAC, receipt MAC, streaming staged verification and atomic open;
- PCCP envelope: policy set, signature, session binding, policy-digest
  recomputation, enforcement order, multi-policy selection, time predicates
  (future `not_before` accepted at receipt, applied at view without
  consuming/destroying the slot; expired signed policy destroys the slot;
  app-enforced view gate, not cryptographic time-lock);
- KeySlot key-destruction state and view counter (abstract state machine;
  plaintext viewer cache is outside the model);
- TERA counter state machine (owner self-attest, peer pin, TOFU first contact,
  equal counters accepted; device-signed not issuer-signed; missing/invalid
  record rejects the NFC read in the UI — no `attestation=false ⇒ score cap`
  path exists);
- CoRDe branch (real/duress PIN classification with constant-work evaluation
  of both PBKDF2 verifiers, real-slot destruction except the single designated
  decoy including orphan `.slot` sweep, decoy **exposed/filtered not
  auto-opened**, corrupt-state fail-closed; procedural, not undetectable).

**Out of model:** Android Keystore internals, BouncyCastle/JCE code, memory
wiping, NFC RF/NDEF framing, TCP framing, JSON parser implementation,
PBKDF2 guessing cost, canonical JSON edge cases beyond injectivity, side
channels, physical relay, NIST sanitisation, UI coercion study. These are
computational or implementation assumptions, listed in §6. The draft's actual
abstractions are narrower than this full scope and are documented in
`verification/tamarin/README.md` (bounded 3-tick time, ideal nonce token
instead of 128 FIFO, primary policy + empty list, `max_views = 1`, AOTBC as
pass/fail tag, etc.).

## 2. Cryptographic equations (symbolic)

Use Tamarin built-ins where possible (`signing`, `hashing` for
Ed25519/SHA-256; `diffie-hellman` for X25519) and a custom `[functions]`
block for HKDF, AEAD, HMAC, PBKDF2 and canonical encoding. Suggested
equations (uninterpreted functions with no inverse for HKDF/HMAC; the
attacker cannot invert):

```
functions: hkdf/3, aead_enc/4, aead_dec/4, hmac/2, pbkdf2/3,
           canon/1, lp/1, be32/1, be64/1, policy_digest/1, select_policy/3

equations:
  aead_dec(aead_enc(k, n, m, aad), k, n, aad) = m   // exact key/nonce/aad
  // hmac verification: equality of recomputed tag (or check/3 helper)
  // hkdf, hmac, pbkdf2: no destructor equations -> one-way/PRF assumption
```

For Ed25519/X25519 prefer built-ins: `signing` gives
`verify(sign(m, sk), m, pk(sk)) = true` with unforgeability;
`diffie-hellman` gives `dh(x, g^y) = dh(y, g^x)`. Model zero/low-order
rejection as a rule precondition (`peer_pub ≠ g^0`, `shared ≠ g^0`), since
built-in DH has no small-order points; state that X25519 cofactor/zero
checks are assumed and separately tested (`attack13`, `reference_v2.py`).
`[builtins: signing, hashing, diffie-hellman]`.

## 3. Rules (planned/drafted)

Names are proposed labels; each rule maps to a code path. `!` facts are
persistent, linear facts carry session state. The draft in
`verification/tamarin/lethe_v2.spthy` implements a subset and has not been
parsed; exact syntax is to be validated with the tool.

### 3.1 Setup and provisioning

```
GenerateIssuer:   [ Fr(~isk) ] --> [ !IssuerKey(~isk), !IssuerPub(pk(~isk)) ]

ProvisionDevice:
  [ !IssuerKey(~isk), Fr(~sk), Fr(~oid), Fr(~rc) ]
  --[ DeviceProvisioned(pk(~sk), ~oid) ]-->
  [ !DeviceKey(~sk, pk(~sk)),
    !Ring(~oid, pk(~sk), h(~rc), sign(<~oid, pk(~sk), h(~rc)>, ~isk)),
    !Tera(pk(~sk), '0', ...), !LocalCounter(pk(~sk), '0') ]

ProvisionWithAttackerKey: [ !IssuerKey(~isk), In(pkEvil) ] --> [ !RingEvil(...) ]
CompromiseDevice:  [ !DeviceKey(~sk, pk) ] --[ CorruptDevice(pk) ]--> [ Out(~sk) ]
```

The release/verifier build (pinned issuer public key, no factory seed) is a
build/deployment property outside the symbolic model; model the issuer key as
uncompromised and ring provisioning as a trusted factory event.

### 3.2 Tap1 and audit

```
SenderTap1:
  [ !DeviceKey($skA, pkA), !RingA(oidA, pkA, ...), !RingB(oidB, pkB, ...),
    Fr(~ephA), Fr(~nonceA), Fr(~chall), Fr(~sid), Fr(~tsA), Fr(~aotbc) ]
  let canon1 = canon(<'LETHE-TAP-v2','tap1','A',ringA,g^~ephA,~nonceA,~chall,
                      meta('A','B',~sid,~tsA,aotbc_score(~aotbc)),'null'>)
      sig1   = sign(canon1, $skA)
  --[ Tap1Sent(pkA,pkB,~sid,~chall,g^~ephA,~nonceA,sig1,canon1) ]-->
  [ Out(<'tap1',ringA,g^~ephA,~nonceA,~chall,meta1,sig1>),
    SenderState($skA,pkA,pkB,~ephA,~sid,~chall,~nonceA,canon1) ]

ReceiverAuditTap1:
  [ In(<'tap1',ringA,ephA,nonceA,chall,meta1,sig1>),
    !IssuerPub(ipk), !DeviceKey($skB,pkB), !RingB(...), !ReplayState(rset) ]
  --[ EqVerify(verify(sig1,canon1,pkA)),
      RingVerify(verify(ringSig,<oidA,pkA,h(rcA)>,ipk)),
      Freshness(|now - tsA| <= 60), NonceNotSeen(nonceA),
      AddrCheck(receiver='B'),
      AotbcPresent(meta1), AotbcGate(score >= 0.7),
      AotbcNoKdf(meta1) ]-->
  [ ReceiverState($skB,pkB,pkA,ephA,chall,nonceA,sid,tsA,meta1),
    ReplayState(remember(rset,nonceA)) ]
```

Audit order appears in rule premises/actions; the security lemmas do not
depend on ordering except that nonce remembering happens only on the success
path (as in `HandshakeV2.audit`). `meta.aotbc` is mandatory and the score is
recomputed from components; the draft models AOTBC as a pass/fail gate tied
to `!AotbcPass('ok')` and does not model the numeric formula or physical
measurement authenticity.

### 3.3 Tap2 and full-transcript response

```
ReceiverTap2:
  [ ReceiverState($skB,pkB,pkA,ephA,chall,nonceA,sid,tsA,meta1),
    Fr(~ephB), Fr(~nonceB), Fr(~tsB), Fr(~aotbcB) ]
  let tap1Hash = sha256(canon1)
      respCanon = canon(<'LETHE-RESPONSE-v2',tap1Hash,chall,'B',ringB,sid>)
      resp      = sign(respCanon, $skB)
      canon2    = canon(<'LETHE-TAP-v2','tap2','B',ringB,g^~ephB,~nonceB,
                         chall,meta2,resp>)
      sig2      = sign(canon2, $skB)
  --[ Tap2Sent(pkA,pkB,sid,chall,resp,sig2),
      RespSigned(pkA,pkB,tap1Hash,chall,sid) ]-->
  [ Out(<'tap2',ringB,g^~ephB,~nonceB,chall,meta2,sig2,resp>), ReceiverKeyState(...) ]

SenderComplete:
  [ SenderState(...), In(<'tap2',ringB,ephB,nonceB,chall2,meta2,sig2,resp>),
    !DeviceKey($skA,pkA), !RingB(...) ]
  --[ EqVerify(sig2,canon2,pkB),
      EqVerify(resp,respCanon(tap1Hash,chall,'B',ringB,sid),pkB),
      SessionMatch(sid), ChallengeMatch(chall2,chall),
      PeerLabelMatch('B'), Freshness2, ReplayCheck2, AotbcGate2,
      HandshakeComplete(pkA,pkB,sid,chall,ephA,ephB,nonceA,nonceB) ]-->
  [ SenderKeyState(pkA,pkB,sid,ephA,ephB), ReplayState(remember(...,nonceB)) ]
```

**Modelling trap:** `resp` must be part of `canon2` (as in `TapV2.canonV2`,
where `response` is appended to the signed bytes). If Tap2 is modelled
without signing `resp`, the "response transcript swap" attack
(`attack12_responseTranscriptSwapRejected`) is missed. Peer-ring pinning from
NFC is modelled as a trusted out-of-band `PinRing` event (the implementation
enforces it in `RealSessionV2` and the UI).

### 3.4 Key schedule

```
DeriveKeys:
  [ KeyState(pkA,pkB,sid,ephSelf,ephPeer) ]
  let shared   = dh(ephSelf, g^ephPeer)
      master   = hkdf(shared, sid, 'LETHE:v2:master')
      manifest = hkdf(master, sid, 'LETHE:v2:manifest')
      receipt  = hkdf(master, sid, 'LETHE:v2:receipt')
  --[ KeyDerived(pkA,pkB,sid,master,manifest,receipt) ]-->
  [ !SessionKeys(pkA,pkB,sid,master,manifest,receipt) ]

UseChunkKey:
  [ !SessionKeys(...,master,...), Fr(~i), Fr(~total) ]   // i < total side condition
  let ck = hkdf(master, sid, <'LETHE:v2:FSKE', ~i, ~total>)
  --> [ ChunkKey(ck) ]
```

Chunk keys are derived on demand, not stored (matches `KeysV2.chunkKey` and
per-chunk wipe in `TransferV2`). Empty flights have zero frames and are
covered by `invariant12`/reference tests, not a Tamarin lemma. Vault
create/ingest additionally check the manifest-key schedule in implementation
(emulator-tested); the symbolic model assumes the schedule equation.

### 3.5 Flight frames, AAD, FSKE, manifest, receipt

```
SenderSealChunk:
  [ !SessionKeys(pkA,pkB,sid,master,manifest,receipt),
    Fr(~pt), Fr(~i), Fr(~total), In(policySet), In(filename) ]
  let ck    = hkdf(master, sid, <'LETHE:v2:FSKE', ~i, ~total>)
      nonce = <sid_prefix(sid), ~i, 'zero32'>          // deterministic
      aad   = <'LETHE:v2:AAD',sid,pkA,pkB,policy_digest(policySet),
               sha256(filename),~i,~total>
      c     = aead_enc(ck, nonce, ~pt, aad)
      frame = <'0x02', nonce, c>
  --[ Sealed(pkA,pkB,sid,~i,~total,~pt,aad,c) ]-->
  [ Out(frame) ]

ReceiverStageAndAccept:
  [ In(frame), In(envelope), !SessionKeys(pkA,pkB,sid,master,manifest,receipt),
    !PolicyState(...), !EnvelopeCheck(...) ]
  --[ StageVerify(...), ManifestVerify(hmac(manifest,<'LETHE:v2:manifest',sid,size,total,digest>)),
      ReceiptSent(hmac(receipt,<'LETHE:v2:receipt',sid,manifestMacHex,size>)) ]-->
  [ ReceiverAccepted(pkA,pkB,sid,pt) ]
```

`aead_dec(aead_enc(ck,n,m,aad),ck,n,aad)=m` means a modified/reordered/
cross-context frame cannot yield plaintext. Manifest MAC covers
`<domain, sid, size, total, digest>`; receipt MAC covers
`<domain, sid, manifestMacHex, size>` (matches `TransferV2.manifestMac`,
`receiptMac`). AAD is a single macro used by both seal and open rules.
Streaming `verifyStaged(File)` and the pre-accept discard-sink pass are
implementation properties abstracted by `StageVerify`.

### 3.6 PCCP envelope

```
SenderSealEnvelope:
  [ !DeviceKey($skA,pkA), In(policySet), In(manifestMac), In(digest),
    In(size), In(total), In(sid), In(filename) ]
  let pd = policy_digest(policySet)
      unsigned = <'v2',filename,pkA,sid,pd,digest,manifestMac,size,total,policySet>
      sig = sign(<'LETHE:PCCP:v2',unsigned>, $skA)
  --[ EnvelopeSigned(pkA,sid,policySet,pd,sig) ]-->
  [ Out(<unsigned,sig>) ]
```

Verification/enforcement premises: `verify(sig, <'LETHE:PCCP:v2',unsigned>,
pkA)`; `env.session_id == sessionId`; **`env.policy_digest ==
policy_digest(decodedPolicySet)`** (now implemented in every
`PccpV2.enforcePolicy` overload and tested by `attack32`; the draft model
includes this check); `select_policy(policySet, viewerLabel, viewerPub) =
some(policy)`; `policy.max_views >= 1`; `not_before`/`expires_at` checks
against `now`; `policy.destruction = 'cryptographic_erasure'`.

Time-lock nuance: receipt/accept in `RealSessionV2` passes an effective
timestamp satisfying `not_before` so a future time-lock is accepted and
staged (expired/invalid policies still reject); view-time enforcement denies
`now < not_before` without consuming/destroying the slot; an expired signed
policy destroys the slot. The symbolic model should either model the two
phases explicitly (receipt-accept vs view-open) or state that policy
authorization is asserted at the view event; it must not claim that a
time-locked package is never staged.

### 3.7 KeySlot erasure state

```
CreateSlot:  [ Fr(~k), Fr(~pkg) ] --> [ KeySlot(~pkg,~k,views('0')) ]
OpenSlot:    [ KeySlot(~pkg,~k,views(v)), PolicyAllows(~pkg,v,now) ]
             --[ SlotOpened(~pkg,v) ]--> [ KeySlot(~pkg,~k,views(v+1)) ]
DestroySlot: [ KeySlot(~pkg,~k,views(v)) ] --[ SlotDestroyed(~pkg) ]--> [ ]
```

`~k` is never sent in any rule, so `erasure_no_key` asserts no
`KeyReleased(~pkg,~k)` after `SlotDestroyed(~pkg)`; `view_bound` bounds
`SlotOpened` by `max_views`. Optional: model Keystore wrapping as
`unwrap(wrap(k,wk),wk)=k` with `DeleteWrappingKey` rule and no inverse
without `wk`. Implementation evidence for erasure/view/time-lock behaviour is
in `VaultV2IntegrationTest` (emulator 15 tests); the symbolic model is an
abstract state machine.

### 3.8 TERA counter

```
TeraCreate0:
  [ !DeviceKey($sk,pk), !Ring(oid,pk,...) ]
  let rec = <'0x02',oid,ringHash,'0',sign(<'LETHE:TERA:v2','0x02',oid,ringHash,'0'>,$sk)>
  --[ TeraWritten(pk,'0') ]--> [ !Tera(pk,'0',rec), !LocalCounter(pk,'0') ]

TeraSelfAttest:
  [ !Tera(pk,c,rec), !LocalCounter(pk,c), !DeviceKey($sk,pk), !Ring(...) ]
  let c' = c + 1
      rec' = <'0x02',oid,ringHash,c',sign(<'LETHE:TERA:v2','0x02',oid,ringHash,c'>,$sk)>
  --[ TeraIncremented(pk,c,c') ]-->
  [ !Tera(pk,c',rec'), !LocalCounter(pk,c') ]

TeraPeerPin:
  [ In(rec), !Ring(oid,pk,...), !LastSeen(pk,last) ]
  --[ EqVerify(verify(sig(rec),preimage(rec),pk)), OwnerRingHashMatch(rec,ring),
      CounterNonDecreasing(counter(rec) >= last), TeraPinned(pk,counter(rec)) ]-->
  [ LastSeen(pk,counter(rec)) ]

TeraMissingOrInvalid: [ In(badTag), ... ] --[ AttestationFalse() ]--> [ ... ]
  // admission score capped at 0.6, below 0.7 threshold
```

`tera_monotonic`: `TeraIncremented(pk,c,c') ⇒ c' = c+1`; `tera_no_rollback`:
`TeraPinned(pk,c) ⇒ c >= last`. Add a `CompromiseCounterStore` rule to show
the honest limit (rolling back both tag and local counter is out of scope).
The draft uses a bounded three-value counter domain (`c0 < c1 < c2`) and
records that the real 8-byte counter overflow/boundary is tested in JVM, not
proved.

### 3.9 CoRDe branch

```
CordeSetup:
  [ Fr(~realPin), Fr(~duressPin), Fr(~saltR), Fr(~saltD), In(decoyId) ]
  --[ Eq(~realPin != ~duressPin), CordeEnabled() ]-->
  [ !PinVault(pbkdf2(~realPin,~saltR,120000),pbkdf2(~duressPin,~saltD,120000),decoyId) ]

CordeEnterPin:   // evaluate both verifiers unconditionally; duress wins if both match
  [ !PinVault(realHash,duressHash,decoyId), In(pin), !RealSlots(...) ]
  let realMatch   = pbkdf2(pin,saltR,120000) = realHash
      duressMatch = pbkdf2(pin,saltD,120000) = duressHash
  --[ PinEntered(pin), Eq(duressMatch) ]-->
  [ DuressBranch(decoyId), RealSlotsDestroyed(...), DecoyOpen(decoyId) ]

CordeRealPin:
  [ !PinVault(realHash,duressHash,decoyId), In(pin), !RealSlots(...) ]
  --[ Eq(realMatch), RealOpen(...) ]-->
  [ RealVaultOpen(...) ]
```

PBKDF2 is an injective one-way function; guessing is computational and out of
symbolic scope. The implementation evaluates **both** PBKDF2 verifiers
unconditionally (constant-work classification) and prefers DURESS over REAL
if both match; the model should represent both computations on the duress
path (at least symbolically as both matches being derived) rather than a
short-circuit duress-first check. `corde_duress_destroy`: `DuressBranch` ⇒
`RealSlotsDestroyed` before any `RealKeyReleased`; `corde_no_real_key`: no
`RealKeyReleased` after `DuressBranch`. Destruction covers every real
keyslot except the single designated `decoyId` including orphan slots;
corrupt CoRDe state fails closed (locked, classify NONE) in implementation
(emulator-tested). Post-review R1: disabling CoRDe/vault lock from Settings
requires re-entering the real PIN (`LetheViewModel.disableCoRDe`; duress/
wrong PIN rejected without disabling/unlocking); this UI/ViewModel guard is
outside the symbolic model (implementation evidence; JVM 85/85 re-run after
R1; instrumentation 39/39 recorded before R1; lint 0 errors; release seed
scan hits=[]). Indistinguishability is only weakly modelled (same visible
events as a normal decoy open); do not claim zero-knowledge or a UI coercion
study.

## 4. Lemmas (planned; exact syntax to be written/validated with the model)

```
executable:        exists-trace "Ex ... HandshakeComplete(...)"

agreement_A:       All pkA pkB sid chall ephA ephB nA nB #i.
                   HandshakeComplete(...) @ i
                   ==> (Ex #j. Tap1Sent(...) @ j & j < i & unique-run condition)

agreement_B:       All ... Tap2Sent(...) @ i ==> (Ex #j. HandshakeComplete(...) @ j & j < i)

secrecy_master / secrecy_manifest / secrecy_receipt / secrecy_chunk:
                   not (Ex ... K(key) @ i & not CorruptDevice(pkA) & not CorruptDevice(pkB))

aead_integrity:    ReceiverAccepted(pkA,pkB,sid,i,total,pt,aad,c) @ i
                   ==> (Ex #j. Sealed(pkA,pkB,sid,i,total,pt,aad,c) @ j & j < i)

no_frame_reorder:  accepted index i implies sealed index i (distinct-index lemma)

manifest_binding:  ManifestVerified(pkA,pkB,sid,size,total,digest,mac) @ i
                   ==> (Ex #j. EnvelopeSigned(pkA,sid,policySet,digest,mac,size,total) @ j & j < i)

policy_authorization: PlaintextReleased(pkA,pkB,sid,viewer,pkV) @ i
                   ==> (Ex #j policy. EnvelopeSigned(pkA,sid,policySet,...) @ j & j < i
                        & PolicyAllows(policySet,viewer,pkV,now(i)))

policy_tamper:     not (Ex ... PolicyTampered(...) & PlaintextReleased(...))

replay_reject:     accepted nonce was never previously accepted (bounded FIFO)

freshness:         TapAccepted(pkA,pkB,ts) @ i ==> |now(i) - ts| <= 60

erasure_no_key:    not (Ex pkg k #i #j. SlotDestroyed(pkg) @ i & KeyReleased(pkg,k) @ j & j > i)

view_bound:        SlotOpened(pkg,v) @ i ==> v < max_views(pkg)

tera_monotonic:    TeraIncremented(pk,c,c') @ i ==> c' = c + 1

tera_no_rollback:  TeraPinned(pk,c) @ i ==> c >= last(pk,i)

corde_classify / corde_duress_destroy / corde_no_real_key
corde_observational   // optional weak diff-equivalence for decoy path
```

Signatures/actions must match the written rules; the above specifies intent,
not runnable `.spthy` syntax. The draft's README lists the intended lemma
names; none has been checked.

## 5. Proof strategy and known difficulties

1. **AAD binding.** `aead_dec` needs the exact AAD term; seal and open must
   build it identically (field order, both pubkeys, policy digest, filename
   hash, index, total). Define one `aad(...)` macro used everywhere and add
   an `executable` sanity lemma that a normal flight opens.
2. **Multi-policy selection.** Tamarin handles ordered lists poorly. Model a
   bounded number of policies (primary + up to 2 extras) with explicit
   selection rules, or an uninterpreted `select_policy` with a rule that it
   returns a matching member. Do not claim unbounded policy-list generality
   from a bounded model. The current draft models only the primary policy
   plus `'nil'` and restricts `max_views` to `'1'`; the real UI exposes
   additional policies and views 1/2/3/5 (core/vault tests cover selection).
3. **Counter nonces and FSKE.** Nonces are tuples (easy); chunk-key
   distinctness needs `i`, `total` as distinct public terms and distinct
   info constructors. Because HKDF is uninterpreted, distinct `info` terms
   must not collapse under Tamarin's equational theory — verify with
   `executable` and an inequality lemma.
4. **Bounded replay FIFO.** Model a small FIFO (2–3 entries) to expose the
   bounded-memory limit, or an unbounded set for the ideal lemma and state
   the 128 bound separately. Do not claim replay resistance after eviction
   within the 60 s window. The draft uses an ideal single-use nonce token;
   the 128 FIFO is not modelled.
5. **Time.** No real clock in Tamarin: use a linear `Time(t)` fact advanced
   by a rule, or an oracle `now()` with `TimeBefore` actions. Freshness,
   `not_before`, `expires_at` become inequalities; clock rollback is a
   corruption rule/out-of-scope note. The draft uses a bounded three-tick
   domain (`t0 < t1 < t2`) with `Near`/`Le`; real 60-second arithmetic and
   time-lock receipt-vs-view phases are not modelled (covered by JVM/emulator
   tests).
6. **Android abstractions.** KeySlot deletion, Keystore wrapping, replay
   snapshot, TERA local counter and CoRDe wiring are abstract state machines.
   State explicitly that proofs concern the symbolic state machine, not the
   Android implementation; implementation evidence is tests/instrumentation
   (85 JVM, 39 emulator instrumentation).
7. **Canonical JSON.** Model `canon(...)` as injective; cross-language
   vectors are the implementation evidence. JSON parser ambiguities are an
   implementation note, not a Tamarin result.
8. **Policy-digest recomputation (now implemented).** `PccpV2.enforcePolicy`
   recomputes `policy_digest(env.policy, env.policies)` and compares it to
   `env.policyDigest` in every overload; `attack32` covers mismatch. The
   model/draft includes this check; the proof should keep it explicit so
   `policy_authorization` and `Session_Policy_Bind` do not rely on a
   malicious sender signing a mismatched digest.
9. **CoRDe indistinguishability.** Full `diff-equiv` for decoy vs normal
   open is ambitious; start with trace lemmas (`corde_duress_destroy`,
   `corde_no_real_key`, `corde_classify`), then a small diff-equivalence
   model. Trace lemmas alone are not coercion resistance. Model both PBKDF2
   verifier evaluations unconditionally (constant-work implementation) and
   the single-designated-decoy/orphan-sweep rule at trace level.
10. **Scale.** Use `--prove` per lemma, `-D` for diff mode, and split
    theories (`lethe_v2_core.spthy`, `lethe_v2_tera.spthy`,
    `lethe_v2_corde.spthy`) if needed. Record Tamarin version and runtime.

## 6. Assumptions and what is *not* proved

- Symbolic crypto only: Ed25519 EUF-CMA, X25519 CDH + zero checks, HKDF/HMAC
  PRF, AES-GCM INT-CTXT; no computational reduction.
- `canon` injective; hash/KDF outputs independent unless equations identify
  them.
- Issuer/device keys uncompromised except explicit corruption rules;
  app-private storage not writable by the network attacker; issuer private
  key offline and verifier-only build assumed (release seed-free build is an
  artifact check, not a proof).
- `now` trusted; Keystore deletion is an atomic destroy transition; receiver
  app cooperates (executes policy/KeySlot/TERA/CoRDe rules).
- Not proved: memory wiping, side channels, AOTBC measurement authenticity
  or physical relay/distance, physical NFC/NDEF/NTAG215, Android/JCE
  implementation correctness, PBKDF2 guessing cost, DoS/liveness, flash
  sanitisation, post-quantum security, strong CoRDe indistinguishability/UI
  coercion study, production issuer custody.
- A passing run establishes properties **for the symbolic model only**,
  under the stated assumptions.

## 7. File layout and make targets

Actual draft layout in the tree (relative to `android/`):

```
verification/
  README.md                     # index + evidentiary status (DRAFT, not checked)
  tamarin/
    lethe_v2.spthy              # draft multiset-rewrite theory (setup, taps, keys, flight, policy, slot, TERA, CoRDe)
    README.md                   # scope, assumptions, expected lemmas, how to run, status ledger
    run.sh                      # detects tamarin-prover, runs --prove, tees output.txt; exits 2 if missing
    Makefile                    # verify, executable, check, clean targets with missing-tool detection
    # output.txt                # only produced by a real Tamarin run; intentionally absent
```

Suggested future split if the single draft grows too large:
`lethe_v2_core.spthy`, `lethe_v2_tera.spthy`, `lethe_v2_corde.spthy` plus
`results/` for proof outputs/timings/lemma status. Existing Make targets:

```
TAMARIN ?= tamarin-prover
verify:
	$(TAMARIN) --prove --output=results/lethe_v2.txt tamarin/lethe_v2.spthy

verify-diff:
	$(TAMARIN) --prove -D=diff --output=results/lethe_v2_corde.txt tamarin/lethe_v2_corde.spthy

executable:
	$(TAMARIN) --prove=executable tamarin/lethe_v2.spthy

clean:
	rm -rf results/*.txt results/*.spthy
```

(Check `verification/tamarin/Makefile` for the exact current targets; it uses
the single draft theory and a missing-tool exit.)

## 8. Execution steps

1. Pin Tamarin version (e.g., 1.8.x) and record in
   `verification/tamarin/README.md`.
2. Install/obtain `tamarin-prover`; run `./run.sh` or `make verify` from
   `verification/tamarin/`. First parse/type-check the existing draft
   `lethe_v2.spthy`; fix syntax/type errors without weakening lemmas, then
   run `executable` and sanity lemmas.
3. Validate the draft against the implemented fixes: policy-digest
   recomputation, mandatory AOTBC gate, time-lock receipt/view semantics,
   single-decoy CoRDe branch with constant-work classification and
   fail-closed corrupt state, TERA missing-record cap, streaming staged
   verification abstraction.
4. Run all proofs; store raw output/timings under `results/`; record
   verified/falsified per lemma and any bounded limits used (3-tick time,
   ideal nonce token, primary-only policy, max_views=1).
5. If a lemma fails, report the counterexample trace rather than weakening
   the claim silently; fix the model or protocol and re-run.
6. Only after a clean run: update `SECURITY_V2.md`, `THREAT_MODEL_V2.md`,
   `PAPER_NOTES_V2.md`, `PATENT_DISCLOSURE_V2.md`, `EVALUATION_PLAN_V2.md`
   and the claim ledger with wording like "Tamarin verifies P1–P7 for the
   symbolic model under assumptions A1–A5 (commit X, Tamarin version Y);
   CoRDe trace properties verified; computational security and Android
   implementation not verified."

## 9. What must not be claimed until proofs run

- "Formally verified", "Tamarin-proven", "machine-checked", "proven secure".
- Any lemma name as a result (e.g., "injective agreement is proved").
- That the draft model has been parsed/type-checked by Tamarin (it has not).
- That the symbolic result covers the Android app, Keystore, NFC, JSON
  parser, BouncyCastle or Python reference.
- That CoRDe is "indistinguishable" or "coercion-resistant" beyond the weak
  trace properties actually proved.
- That AOTBC is "relay-resistant" (not modelled as a physical property).
- That TERA "prevents cloning" (only monotonic/rollback lemmas are modelled).
- That the model is complete over unbounded policy lists, unbounded replay
  memory, real time, or physical hardware.
