# LETHE v2 — Internal AI-Assisted Security & Conformance Review (Final; historical pre-audit sections + superseding post-audit verdict)

**Provenance correction:** this is an **internal AI-assisted review**, not an independent human/third-party audit. The delegated review subagents used the same provider/model family as the implementation (`tokenharbor/deepseek-v4.1-flash-1214`) in separate contexts; there is no human reviewer identity, affiliation or signature. See `AGENT_LOG.md`. Do not cite as "independent review" in papers/patents.

**Document status:** §§1–6 are the **historical pre-remediation review** (they contain stale counts/hashes and the older PASS WITH FIXES/High findings; kept as an audit trail). §§7–8 are the post-fix re-review and R1 close-out (historical verdict PASS). **§9 supersedes all earlier verdicts** with the post-adversarial-audit consolidated verdict: **PASS WITH FIXES after remediation; remaining accepted limitations listed**. The five adversarial audit reports (`AUDIT_*.md`) are separate evidence documents, kept intact.

**Review date:** 2027-01-01
**Scope:** `android/` v2 Android app (`com.projectlethe.app`, versionName 2.0.0), Kotlin v2 core, data/link/UI layers, Python reference/vectors, tests and docs.
**Method:** Read-only source audit (no code changes), comparison of `docs/PROTOCOL_V2.md` against `core/v2/*.kt`, `tools/reference_v2.py` and integration call sites, inspection of built outputs/APK DEX, archived JUnit XML and lint report, and a fresh run of `tools/check_v2_reference.py`. Evidence was collected on the live tree; note that `docs/TESTING.md`, `STATUS.md` and `HARDWARE_TEST_GUIDE.md` were being edited concurrently during this review (timestamps 15:23–15:27), so doc line numbers were re-checked at the end.

**Historical verdict (superseded by §9): PASS (after R1 close-out — see §8; historical verdicts were PASS WITH FIXES before H1–H4 remediation and before the R1 PIN gate).** The later adversarial audit found remaining overclaims and bugs; use §9 / `AUDIT_SUMMARY_V2.md` for the current status, not this header.

> Historical summary (pre-audit): the v2 cryptographic core was byte-for-byte conformant to `PROTOCOL_V2.md` and the Python reference (vectors 14/14, 26 invariants + 32 attacks, 33/33 Python checks). No Critical issue was found in the cryptography, wire formats, key schedule, AEAD/AAD, manifest/receipt MACs, PCCP signature/policy binding, TERA format, or the pre-accept GCM pass. At the time of the initial review several **High** integration/product issues remained in CoRDe duress handling, time-lock delivery, and the release issuer split; those specific findings were later fixed, but the adversarial audit then found further issues and overclaims (see §9).

---

## 1. Verified state of tests, builds and counts

> **Historical (pre-remediation) section — superseded.** The vector hash (`bac29aad…`), APK sizes/hashes, instrumentation "37 methods compile, not run" and other values below are stale 2027-01-01 early-review values retained as an audit trail. See §7/§8 for later re-review evidence and TESTING/STATUS for the current synced post-audit-remediation counts/hashes.

| Item | Claim checked | Observed | Result |
|---|---|---|---|
| JVM unit tests | 85 pass | Archived XML: `CoreProtocolTest` 4, `DataV2Test` 7, `RealSessionTest` 3, `RealSessionV2Test` 10, `V2ProtocolTest` 58, `V2SelfTestTest` 3 = **85/85**, 0 fail/error/skip | **Matches** |
| v2 core | 58 (26 invariant + 32 attack) | Source has 26 `invariant*` + 32 `attack*`; XML 58/58 | **Matches** |
| Self-test/attack/vector | 22 / 30 / 14 | `V2SelfTestTest` XML output shows 22/22, 30/30, 14/14; selftest source has 22/30/14 checks | **Matches** |
| Session / data / v1 legacy | 10 / 7 / 7 | `RealSessionV2Test` 10, `DataV2Test` 7, `CoreProtocolTest` 4 + `RealSessionTest` 3 | **Matches** |
| Python reference | 33/33 | Re-ran `python tools/check_v2_reference.py` → `33 passed, 0 failed` | **Matches** |
| Vectors | 3 identical copies, 816,305 B, SHA-256 `bac29aad…ea04` | All three files identical length/hash | **Matches** |
| Lint | 0 errors | `app/build/reports/lint-results-debug.txt`: `0 errors, 13 warnings`; XML archived | **Matches (13 warnings)** |
| APKs | debug/release built | Both exist; debug 21,487,213 B, release 14,848,003 B. Actual SHA-256: debug `C208BD3E31F3CD7D08466114851F196F4BC9D97964E1258E73F366939DC30885`, release `116AA8E382E137D6229B544BCFE13A862714D651F4CB1AD806C8E311CA735BCE` | Sizes match; hashes fixed in `TESTING.md` during review but still stale in `STATUS.md`/`HARDWARE_TEST_GUIDE.md` (see L1) |
| Instrumentation | 37 methods compile, not run | Source `@Test` counts: 6+14+1 (v2=21) + 4+11+1 (v1=16) = 37; `app-debug-androidTest.apk` built; no v2 connected run recorded | **Matches (not executed)** |
| Hardware | pending | No result claimed; guide is a procedure | **Accepted pending** |

---

## 2. Conformance assessment (objective 1)

Verified correct against `PROTOCOL_V2.md` and `tools/reference_v2.py`:

- **Domain separation strings** (§0): all exact in `V2.kt` and Python.
- **Tap transcript §2 / response §2.1**: `canonV2` layout, LP encoding, ring/eph/nonce/challenge/meta, optional response; `TapCodecV2.canonicalResponse` binds `SHA256(canonV2(tap1)) || challenge || LP(receiver_id) || receiver_ring || LP(session_hex)`. Audit order matches §2.2. Full-transcript response is verified in `completeHandshake`.
- **AOTBC §2.2**: `round3`, duration/motion/retries/attestation formula, tolerance `< 0.0005`, threshold `0.7`, never a KDF input. Vectors 3, 12 and tests match Python.
- **Key schedule §3**: X25519 with all-zero peer/shared rejection; HKDF SHA-256 master/manifest/receipt with session salt; FSKE chunk info `FSKE || BE32(i) || BE32(total)`. Matches Python bytes (vectors 4).
- **Flight §4**: frame `0x02 || nonce(12) || BE32(len) || sealed`; nonce `session[0:4] || BE32(i) || BE32(0)`; 164-byte AAD with session/sender/receiver/policyDigest/filenameHash/index/total; exact chunk-length rules; trailing bytes/truncation rejected; manifest MAC and receipt MAC formulas match; `verifyStaged` discard-sink pass; `openFile` verifies size/digest/MAC then decrypts to temp and atomically renames. Vectors 7–10 match Python ciphertext/digest/MAC/frame bytes.
- **PCCP §5**: policy object fields/nulls, PythonJson canonicalization, `policyDigest`, signed preimage `LETHE:PCCP:v2 || 0x00 || JSON`, signature prefix/hex, integrity hash, manifest MAC, recipient selection (pub hex / wildcard), enforcement order. **Kotlin also recomputes policy_digest inside `enforcePolicy`** (stronger than the Python reference — see L3).
- **TERA §6**: 105-byte layout, preimage, device-key signing/verification, self-attest counter equality, peer-pin monotonic counter, `TeraStore` max-on-record. Wired into `NfcRing` (2 MIME records), `NfcScreen` (`WRITE_OWN`/`ATTEST_OWN`/`READ_VERIFY`/`READ_PEER`) and `VaultStore`/ViewModel pin path.
- **CoRDe §7 logic**: PBKDF2-HMAC-SHA256, 16-byte salt, 32-byte hash, 120k default, real/duress distinct, duress-first classification, pure verifier JSON. App-layer destruction/UI wiring exists.
- **Session/link §8**: Tap1/Tap2 over framed TCP, ring pin equality on both sides, envelope sender_pub pinned to NFC ring key, session binding, policy digest, manifest MAC/digest, every GCM tag verified before receipt ACK, receipt-key MAC verified by sender, staged ciphertext accepted into a local wrapped KeySlot.
- **Issuer ring §1**: 128-byte layout, issuer seal, recovery hash, `PocIssuer` uses BuildConfig factory flag/seed; release BuildConfig has `LETHE_FACTORY_MODE=false` and empty `LETHE_FACTORY_SEED_HEX`.

Noted conformance deviations (none are crypto breaks; see Low findings): Kotlin strict-decode is looser than Python for unknown tap meta / transport / envelope / policy fields and `trust_score > 1` when `aotbc` absent; Kotlin allows a zero-length GCM frame body then rejects it after decrypt (Python rejects structurally); TERA counter is limited to `Long.MAX_VALUE` vs Python uint64; Python `enforce_policy` does not recompute `policy_digest` while Kotlin does.

---

## 3. Findings

> **Historical pre-remediation findings (H1–H4, M1–M6, L*).** These were addressed in §§7–8 per the pre-audit review; the adversarial audit later found additional issues and overclaims (see §9 and `AUDIT_SUMMARY_V2.md`). The "PASS WITH FIXES" and "High remain" statements in §§3–6 are historical and superseded by §9.

Severity key: **Critical / High / Medium / Low / Nit**. Accepted/disclosed limits are separated in §5.

### Critical
**None found.** The v2 cryptographic core and wire protocol passed adversarial review and cross-language vectors.

### High

#### H1. CoRDe duress preserves every package with `is_decoy=true`, not the single designated decoy — real keys can survive duress
- **Where:** `app/src/main/java/com/projectlethe/app/data/VaultStoreV2.kt:931-962` (`destroyAllRealKeys`, skip at line 943 `if (meta.isDecoy) continue`), `:912-920` (`markDecoy` mutable flag), `ui/LetheViewModel.kt:596-648` (`enableCoRDe` only unmarks the *previous stored* decoy id, not other marked packages), `:651-674` (`disableCoRDe` only unmarks `oldDecoy`), `ui/VaultScreen.kt:618-637` (any package can be marked/unmarked at any time, including pre-existing stray marks).
- **Evidence:** `destroyAllRealKeys()` has no reference to `cordeStore.decoyId()`; it skips all packages whose unsigned metadata flag `isDecoy` is true. A user who marks two packages (or leaves a stale flag after changing/disable/re-enable, or has a stale flag from failed cleanup) causes **all** of them to survive duress, with their KeySlots live. `enableCoRDe` only clears `previousDecoy` (`ViewModel.kt:615-619`); `disableCoRDe` only clears `_ui.value.coRdeDecoyId` (`:654-657`), ignoring any other marked flags. Tests cover only one decoy (`VaultV2IntegrationTest.kt:355-383`).
- **Impact:** Violates “only the pre-designated decoy survives” and the §7 guarantee that duress destroys every real package KeySlot. Real package keys remain usable after the duress PIN.
- **Fix:** Make the authoritative source the single `PinVaultState.decoyId`: `destroyAllRealKeys` must destroy every slot whose id != designated decoyId (and reject/unmark any additional `isDecoy` flags); enforce a single decoy in `markDecoy`/`enableCoRDe` (clear all other flags transactionally); clear all flags on `disableCoRDe`; also enumerate `slots/` orphans (not only package dirs with meta) so a hidden/corrupt package dir cannot leave a live real slot. Add tests for two decoys, stale mark, disable/re-enable, orphan slot.

#### H2. CoRDe duress mode leaks real package metadata and visibly advertises duress/decoy markers
- **Where:** `ui/SettingsScreen.kt:142-145` (`"Decoy vault unlocked"` chip), `:153` (`Designated decoy` id shown), `:171-191` (`ui.packages.forEach` lists **all** packages, including real names/ids, not `visiblePackages`); `ui/SettingsScreen.kt:227` text; `ui/VaultScreen.kt:128` (`Decoy` chip on package card), `:205` (`CoRDe unlocked` chip), `:440` (`CoRDe decoy` chip in detail), `:618-637` (decoy designation card always displayed); `HARDWARE_TEST_GUIDE.md:228` explicitly documents Settings showing `Decoy vault unlocked`.
- **Evidence:** The declared behavior (`PROTOCOL_V2.md` §7: “UI shows the decoy as the ordinary vault”; `HumanReadable` in Settings: duress leaves only decoy visible/openable) is not met across screens. `HomeScreen`/`VaultScreen` filter via `LetheUiState.visiblePackages` during duress, but `SettingsScreen` reads `ui.packages` directly, exposing every real package's display name, id prefix, counts, and the designated decoy id. Decoy and duress states are also labeled on the Vault tabs. `ViewModel.kt:698-701` writes `"Duress PIN accepted..."` to the audit log, which is readable in Developer/Settings/logcat during the duress session.
- **Impact:** A coercer immediately sees that duress mode is active, sees the decoy designation, and can enumerate real package names/ids and vault count from Settings/audit log; the decoy concept is not presented as an ordinary vault, defeating the coercion-resistance UI property.
- **Fix:** In duress mode render a single consistent filtered view (`visiblePackages` / decoy-only) in every screen (Vault, Home, Settings, Transfer, Dev/Audit, package detail); hide all decoy/CoRDe/duress chips, decoy card/designation, and the CoRDe status row; remove/neutralize duress-specific audit entries and log lines (or withhold until a real-PIN session); do not expose `coRdeDecoyId` or all package names in Settings while `vaultDuress` is true. Add UI/instrumentation tests for duress mode across tabs.

#### H3. Time-locked policies (`not_before` in the future) cannot be delivered/accepted; feature and guide are wrong
- **Where:** `link/RealSessionV2.kt:425-438` (`PccpV2.enforcePolicy(..., clock(), sessionId)` during `runReceiver`, before staging/accept); `ui/LetheViewModel.kt:1194-1197` sets `notBefore = now + delay`; `HARDWARE_TEST_GUIDE.md:207` expects Phone B to “receive and accept” a +1/+5 min time-lock and only get `policy not yet valid (time-locked)` on view; `RealSessionV2Test.kt:562-590` (`timeLockedPolicyRejectedBeforeAccept`) instead asserts rejection before accept.
- **Evidence:** The receiver calls full `enforcePolicy`, which enforces `now < not_before` (`PolicyV2.kt:552-555`), at handshake/receipt time. Any positive delay in the UI (minimum 60 s) makes the receiver throw a `PolicyError` and abort before staging/ACK/accept, so the sender's transfer fails. This directly contradicts the UI (`TransferScreen.kt:311-323`, `:587` “Attempt access (time-locked)”) and the hardware guide. The JVM test encodes the buggy behavior, so the test passes while the product feature is unusable.
- **Impact:** Advertised signed time-lock (`not_before`) policy cannot be used for scheduled delivery over the real two-phone flow; all non-zero time-lock selections fail the transfer (availability/functional defect), while the docs/UI claim it works. It also prevents a receiver from accepting early and enforcing the lock at view time.
- **Fix:** Split policy checks: at receipt/accept verify signature, policy digest, session, recipient, destruction mode, digest/manifest MAC, and reject *already expired* policies, but do **not** reject a future `not_before` at receipt; enforce `not_before` (and re-check expiry) at `viewPackage`/attempt time as `VaultStoreV2` already does. Update `RealSessionV2Test` to assert future-`not_before` transfer succeeds, acceptance succeeds, view is denied before time and succeeds after. Update HARDWARE guide if semantics intentionally differ.

#### H4. Release APK still contains the documented test issuer private seed via `IssuerV2`/selftests, so release is not actually “no issuer private key”
- **Where:** `core/v2/KeysV2.kt:101-129` (`IssuerV2.TEST_ISSUER_SEED_HEX`, `testIssuerSeed`, `debugFactorySeed`, `provisionRing` hardcoded to test seed); selftests compiled into main `app/src/main/java/com/projectlethe/app/selftest/*` call `IssuerV2.provisionRing`; `app/build.gradle.kts:29-53` release sets `LETHE_FACTORY_MODE=false`/empty BuildConfig seed, but `IssuerV2` ignores BuildConfig; `ui/DeviceScreen.kt:128,340`, `ui/SettingsScreen.kt:299,309`, `docs/STATUS.md:52`, `docs/TESTING.md:114`, `docs/HARDWARE_TEST_GUIDE.md:26/61` claim release is verifier-only/no private seed.
- **Evidence:** Unzipped current `app/build/outputs/apk/release/app-release.apk`: `classes2.dex` contains the ASCII seed string `5e1f6b2a9c4d8e7f0a3b1c2d4e5f60718293a4b5c6d7e8f90123456789abcdef` (and `IssuerV2`/selftest classes). Release `BuildConfig` indeed has empty seed/false, but the core constant and `IssuerV2.provisionRing()` remain callable in release bytecode.
- **Impact:** The stated factory split (“release builds carry no issuer private key; ring provisioning disabled”) is false at the APK level. Although this is the documented, public, non-production test seed and release also pins the matching test public key (so it is not a production secret and anyone can already mint rings accepted by both builds), the claim in UI/docs/device screen is inaccurate and the release artifact still contains a working provisioning path. Do not claim verifier-only until the seed is removed from release bytecode.
- **Fix:** Move `IssuerV2` test seed/`provisionRing` and seed-dependent selftests into debug/test source sets (or have `IssuerV2` obtain the seed from `BuildConfig.LETHE_FACTORY_SEED_HEX` and require non-empty + debug), exclude seed-dependent selftests from release (or inject test seed only in debug), and add a build/CI check that greps release DEX/assets for the seed. Then update UI/docs. Note production issuer key generation/offline custody remains a separate open item.

### Medium

#### M1. CoRDe fails open when vault state is unreadable/corrupt
- **Where:** `data/CoRDeStore.kt:36-48` (`isEnabled()` catches any exception and returns `false`; `decoyId()` returns null); `ui/LetheViewModel.kt:127-174` (`refreshAll` uses `isEnabled()` to set `coRdeEnabled`/`vaultLocked`).
- **Evidence:** `PinVaultState.fromJson` throws on malformed JSON/hash in `load()`, but `CoRDeStore.isEnabled()` swallows it (`WARN` log) and returns `false`. `refreshAll` then sets `coRdeEnabled=false`, `vaultLocked=false`, exposing the vault with no PIN gate. Also `PinVaultState.fromJson` (`CoRDe.kt:108-131`) accepts missing/non-numeric `version` (`if (version is Number && version.toInt() != 2)`) and accepts enabled state with null decoy id (init only requires real/duress).
- **Impact:** Corruption/tamper of the CoRDe prefs silently disables the duress/PIN gate (fail-open). Malformed metadata should fail closed.
- **Fix:** Treat unreadable CoRDe state as enabled/locked/error (surface a fatal/locked state, never `false`); validate `version` is present and integer 2; require non-blank decoyId when enabled; add malformed-state tests.

#### M2. Duress/lock does not clear decrypted cache, pending receiver keys/staged ciphertext, or gate all tabs
- **Where:** `ui/LetheViewModel.kt:694-713` (duress branch calls only `destroyAllRealKeys()`; no `clearOpenedCache()`, no `cleanupTransferResources()`), `:724-736` (`lockVault` only resets UI flags), `data/VaultStoreV2.kt:738-743` (`clearOpenedCache` exists and is only invoked at app init/manual clear/delete); `ui/TransferScreen.kt`/`SettingsScreen.kt`/`DevScreen.kt` are not guarded by `vaultUnlocked`/`vaultDuress`.
- **Evidence:** Previously viewed real packages leave plaintext under `cache/opened/<id>`; a received-but-not-accepted package keeps `pendingReceived.masterKey`/`manifestKey` in memory and staged ciphertext under `cache/transfer-verify/...`; duress/lock does not wipe these. Transfer tab remains usable in duress mode (a pending received package can be accepted; it will be hidden from Vault but stored as `isDecoy=false`), and Settings/Dev tabs remain reachable (see H2). `clearOpenedCache` is only called in `AppContainer.init`, `clearOpenedCache` UI action, delete/clear.
- **Impact:** Real plaintext copies and pending session keys survive duress/lock until process death/manual clear; a coercer with app access can navigate non-vault tabs. Plaintext already viewed is out of scope per docs, but cached copies and in-memory pending keys should be cleared by duress/lock.
- **Fix:** On duress and lock call `vaultStore.clearOpenedCache()`, `cleanupTransferResources()` (wipe pending keys, delete staged dirs), clear `open` UI, and gate/disable Transfer/Settings/Dev sensitive content while locked/duress. Add tests.

#### M3. AOTBC can be bypassed by omitting `meta.aotbc` (trust_score used as supplied)
- **Where:** `core/v2/HandshakeV2.kt:372-404` (`audit`: only if `aotbcRaw != null` recompute/check formula; otherwise uses `trust_score` and only checks `< 0.7`); `link/RealSessionV2.kt:346` `receiverAotbc: AotbcInput? = null`; `PROTOCOL_V2.md` §2.2 documents absent-aotbc trust as “legacy/test path”.
- **Evidence:** A custom/older peer can send a signed Tap1/Tap2 with only `trust_score: 1.0` and no `aotbc`, and the app audited it as valid (`>= 0.7`). Product sender/UI always includes `aotbc`, and the receiver's own pin measurement is gated in ViewModel (`requirePinnedPeer`), but the core/receiver accepts a peer that simply omits measured components or sets `attestation: true` falsely (core trusts boolean, disclosed). Note also Kotlin does not enforce `trust_score <= 1.0` unlike Python.
- **Impact:** The “measured AOTBC admission gate” is not enforced against a non-cooperating peer; it is an admission heuristic by design, but the product should not accept unmeasured legacy metadata. Has no effect on Ed25519/X25519/confidentiality/identity.
- **Fix:** In the hardware/product flow require `meta.aotbc` present and schema-valid in `LetheDeviceV2.audit` (opt-in legacy mode only for tests), enforce `0 <= trust_score <= 1` and exact allowed meta keys matching Python, and consider binding a device-measured hardware attestation instead of a signed boolean (future). Add tests rejecting omitted aotbc.

#### M4. Plaintext CoRDe PINs held in `rememberSaveable` (activity saved state)
- **Where:** `ui/SettingsScreen.kt:54-55` (`realPin`, `duressPin`), `ui/VaultScreen.kt:283` (`pin`).
- **Evidence:** `rememberSaveable` stores the PIN strings in Android saved-instance-state (`Bundle`) so they can persist across activity recreation/process death, contrary to “plaintext PINs are never stored or logged” (Settings copy / `CoRDeStore` docs). Fields are cleared only on successful button click; navigating away or process death can leave them in saved state.
- **Impact:** Plaintext PIN exposure in saved-state/process memory/backup-like system state; low-to-moderate local privacy risk.
- **Fix:** Use `remember` (not `rememberSaveable`) and clear fields on dispose/screen exit; use a secure text field with `autofill`/screenshot considerations as desired. Never put PIN material in saved state.

#### M5. Duress classification timing differs from real/wrong PIN
- **Where:** `core/v2/CoRDe.kt:220-224` (`classify` checks duress first and returns; real PIN then computes duress + real PBKDF2; wrong computes both; duress computes only duress verifier). Python reference `tools/reference_v2.py:1669-1680` evaluates both hashes unconditionally.
- **Evidence:** PBKDF2 120k iterations makes one-vs-two-derivation timing observable (tens of ms). This adds to the obvious UI/status differences in H2. It does not reveal the PIN, but it distinguishes duress from real/wrong.
- **Impact:** Coercion-resistance side channel; a coercer with timing observation can tell duress was used.
- **Fix:** Evaluate both verifiers unconditionally and combine results constant-time (e.g., compute both hashes always, choose DURESS over REAL only after both comparisons), and keep UI indistinguishable (H2).

#### M6. Legacy/defense-in-depth: `viewPackage` self-authorizes from unsigned metadata when viewer identity omitted; ingest trusts supplied selectedPolicy membership
- **Where:** `data/VaultStoreV2.kt:511-515, 522, 567-571` (`viewerId ?: meta.receiverName`, `viewerPub ?: meta.receiverDevicePubHex`); `:743-875` `ingestReceivedPackage` accepts `received.selectedPolicy` if it equals any envelope policy without re-running `selectPolicy`/`enforcePolicy` for the receiver identity.
- **Evidence:** Product ViewModel passes `identity?.name`/`identity?.publicKey`, but any caller/tests omitting them enforce policy with cached metadata values (which are not signed) and decrypt using the stored slot key. Ingest trusts a `ReceivedPackageV2` object's selectedPolicy membership; normally produced by `runReceiver` which already enforced.
- **Impact:** Policy enforcement/slot destruction could be driven by stale/unsigned metadata for non-product callers; defense-in-depth gap only (local app-private metadata tamper requires app compromise, out of scope). Low/Medium.
- **Fix:** Require explicit viewer identity/public key in `viewPackage` and verify it matches the local device identity; require `ingestReceivedPackage` to re-run `PccpV2.enforcePolicy`/`selectPolicy` against `receiverName`/`receiverDevicePub` (enforcing digest/session/recipient/expiry/destruction; defer future not_before only if H3 resolved).

### Low / Nit

- **L1 — Docs/claims mismatch (current tree):**
  - `STATUS.md:23` and `HARDWARE_TEST_GUIDE.md:30,61` still quote old APK SHA-256 prefixes (`B2337DFF…`, `E2FD58DB…`) that do not match current APK files (`C208BD3E…`, `116AA8E3…`); `TESTING.md` was corrected during review. Sizes match. Update/remove stale hashes.
  - `docs/SECURITY_V2.md` is stale v1-era text: e.g. `:125` says TERA “not wired into NfcRing (currently one NDEF record)”, `:128` “no v2 app code” for CoRDe, `:137` “57 JVM tests”, `:282` “v1 ... v2 is a library/test layer”, `:312-319` factory split not gated/TERA not in NFC. This now contradicts code/STATUS; mark historical or update.
  - `docs/STATUS.md` deviation 12 says additional policies are “not reachable through the UI”, but `TransferScreen.kt:338-441` exposes add/remove extra policy; receiver selects primary because primary is pinned to peer key. Adjust wording.
  - `docs/STATUS.md` deviation 13 admits `SettingsScreen.kt:335` says “no network permissions” while `AndroidManifest.xml:10` declares `INTERNET` (needed for local TCP). Fix the UI text; also HOME/copy should distinguish local-only network use.
  - No `docs/test-results/v2-python.txt` or vector-hash file archived despite TESTING §8 commands; Python 33/33 verified but not archived as a log (xml/lint are archived).
- **L2 — UI “Key destroyed”/OpenDenied wording can overclaim slot unlink:** `VaultScreen.kt` around line ~555 claims “Wrapping-key deletion confirmed by absence check; slot file unlinked” whenever `slotStore.inspect` returns `DESTROYED`; `inspect` returns `DESTROYED` when wrapping key is absent even if a wrapped slot file remains (e.g., hardDelete key delete succeeded but file unlink failed/crash). `OpenOutcome.kt` denied card similarly says slot unlinked. Cryptographic erasure still holds if wrapping key absent, but “unlinked” is not always verified. Soften wording or confirm file absence in `inspect`.
- **L3 — Python/Kotlin strict-decode divergence (Kotlin looser):** Kotlin `TapCodecV2.fromJson`/`validateMetaStructure` do not reject unknown fields and do not bound `trust_score` to [0,1] when `aotbc` absent; `PccpV2.fromJson`/`PolicyV2.fromMap` do not reject unknown fields and `PolicyV2` constructor accepts `maxViews < 1` until enforce; `AotbcInput.fromMap` accepts integral Doubles for retries while Python `is_int` rejects; `TransferV2.parseFlightStream` permits `sealedLen == 16` (empty body) and rejects after decrypt; `TeraV2` counters capped at `Long.MAX_VALUE` vs Python uint64. Python `enforce_policy` does not recompute policy_digest (Kotlin does). Tighten Kotlin strict decode to Python/spec and fix Python reference digest check; add cross-language negative vectors.
- **L4 — Duress `PinVaultState.fromJson` version validation optional:** `CoRDe.kt:110-114` accepts missing or non-Number `version`, and enabled state without decoy id. Also `CoRDeStore` `isEnabled` fail-open is M1. Make version mandatory integer and decoy id required when enabled.
- **L5 — Replay persistence:** `ReplayStore.kt:16-18` ignores `.commit()` result and is unsynchronized; a disk-full/failed commit silently loses replay memory (replay possible after restart within 60 s window). Check commit result (surface warning/error), synchronize load/save, and test failure path.
- **L6 — Best-effort wipe gaps:** `RealSessionV2.kt` early Tap2 rejection after `bootstrapTap` returns before `completeHandshake` leaves `boot.ephemeral.privateKey` unwiped (e.g., lines 175-180 path); `KeySlot` object loaded on non-final views holds its own `keyBytes` copy until GC without explicit wipe; `SealedKeySlotStore.loadSlot`/`inspect` copies blobs/key then wipes blob but KeySlot copy persists per session. RealSession receiver `verifyStaged(keys, env, receiverPub, File)` (`TransferV2.kt:407-420`) reads the entire file into a `ByteArray` (up to `MAX_FLIGHT_BYTES=512 MiB`) — OOM DoS from a large accepted flight; stream from `FileInputStream` instead. Low/L.
- **L7 — NfcScreen UX/measurement:** `READ_PEER` sets `success=true` and displays verified info before `pinPeerRingV2` performs TERA last-seen rollback check; on rollback the screen is closed (`TransferScreen.kt:148-155`) and only a snackbar error is shown, so the success panel was transient/misleading. `pinPeerRingV2` records last-seen counter before validating AOTBC score (`LetheViewModel.kt:851-867`) — a failed/low-score read still advances the peer's monotonic last-seen. Retries reset by reopening the NFC screen (`retries` local state), so the “measured retries” input is user-resettable; honest-heuristic disclosure covers the general limit, but move rollback check/invoke before reporting success and gate `recordSeen` on complete pin success.
- **L8 — Decrypted temp during openFile:** `TransferV2.openFile` writes decrypted chunks to the temp destination before all later frame tags are checked (deleted on failure; not released/renamed until all tags pass). Since viewPackage first verifies full digest/MAC and pre-accept verified tags, product risk is low, but strictly “verify every tag before writing plaintext” would use a discard-sink pre-pass or only write after full verification.
- **L9 — Package detail `ciphertextHead` path built by string concatenation** (`VaultScreen.kt:724-733`); packageId normally validated/regex, but this helper bypasses `requireValidId`; use validated id / reject path separators. Local metadata tamper only.
- **L10 — Legacy v1 product-path cleanliness (verified):** Home/Transfer/Vault/Settings/Device only call v2 `RealSessionV2`/`VaultStoreV2`; no single-phone/ceremony screen; `RealSession.kt`, `VaultStore.kt`, v1 `core/*` and v1 selftests remain compiled in the app for legacy tests/comparison (dead code, not reachable from product nav). `LetheViewModel` only imports v1 `Transfer.sha256Hex` for the benchmark. Device/Fatal retain a **self** ring-import paste field (factory-provisioned own ring, verified under issuer + device key); there is no peer ring-paste fallback in the peer-pin flow (NFC+TERA is required; `requirePinnedPeer` blocks otherwise). This matches the disclosed design; consider moving v1 code to test-only source sets to reduce release bloat/confusion.
- **L11 — Settings “no network permissions”** see L1; `ui/DeviceScreen` “Provision new ring” factory-mode hidden in release UI (good), but `IssuerV2` seed remains in release code (H4).
- **L12 — Duress log line** (`LetheViewModel.kt:698-701`) writes a clearly labeled duress event to the persistent audit log; included in H2 fix (opsec leak if log inspected).

---

## 4. Test coverage adequacy and gaps (objective 4)

**Verified coverage is strong for core/session/data logic** (85 JVM tests, 33 Python checks, 14 cross-language vectors, 22 invariants, 30 attacks; instrumentation 37 compiled). Major v2 crypto requirements from §10 are covered: tampered AAD/chunk index/reorder/truncate, policy edit, time-lock, multi-policy, wrong recipient pub, wrong session, TERA rollback/replay, FSKE separation, manifest/receipt forgery, AOTBC cases, CoRDe classification, transcript domain separation, response binding, all-zero X25519, malformed frames. Pre-accept GCM rejection/deletion and replay across sessions are covered in `RealSessionV2Test`; vault erasure/CoRDe paths have instrumentation tests in tree.

**Notably uncovered / unexecuted (weaknesses relevant to this review):**
1. **All instrumentation is unexecuted** (37 methods): Keystore identity/wrapping, `VaultStoreV2` ingest/view/erasure/expiry/tamper/CoRDe and socket loopback have not been executed on device/emulator. The docs correctly disclose this; the security claims about AndroidKeyStore erasure and CoRDe destruction are therefore not runtime-verified.
2. **UI/ViewModel CoRDe duress path is untested**: no test for `unlockVault` DURESS → destroy → duress UI state, multiple/stale decoys, Settings leak, fail-open state, pending transfer cleanup, or plaintext PIN saved state. Existing `VaultV2IntegrationTest` covers only single-decoy `destroyAllRealKeys`.
3. **Time-lock contradiction is encoded in a passing test** (`timeLockedPolicyRejectedBeforeAccept`) rather than a product-flow test proving future not_before can be accepted then viewed after time.
4. **AOTBC omitted-`aotbc` / trust>1 bypass** not tested (only weak/mismatch/valid cases).
5. **Release artifact seed check** not in CI; release BuildConfig tests only assert debug values (`DataV2Test`), not absence of seed/issuer provisioning in release DEX.
6. **NFC/TERA/accelerometer hardware paths** untested physically (disclosed pending); `NfcRing`, `RingStore`, `TeraStore`, `CoRDeStore`, `AotbcCollector` have only compiled instrumentation tests (except pure variance/factory JVM checks).
7. **Malformed CoRDe state / version**, replay commit failure, OOM large-file verifyStaged, strict-decode cross-language negatives (unknown fields, trust>1, retries 1.0) are not covered.
8. **Docs/evidence**: `v2-python.txt`/vector hash not archived; STATUS/HARDWARE hash mismatch; SECURITY_V2 stale (L1).

---

## 5. Accepted / disclosed limits (not counted as bugs)

- Debug factory seed is public and release pins the same test issuer public key; production issuer custody/offline fresh keypair is explicitly future work (`STATUS.md` deviation 1; `PROTOCOL_V2.md` §1.1). (H4 is about the *release bytecode/claim*, not production key secrecy.)
- TERA detects stale/rolled-back tag copies at next self-attest/peer pin; it cannot prevent a simultaneous clone made before the next increment, does not replace device key, and tag tear/endurance/NTAG hardware are untested. No physical NAND sanitisation; crypto-erase style only; plaintext already viewed/exported out of scope.
- AOTBC is an admission heuristic, not distance bounding; inputs/`attestation` are sender-reported in core; score never KDF input; accelerometer missing defaults variance 1.0 and still can pass with TERA (score 0.84); retries resettable. Disclosed in STATUS/SECURITY_V2/HARDWARE.
- CoRDe is procedural: revealing the real PIN yields real vault; decoy plausibility is user responsibility; no anti-forensics. (H1/H2/M1/M2/M4/M5 are implementation defects/leaks beyond this honest limit.)
- No formal verification/Tamarin model, no post-quantum, no TEE/StrongBox claim, release debug-signed, AndroidKeyStore Ed25519 may be software and wrapping-key security level not exposed.
- `RealSessionV2` HELLO/READY are unauthenticated hints; labels are not cryptographic identity (ring key is). `expectedPeerName` is only a warning (`RealSessionV2.kt:203`), not a security binding; ring pin is enforced on Tap1/Tap2 and envelope sender_pub in both directions.
- v1 core/`RealSession`/`VaultStore` retained for legacy regression; confirmed not in product navigation.

---

## 6. Prioritized fix list

1. **H1** — Make duress destruction use the single designated `cordeStore.decoyId()`; enforce one decoy; clear stray flags; destroy orphan slots; test multi/stale decoy + orphan.
2. **H2** — Make duress UI indistinguishable and hide real package metadata/decoy markers across all screens/logs; auto-open/surface decoy as ordinary vault.
3. **H3** — Stop enforcing future `not_before` at receipt/accept; enforce at view; fix `RealSessionV2Test` and `HARDWARE_TEST_GUIDE.md`; add end-to-end time-lock test.
4. **H4** — Remove test issuer seed/`IssuerV2.provisionRing` and seed-dependent selftests from release bytecode (BuildConfig/debug source set); verify release APK DEX; update UI/docs claims.
5. **M1** — Fail closed on unreadable/invalid CoRDe vault state (lock/error, not disabled).
6. **M2** — Clear decrypted cache + pending receiver keys/staged files on duress/lock; gate Settings/Transfer/Dev in duress/lock.
7. **M3** — Require measured `meta.aotbc` in product/hardware audit; enforce trust_score range; legacy opt-in only.
8. **M4** — Replace `rememberSaveable` PIN state with `remember`; clear on dispose.
9. **M5** — Constant-work CoRDe classify (both verifiers).
10. **M6/L*** — Require explicit viewer identity in `viewPackage`; re-enforce policy at ingest; tighten strict decode; stream `verifyStaged(File)`; fix safe path/wipes; archive Python output; correct docs/hash/UI claims (`no network permissions`, stale `SECURITY_V2.md`, STATUS/HARDWARE hashes).
11. Run and archive v2 instrumentation (`connectedDebugAndroidTest`) and the physical hardware guide (including a time-lock run and CoRDe multi-decoy/duress inspection) once fixes land.

**Final verdict: PASS WITH FIXES** - core protocol/conformance is sound and verified (85/85 JVM, 33/33 Python, 14/14 vectors, lint 0 errors, both APKs built); do not claim release verifier-only, time-lock delivery, or coercive-hiding properties until H1-H4 are fixed.

---

## 7. Post-fix remediation verdict (follow-up re-review, 2027-01-01)

**Scope:** Re-read the changed v2 core/data/link/UI files, `tools/reference_v2.py`, build config/generated BuildConfig, current APKs/DEX/assets, vectors and test XML; ran targeted verification. No code was edited in this follow-up; only this report was updated.

### 7.1 Verification runs

| Check | Result |
|---|---|
| `python tools/check_v2_reference.py` | **33 passed, 0 failed** (exit 0) |
| Gradle `:app:testDebugUnitTest :app:lintDebug :app:assembleDebug :app:assembleRelease` with JDK 21 | **BUILD SUCCESSFUL** (103 tasks; up-to-date) |
| JVM XML (`app/build/test-results/testDebugUnitTest`, archived `docs/test-results/TEST-*.xml`) | **85/85** 0 fail/error/skip: `V2ProtocolTest` 58, `V2SelfTestTest` 3 (22/30/14), `RealSessionV2Test` 10, `DataV2Test` 7, `CoreProtocolTest` 4, `RealSessionTest` 3 |
| Lint | **0 errors, 13 warnings** (`app/build/reports/lint-results-debug.xml`, `docs/test-results/lint-debug.xml`) |
| APKs (post-fix pre-R1 build) | debug **22,353,000 B** SHA-256 `F055895DFF3233EB2F5CBE431E1B4927B4DC0B88BC2F8FCFAC81AC6187AE3844`; release **14,864,387 B** SHA-256 `8A390005783BB616E68034FC88F6DCA878B1B4AD1AC9B5FE4235CCAF23D94929`. **Superseded by final post-R1 build hashes in §8** (debug `228C4702…BAA2`, release `A56C31BF…356C`). |
| Instrumentation | Archived `docs/test-results/TEST-smarterphone-test(AVD) - 14-_app-.xml`: **39/39** tests, 0 failures/errors/skipped (6 classes: Keystore 4, v1 Vault 11, v1 Loopback 1, V2Data 7, VaultV2 15, TwoPhoneLoopbackV2 1) on API 34 emulator. `adb devices` is empty, so `connectedDebugAndroidTest` was not re-run; result is the archived emulator run. |
| Vectors | 816,305 B, all three copies SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea` |
| Release DEX/asset scan | `app-release.apk` classes.dex/2/3: no factory seed (`5e1f…`) and no vector seed (`8df43a26…`); `assets/lethe_v2_vectors.json` contains only the vector-fixture seed. Release generated BuildConfig: `LETHE_FACTORY_MODE=false`, `LETHE_FACTORY_SEED_HEX=""`. Debug BuildConfig still factory=true with test seed. |

### 7.2 Claimed-fix verification

| Item | Status | Evidence / notes |
|---|---|---|
| **H1** single decoy / destroyAllExceptDecoy / orphan sweep | **Verified** | `VaultStoreV2.markDecoy` (`:919-956`) clears every other `is_decoy` flag when setting true and throws if a stale flag cannot be cleared. `destroyAllExceptDecoy(decoyId)` (`:973-1034`) destroys every package whose `meta.id != decoyId` regardless of stray `is_decoy` flags and sweeps orphan `.slot` files (except `decoyId`), marking metadata; legacy `destroyAllRealKeys()` delegates `null` (`:1042-1043`). Duress path calls `destroyAllExceptDecoy(container.cordeStore.decoyId())` (`LetheViewModel.kt:735`). Instrumentation tests updated: `markDecoyEnforcesSingleDesignatedDecoy`, `decoyPackageSurvivesDestroyAllExceptDecoy` (with stray flag), failed-retry; archived 39/39 passes. |
| **H2** duress UI/log hygiene, scrub, PIN state, copy, Dev v1 gating | **Verified with residual caveat** | Settings when CoRDe enabled now shows only a neutral "Vault lock" card with no decoy id, no package list, no "duress/decoy" status (`SettingsScreen.kt:134-172`); Vault uses `visiblePackages` and no decoy chips/buttons (`VaultScreen.kt:170,336`; No `Decoy`/`CoRDe unlocked` chips remain); ViewModel logs/notifies generic `"Vault unlocked"` for REAL and DURESS and neutral cleanup errors (`LetheViewModel.kt:726-754`), `scrubLockedState()` (`:242-262`) clears opened cache and calls `cleanupTransferResources()` (wipes pending keys/deletes staged) on enable/lock/duress/refresh; PIN fields use `remember` not `rememberSaveable` (`SettingsScreen.kt:54-57`, `VaultScreen.kt:279`); footer says INTERNET is local TCP only (`SettingsScreen.kt:353`); Dev v1 suites gated by `PocIssuer.factoryMode` (`DevScreen.kt:111-153`). **Residual:** generic static claim/help copy still mentions CoRDe/duress/decoy (`HomeScreen.kt:191`, `SettingsScreen.kt:317,327`, `TransferScreen.kt:724`, `DevScreen.kt:190`), so the literal "hides all decoy/duress/designated labels" is not complete, although no current-mode/decoy-package leak remains. **New High residual in same area: unpinned Disable lock bypass — see R1.** |
| **H3** time-lock accepted at receipt, enforced at view | **Verified** | `RealSessionV2.runReceiver` selects policy then uses `receiptNow = max(clock(), selectedForViewer.notBefore)` for `enforcePolicy` (`RealSessionV2.kt:426-445`), so future `not_before` is accepted/staged while expired/invalid policies still reject (receiptNow > expires_at fails when expiry precedes not_before). `VaultStoreV2.viewPackage` still calls `PccpV2.enforcePolicy(..., now, envelope.sessionId)` (`:576-579`) and only destroys on `"expired"` (`:579-590`), so time-lock denies with slot intact. Tests updated: `RealSessionV2Test.timeLockedPolicyAcceptedAtReceiptAndEnforcedAtView` (`:564-602`) and instrumentation `timeLockedPolicyDeniesWithoutConsumingOrDestroyingTheSlot` (`VaultV2IntegrationTest:168-195`); HARDWARE guide §time-lock now matches. Residual: no device test that both receives/accepts and then views before/after the time via the full session (direct-vault instrumentation covers view). |
| **H4** issuer split from BuildConfig / no factory seed in release | **Verified** | `IssuerV2` (`KeysV2.kt:101-166`) sources key/seed exclusively from `BuildConfig`, `factoryMode` false in release, `provisionRing`/seed accessors throw in verifier mode; selftests use runtime ephemeral issuer (`ProtocolSelfTestV2.kt:38`, `ProtocolAttackBatteryV2.kt:37`) or vector JSON seed (`V2VectorChecks.kt:470`); release BuildConfig false/empty confirmed; release APK DEX scan found no factory or vector seed. Vector fixture seed remains in release `assets/lethe_v2_vectors.json` only; its public key (`98e5a656…`) differs from the pinned issuer key (`95543b1e…`), so it cannot mint rings accepted by the verifier. |
| **M3** mandatory measured AOTBC / trust range | **Verified** | `TapV2.validateMetaStructure` (`:312-337`) enforces `trust_score` in [0,1], requires `meta.aotbc` and schema; `HandshakeV2.audit` (`:378-409`) requires `meta.aotbc`, computes formula, checks `abs(score-trust)<0.0005`, then threshold. Python reference `validate_tap_meta`/`audit_tap` also require aotbc and range (`reference_v2.py:364-389,696-705`). Negative tests include missing aotbc and trust too high (`V2ProtocolTest.kt:1736-1743`). Residual: `AotbcInput.fromMap` still accepts integral-double retries (Kotlin looser than Python `is_int`); Kotlin `validateMetaStructure` still does not reject unknown top-level meta keys (Python does); `LetheDeviceV2.bootstrapTap`/`receiveTap` retain nullable `aotbc` defaults that now fail at sign time (API footgun, not a bypass). |
| **M1** CoRDe fail-closed on corrupt state | **Verified** | `CoRDeStore.isEnabled()` (`:36-54`) returns false only when the prefs key is absent; present-but-unreadable/corrupt returns true (fail closed, logs error); `classify()` in store catches failures and returns NONE (`LetheViewModel` also defaults NONE), so corrupt state stays locked and cannot unlock. Instrumentation `cordeCorruptStateFailsClosedAndCannotUnlock` present and archived 39/39 passes. Residual: `PinVaultState.fromJson` (`CoRDe.kt:108-131`) still accepts missing/non-number `version` and enabled state with null decoy id (local tamper edge; low). |
| **M5** constant-work CoRDe classify | **Verified** | `CoRDe.classify` (`:220-234`) evaluates both `real.matches` and `duress.matches` unconditionally, then DURESS wins on collision; V2ProtocolTest:1613-1621 covers collision. Residual: Python reference still returns REAL before DURESS on a synthetic double match (Kotlin/Python collision precedence difference; not a practical PBKDF2 collision). |
| **Low** streaming `verifyStaged(File)` | **Verified** | `TransferV2.kt:407-467` checks session, signature, length, SHA-256 digest and manifest MAC, then streams `FileInputStream` through `parseFlightStream` to the discard sink (no `readBytes()` full-file allocation). `RealSessionV2.runReceiver` calls this variant at `:529-534`. |
| **manifestKey HKDF invariant** | **Verified** | `VaultStoreV2.createPackage` (`:219-233`) and `ingestReceivedPackage` (`:814-834`) derive `HKDF(masterKey, sessionId, MANIFEST)` and reject a mismatched manifestKey in constant time (wiping derived key); instrumentation helper updated (`VaultV2IntegrationTest:64`); 39/39 passes. |

### 7.3 Remaining findings / residuals (post-fix)

**High — R1 resolved/closed (verified in §8)**
- **[CLOSED — verified in §8] R1 — Vault lock/CoRDe could be disabled from Settings without a PIN.** Historical finding: `SettingsScreen.kt:153-164` exposed `Disable lock` when `coRdeEnabled` (even while `vaultLocked`/duress), confirmation dialog called `viewModel.disableCoRDe()` with no PIN check; `LetheViewModel.disableCoRDe()` (`:685-710` then) cleared the CoRDe PIN state and unlocked `VaultScreen` without any PIN. **Remediation:** `disableCoRDe(pin: String?=null)` now requires `classify(pin)==REAL` when CoRDe is enabled (empty/DURESS/NONE rejected with "Incorrect PIN"/"Enter the current PIN" and no state change); Settings collects the current PIN in `remember` (non-saveable) state and passes it; verified in §8.

**Medium / Low residuals**
- **R2 (Low) — H2 "all labels hidden" wording:** static claim/help copy still mentions CoRDe/duress/decoy (Home, Settings claim ledger, Transfer claim, Dev notes). No session/decoy-package leak remains; if strict indistinguishability is claimed, remove/gate this copy in duress.
- **R3 (Low) — H1 edge:** `destroyAllExceptDecoy` adds both `meta.id` and `dir.name` to `processed` (`VaultStoreV2.kt:986-987`); if app-private metadata id differs from the directory name, an orphan slot named `dir.name` is skipped by the sweep (local metadata tamper only). Orphan Keystore aliases with no `.slot` file are not enumerated (contain no package master key). Consider sweeping by slot alias/files and validating dir name == meta.id.
- **R4 (Low) — H3 test gap:** full two-phone session test proves receipt/staging of a future `not_before`, and direct-vault instrumentation proves view denial/success, but no single test accepts a received package then attempts view before/after `not_before`; add that integration path.
- **R5 (Low) — strict-decode parity residuals:** Kotlin still accepts unknown top-level tap-meta fields and integral-double `retries`; `PinVaultState.fromJson` version validation remains optional; Python `enforce_policy` still does not recompute `policy_digest` (Kotlin does). `viewPackage` still defaults omitted viewer id/pub from unsigned metadata (`VaultStoreV2.kt:522,567`); ingest still trusts supplied `selectedPolicy` membership without re-enforcing for receiver. These are defense-in-depth/local-app-integrity residuals, not v2 crypto breaks.
- **R6 (Low) — release assets vector fixture seed:** release APK intentionally embeds the public vector-fixture issuer private seed in `assets/lethe_v2_vectors.json` (`8df43a26…`, public key `98e5…`, distinct from pinned `9554…`). Confirm this remains documented as test-fixture material; it cannot mint rings accepted by the pinned verifier issuer. Do not describe it as "no private seed anywhere in release"—the factory/verifier seed split itself is now correctly enforced.
- **R7 (Low) — docs out of sync at re-review:** `TESTING.md`, `STATUS.md`, `HARDWARE_TEST_GUIDE.md`, `CHANGELOG_V2.md`, `ARCHITECTURE_V2.md` still quote the old vector SHA `bac29aad…` (actual `4e109aa6…`), old 37/37 instrumentation and VaultV2 14/V2Data 6 counts (actual 39/39, 15/7), and old APK hashes (actual debug `F055895D…`, release `8A390005…`) in parts of those files; `SECURITY_V2.md` was updated to 39/39 and the new hash/APK. Sync remaining docs; no code impact.

### 7.4 Post-fix verdict

**Post-fix remediation verdict (superseded by §8): PASS WITH FIXES** — R1 was the only remaining High at this point and is now closed in §8; final verdict is **PASS**.

All claimed fixes **H1, H3, H4, M1, M3, M5 and the streaming/manifestKey Low fixes are verified in code and evidence**; **H2 is substantially fixed** (no decoy/duress/current-session leak in the vault/settings UI; logs neutral; cache/pending keys scrubbed; PINs no longer in saved state; footer/Dev v1 corrected), with only generic static copy remaining. *(Note: the unauthenticated Disable lock bypass mentioned here was fixed and verified in §8.)* No protocol/crypto regression was introduced: 85/85 JVM, 33/33 Python, 14/14 vectors, lint 0 errors, both APKs rebuilt, archived instrumentation 39/39 on the API 34 emulator (not re-run because no device is attached).

**Priority remaining fixes at §7.4 snapshot:** (1) gate `disableCoRDe`/vault-lock disable behind real-PIN re-auth (R1, High) — **done in §8**; (2) sync docs counts/hash/APKs and clarify vector-fixture seed wording (R6/R7); (3) add end-to-end time-lock accept+view test (R4); (4) close strict-decode/viewer-default residuals (R5) and H1 metadata/dir edge (R3); (5) optionally remove/gate remaining generic CoRDe copy for strict H2 indistinguishability (R2).

---

## 8. R1 remediation close-out — final verdict (2027-01-01)

### 8.1 R1 fix verification (read-only; no code edits)

- **`LetheViewModel.disableCoRDe(pin: String? = null)`** (`ui/LetheViewModel.kt:685-729`): when `_ui.value.coRdeEnabled`:
  - empty/null PIN → notifies `"Enter the current PIN to disable the vault lock"` and returns without changing state;
  - computes `container.cordeStore.classify(pin)` on IO (failure defaults `PinClass.NONE`);
  - only `PinClass.REAL` proceeds. `DURESS` and `NONE` are treated identically: logs neutral `"Vault lock change rejected: incorrect PIN"` and notifies `"Incorrect PIN"`, then returns without disabling CoRDe or unlocking the vault. Duress cannot be used to disable the lock and is not revealed.
  - `disableCoRDe()` with CoRDe not enabled remains a no-op cleanup; there is no enabled-state bypass.
- **`SettingsScreen.kt`** (`:73`, `:363-409`): `disablePin` is held in `remember` (non-saveable) state; the confirmation dialog has a password-masked `Current PIN` field, clears the field and closes on confirm/cancel/dismiss, and calls `viewModel.disableCoRDe(supplied)` with the entered PIN; there is no call path that disables a CoRDe-enabled vault without a PIN (`disableCoRDe(` grep shows only `SettingsScreen.kt:400`, passing the collected PIN).

### 8.2 Final artifact hashes / verification evidence

| Item | Final observed |
|---|---|
| Debug APK | `app/build/outputs/apk/debug/app-debug.apk`, **21,045,844 B**, SHA-256 `228C47027C9A1A5A8AFA81FD4B7833458E684464ED6897AADB2A177CD581BAA2` (matches claimed) |
| Release APK | `app/build/outputs/apk/release/app-release.apk`, **14,864,387 B**, SHA-256 `A56C31BF6ED88A7775406D082A90EC3C05BF5F98A2A3C33E4CE39B7DC2D4356C` (matches claimed) |
| Release seed scan | Historical/pre-audit: release APK `classes*.dex` seed hits: **0** for factory seed (`5e1f…`) and v2 vector seed `8df43a26…`; release BuildConfig `LETHE_FACTORY_MODE=false`, seed `""`. **Correction (claims audit):** release assets contain both `lethe_v2_vectors.json` and legacy `lethe_vectors.json` public test-fixture seeds (not "only" the v2 fixture); the factory seed is absent but the pinned issuer public key derives from the public factory test seed (not a trust anchor). |
| JVM tests | Fresh archived XML (`app/build/test-results/testDebugUnitTest`, 2027-01-01T10:32 UTC): **85/85**, 0 failures/errors/skipped (V2Protocol 58, V2SelfTest 3 methods 22/30/14, RealSessionV2 10, DataV2 7, v1 CoreProtocol 4, v1 RealSession 3) |
| Lint | **0 errors, 13 warnings** (`app/build/reports/lint-results-debug.xml`, `docs/test-results/lint-debug.xml`) |
| Instrumentation | Archived `docs/test-results/TEST-smarterphone-test(AVD) - 14-_app-.xml`: **39/39 passed**, 0 failures/errors/skipped on API 34 emulator. This result predates the UI-only R1 change; no emulator/device is attached (`adb devices` empty), so it was not re-run. No Compose/UI tests cover the disable dialog. |
| Python reference / vectors | Previously verified in this review: `check_v2_reference.py` **33/33**; vectors 3 copies 816,305 B SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea`; no protocol/core files changed by the R1 UI fix. |

**Test coverage note:** R1's UI path has no automated Compose/instrumentation test; verification is code inspection plus the fact that JVM/UI build succeeds and the logic is a small guard around existing `classify()`. A future instrumentation test should assert: empty/DURESS/NONE PIN leaves `coRdeEnabled` true and vault locked; REAL PIN disables and unlocks normally.

### 8.3 Accepted residuals (no High/Blocking remaining)

All remaining items are Low/defense-in-depth or documentation:
- **R2 (Low):** static generic copy in Home/Settings claim ledger/Transfer/Dev still mentions CoRDe/duress/decoy (no session/decoy-package leak; not mode-revealing beyond the app's documented feature).
- **R3 (Low):** H1 edge if unsigned `meta.id` differs from directory name, orphan slot named `dir.name` skipped; orphan Keystore alias without `.slot` file not swept (holds no package master key).
- **R4 (Low):** no single end-to-end test receives+accepts a future `not_before` package then views before/after the time (coverage split between `RealSessionV2Test` and `VaultV2IntegrationTest`).
- **R5 (Low):** strict-decode/defense-in-depth residuals: Kotlin accepts unknown top-level tap-meta fields and integral-double `retries`; `PinVaultState.fromJson` version validation optional; Python `enforce_policy` does not recompute policy_digest (Kotlin does); `viewPackage` defaults omitted viewer id/pub from unsigned metadata; ingest trusts supplied `selectedPolicy` membership without re-evaluating receiver policy. Local-app-integrity edges, not v2 crypto breaks.
- **R6 (Low):** release assets contain the public vector-fixture issuer private seed (`8df43a26…`, public key `98e5…` ≠ pinned `9554…`); cannot mint rings accepted by the pinned verifier issuer; document as test-fixture material.
- **R7 (Low, docs):** several docs still need syncing to final evidence (new APK hashes, vector hash `4e109aa6…`, instrumentation 39/39, VaultV2 15/V2Data 7); no code impact. Also accepted/disclosed project limits stand: no NFC/TERA/AOTBC/Wi-Fi Direct physical hardware validation yet, emulator-only instrumentation (no NFC/Wi-Fi Direct), no formal verification/Tamarin, no post-quantum, no TEE/StrongBox claim, no physical NAND sanitisation, CoRDe procedural (real PIN coerced yields real vault), TERA clone window, AOTBC heuristic (sender-reported).
- **Accepted test gap:** R1 disable-dialog flow has no Compose test (noted above); one instrumentation run predates the UI-only change.

### 8.4 Final verdict (historical pre-audit close-out — superseded by §9)

**Historical verdict: PASS** (pre-audit remediation close-out).

No Critical, High, or Blocking finding was recorded in the pre-audit review. H1–H4, M1, M3, M5, the streaming `verifyStaged(File)`, the manifestKey HKDF invariant, and R1 (real-PIN-gated CoRDe disable) were verified in code/build/evidence; the v2 cryptographic core remains conformant with `PROTOCOL_V2.md` and the Python reference (baseline 85/85 JVM, 33/33 Python, 14/14 vectors, lint 0 errors, final debug/release APKs, archived instrumentation 39/39 on API 34 emulator). **This verdict is superseded by the adversarial audit and §9**: several claims (FSKE forward security, measured AOTBC, TERA clone-proof, CoRDe undetectable/no package list while locked, release issuer trust anchor, crypto-erasure = plaintext erasure) were overstated/false, and additional bugs were found. Full verdict: **PASS WITH FIXES after remediation; remaining accepted limitations listed**.

---

## 9. Post-adversarial-audit superseding verdict (2027-01-01; synced with AUDIT_SUMMARY_V2)

**Verdict: PASS WITH FIXES after remediation; remaining accepted limitations listed.** (This supersedes the earlier PASS / PASS WITH FIXES statements in §§1–8.)

**Provenance:** internal AI-assisted review and five internal adversarial audits by same-model subagents; **not** independent human/third-party review. Reports: `AUDIT_CRYPTO_PROTOCOL.md`, `AUDIT_ANDROID_HARDWARE.md`, `AUDIT_CLAIMS_EVIDENCE.md`, `AUDIT_REDTEAM.md`, `AUDIT_PATENT_NOVELTY.md`; consolidated honest verdict in `AUDIT_SUMMARY_V2.md`.

**What the audits confirmed as real:** primitives and wire byte formats are real and byte-consistent; v2 protocol/data/link/UI flow implemented; deterministic JVM/Python/vector evidence and archived emulator instrumentation are real engineering evidence (baseline counts; final post-remediation counts/hashes in `STATUS.md`/`TESTING.md`); key destruction within the cooperating runtime; corrupt-state fail-closed; scripted attacks catch tamper/forgery classes.

**Overclaims/false claims corrected in docs:** FSKE/forward-secret (actually per-chunk HKDF, masterKey retained wrapped in KeySlot); measured AOTBC as admission security (sender-reported heuristic, spoofable, arbitrary weights); TERA clone-proof/issuer-attested (device-signed counter, TOFU first contact, equal counters accepted, clone window, plain prefs); CoRDe undetectable/no indicators anywhere/opens decoy (procedural, shows/filters only, static copy/logs/Home leak/Dev gating issues at audit); "no package list while locked" and "Transfer/Settings/Dev gated" (false at audit; code remediation for Home/top bar/Dev route tracked in STATUS); crypto-erasure = plaintext erasure (viewer cache remains until cleared); release issuer trust anchor (pinned key derives from public test seed; anyone can mint POC rings; release assets carry public v1/v2 test seeds); cryptographic time-lock (app-enforced view gate); independent review (same-model internal AI-assisted); orphan-slot sweep validated on emulator (no test at audit; added during remediation); JVM exact count assertions (were lower bounds); root README NIST SP 800-88 / "resistant to all known attack vectors" / v1 15/15 green claims.

**Remediation status:** code fixes landed during the audit remediation are verified in `STATUS.md` (AOTBC hard range gates + removed passing defaults; PIN min length 6 + confirmation + neutralized UI/log copy; `visiblePackages` hides packages while locked on Home/Vault/top bar with `UiStateTest`; Developer route blocked while locked; TERA interrupted-attestation repair test; orphan-slot sweep test; recovery/rotate device-key visibility; exact-count test assertions; archived Python output). Items still open/pending in code at sync are listed there too (issuer seed rotation / trust anchor; plaintext cache eager clear / FLAG_SECURE; unlock throttling; TERA reset scoping; CoRDe disable distinguishing duress; AOTBC spoofability; hardware validation; formal proofs).

**Accepted remaining limitations (must travel with any claim):** physical NFC/TERA/AOTBC/Wi-Fi Direct never hardware-validated; no measurements/baselines/user study; AOTBC sender-reported heuristic (not a security control); TERA TOFU/equal-counter/clone-window, device-signed; CoRDe procedural/not undetectable (real PIN coercion; disable distinguishes duress; no throttle); issuer pinned key is a public test key (not a trust anchor); per-chunk HKDF not forward-secret; app-enforced not-before not cryptographic time-lock; crypto-erase key destruction only, plaintext viewer cache remains until cleared, no NIST/FLAG_SECURE; Keystore may be software (no TEE/StrongBox claim); classical crypto (no PQ); Tamarin draft exists but not machine-checked/proved and no game-based definitions/reductions; no recovery flow/QR/side-channel analysis; low novel delta / standard composition (not a research contribution or strong patent as claimed); engineering/systematisation report defensible.

**Final verdict: PASS WITH FIXES after remediation; remaining accepted limitations listed.** This is an engineering-prototype verdict, not a security certification or formal verification.
