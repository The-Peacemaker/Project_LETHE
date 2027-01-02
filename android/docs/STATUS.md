# Status, deviations and remaining work — LETHE v2 (final audit-remediated snapshot)

Snapshot: **2027-01-02**, app `com.projectlethe.app`, `versionName 2.0.0` (versionCode 3), after the internal adversarial audit and the full SRS/SDD/Report remediation pass. This file is the authoritative final status; where older sections of other docs still describe pre-remediation gaps, this file and [AUDIT_SUMMARY_V2.md](AUDIT_SUMMARY_V2.md) supersede them.

**Bottom line:** the cryptographic protocol and app flows are real implementations, not simulations. The v2 wire format and v2 vectors are unchanged; new cryptographic capabilities are additive v3 schedule/fields/vectors. Several requirements that cannot be truthfully satisfied in software remain explicitly scoped or unclaimed below (physical hardware validation, formal proofs, physical NAND sanitisation, simultaneous-clone prevention, API 26–32 release hardware Ed25519, unrestricted forward secrecy with multi-view retained keys).

## 1. Final verification (all run on the final tree)

| Check | Result |
|---|---|
| Android JVM unit tests | **146/146 passed**, 15 suites, 0 failures/errors/skipped |
| Android instrumentation (API 34 emulator `smarterphone-test`) | **63/63 passed**, 0 failures/skipped |
| Android lint | **0 errors, 15 warnings** (`lint-results-debug`) |
| Debug / release APK build | **BUILD SUCCESSFUL** |
| Python v2 reference check | **33/33 passed** |
| Python v3 reference check (Fske ratchet, extra round, per-tap TERA, revocation vector) | **10/10 passed** |
| Python revocation/recovery tool tests | **130/130 passed** |
| Legacy root v1 tests (fresh fixture) | `lethe_self_test.py` **15/15**, `lethe_attacks.py` **15/15**, `self_test.py` **pass**, `attacks.py` **pass** |
| v2 vector bundle (unchanged) | 816,305 B, SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea` (3 identical copies) |
| v3 vector bundle (new) | 839,547 B, SHA-256 `97436a83ea42f1cc0b5156b0eb16a77aa2e7975ecf53d74b4c4a9a6243f44e06` (3 identical copies) |
| Debug APK | `app-debug.apk`, 26,316,949 B, SHA-256 `088EA18176D3CDC0C3D2A652C6E811A968CDCF0D117638B8A8E22E5B50674F3C` |
| Release APK | `app-release.apk`, 16,355,552 B, SHA-256 `B81F45A417C6184EC325C710C15EE6815FDD4EACF8E32DEE9E8AB00D76B1DBD1` |
| Release APK seed scan | debug factory seed hex/raw **absent**; test issuer public key hex/raw **absent**; release issuer public key hex present in DEX (expected public anchor); raw key bytes absent |

Test environment: JDK 21 (`eclipse_adoptium-21-amd64-windows.2`), Python 3.11 with `cryptography`, Android SDK 34, emulator API 34. Full commands and evidence are in [TESTING.md](TESTING.md).

## 2. Implemented real cryptography and flows

| Capability | Status | What is genuinely implemented / honest limit |
|---|---|---|
| v2 protocol core and wire compatibility | **Implemented, vector-checked** | Ed25519 taps/rings/envelopes, X25519, HKDF-SHA256, HMAC-SHA256, AES-256-GCM frames, canonical JSON, strict parsers. v2 vectors and v2 reference output are byte-identical to the audited baseline. |
| FSKE ratchet v3 (`FskeRatchetV3`, schedule `fske_ratchet_v3`) | **Implemented, vector-checked** | Additive v3 schedule for new sessions: per-chunk key `K_i` derives chunk key and ratchets to `K_{i+1}`; per-chunk state/subkeys wiped after use. Manifest/receipt domains versioned. Legacy v2 is selectable via `schedule = null`. **Limit:** the package's `chainRoot` is stored in the KeySlot so multi-view packages can replay the ratchet; compromise of the persisted chain root before final view exposes all chunks. Live `K_{i+1}` compromise does not reveal past chunks. JVM wiping is best-effort. |
| Replay hardening | **Implemented, tested** | Timestamped freshness window (60 s), prune aged entries, fail closed (`replay cache full`) at 4096 fresh entries instead of evicting fresh nonces; corrupt persisted replay state fails closed. |
| AOTBC hard gates + signed extra verification round | **Implemented, vector-tested** | Hard gates remain immediate fail-closed (`attestation==true`, `tap_ms` 50–5000, `motion_var ≤ 0.5`, `retries ≤ 3`, trust score consistency). A valid score ≥ 0.70 proceeds normally with unchanged keys. A valid score < 0.70 marks `extraRequired`; both directions are supported with a fresh challenge/nonce, `TapExtraV3` signed by the tap owner, second tap, transcript hash bound into `LETHE:v3:master || extraHash`. Fresh extra AOTBC is required or the session fails closed. **Limit:** AOTBC inputs remain device-reported; the extra round is liveness/freshness/transcript-binding, not physical-distance or relay proof. |
| Per-tap TERA binding | **Implemented, vector-tested, app-wired** | Every tap carries signed `meta.tera = {counter, ring_hash16, record}`; record is verified under the carrying ring; audit enforces `counter > lastSeenPeer` and `counter >= pinned baseline`; missing/mismatch/replay fails closed when required. App persists peer counters and own attestation records. **Limit:** stale/replayed/rolled-back tag copies are detected at the next check; a simultaneous clone made before the next owner attestation can still pass. Plain SharedPreferences, identity reset clears counter store, rewritable tag, device-signed not issuer-signed, hardware untested. |
| Signed issuer revocation list + offline recovery | **Implemented (Python CLI + Kotlin core + Android store/UI)** | Canonical JSON signed under domain `LETHE:REVOKE:v1`; strict parser, issuer pinning, Ed25519 verify, epoch rollback/fork rejection, duplicate/order checks. Python `issuer_cli.py` adds `revoke`, `verify-revocations`, `show-revocations`, `recover` (old ring + `SHA256(recovery_code)[:16]`, new device pub, optional revoke-old). Android `RevocationStore` persists atomically, fails closed on corrupt state, rejects rollback/fork/wrong-issuer, and UI imports lists; revoked rings rejected at ring load/import, peer pin, and session start. **Limit:** offline enforcement only for verifiers holding the current signed list; no online distribution; recovery requires the offline authority. |
| CoRDe vault lock + reserved package | **Implemented, app-wired, instrumentation-tested** | PBKDF2 verifiers, constant-work classification, duress precedence, PIN min 6 with trivial-PIN rejection and confirmation fields, 500 ms failed-attempt delay, neutral copy/logs, locked vault exposes no package list, Developer route blocked while locked. Enabling validates the reserved package (exists, live slot, manifest/signature, policy not expired/time-locked, recipient match) without consuming a view. Secondary-PIN path confirms destruction of all other KeySlots, clears caches, then auto-decrypts the reserved package under normal policy (one view consumed); auto-open failure leaves real keys destroyed and reports a generic error. **Limit:** procedural, not undetectable; revealing the primary/real PIN yields the real vault; no coercion study; deletion is not atomic across power loss; decoy exemption uses local unsigned metadata. |
| Release issuer trust anchor split | **Implemented, build-verified** | Release default pins `8fe343fc426934419e3f4e739278fd2826848b227dd5400ba888190d4cb09f44`; its ephemeral private seed was discarded and is not stored anywhere. Gradle property `-PletheReleaseIssuerPub=<64 hex>` or env `LETHE_RELEASE_ISSUER_PUB` overrides; build fails if malformed or equal to the debug test public key `95543b1e…e8dd416`. Debug keeps the documented test seed. **Limit:** default release anchor has no live issuer key in existence, so real release provisioning requires rebuilding with an operator-generated offline public key; no HSM custody/rotation; release APK still debug-signed for convenience; release assets still contain public v1/v2/v3 vector-fixture seeds. |
| Hardware-backed identity policy + biometric gate | **Implemented, build/instrumentation-tested** | Release (`LETHE_REQUIRE_HARDWARE_BACKED=true`) requires API 33+, working Keystore Ed25519, and TEE/StrongBox security level; StrongBox preferred; no wrapped-software fallback. Debug preserves emulator-friendly fallback labelled `wrapped-software`. `BiometricGate` (BiometricPrompt/device credential) is wired into the Compose root and gates signing flows in the ViewModel; cancel/error/unavailable fail closed. **Limit:** API 26–32 release builds fail closed (no hardware Ed25519 support); app-level gate only (no Keystore `setUserAuthenticationRequired`/`CryptoObject` key binding); emulator/debug bypass; physical StrongBox/TEE device not tested. |
| FLAG_SECURE + decrypted cache lifecycle | **Implemented, instrumentation-tested** | `MainActivity` sets `FLAG_SECURE`. Decrypted copies under `cache/opened/` are deleted when leaving a package, on lock, duress, package delete, app start and Settings clear. **Limit:** no physical NAND sanitisation guarantee; external viewers can copy already-delivered plaintext; Keystore AES wrapping-key security level is not exposed by public API. |
| UI privacy/labels | **Implemented** | Locked vault shows no package list, Dev hidden/blocked while locked, package route redirects, neutral vault-lock labels, release recovery/rotate public key flow fixed, unformatted tag write handled, pending receive wiped on role/source/policy changes. No Compose UI tests; verify exact labels on physical hardware. |

## 3. Remaining limits that are NOT fixed and must stay disclosed

1. **No physical hardware validation yet.** NTAG215 ring+TERA writes/reads, accelerometer AOTBC capture, NFC flows, Wi-Fi Direct group formation and two-phone transfer have not been exercised on physical phones. Emulator tests cannot test NFC/Wi-Fi Direct/StrongBox/TEE hardware.
2. **No formal verification.** The Tamarin draft in `verification/tamarin/` has not been parsed/run/proved; no `output.txt`; no game-based definitions or reductions. Scripted tests and byte vectors are engineering evidence, not proofs.
3. **AOTBC remains a device-reported heuristic.** Hard gates and the signed extra round are real protocol checks on signed inputs, but inputs are still self-reported by the signing device; weights are uncalibrated; not a relay/distance proof.
4. **TERA is rollback evidence, not clone prevention.** TOFU on first contact, simultaneous-clone window before next owner attestation, plain SharedPreferences, identity reset clearing counters, rewritable tag; not issuer-signed.
5. **FSKE v3 multi-view tradeoff.** Per-chunk state ratchets forward, but persisted `chainRoot` supports multi-view and exposes all chunks if compromised before final view. Not unrestricted forward secrecy under retained multi-view keys.
6. **CoRDe vault lock is procedural.** Primary/real PIN coercion defeats it; reserved-package plausibility is user-managed; no unlock rate limit beyond 500 ms delay per failed attempt; duress deletion not atomic; no coercion study.
7. **Revocation is offline and opt-in.** Only verifiers that import the current signed list enforce it; old/un-updated installs accept previously provisioned rings; no online revocation push or stapling.
8. **Release provisioning requires the operator.** The default release issuer private key does not exist; real rings require rebuilding with an operator public key and using the offline CLI with the matching seed. Release is verifier-only and carries no issuer private seed. Release APK is debug-signed.
9. **Plaintext exposure.** No NIST SP 800-88/physical NAND claim; external viewers/OS screenshots after delivery are outside control (FLAG_SECURE mitigates in-app screenshots); Keystore wrapping-key security level unclaimed.
10. **Multi-policy/defense-in-depth scope.** Two-phone UI binds the primary policy to the pinned peer key and carries/displays additional policies; full multi-recipient selection is core/vault scope only; `"*"` is label-only; time-lock is app-enforced view gating, not cryptographic time-lock. Known red-team residuals (pre-auth READY leak/DoS, unsigned FLIGHT_META hints, role-switch edge cases) remain disclosed in the audit reports.
11. **No post-quantum cryptography, no energy/side-channel/performance baselines, no user study, no third-party review.** All reviews/audits are internal same-model AI-assisted.
12. **Novelty/patent/paper.** Low/standard-composition novelty; patent disclosure corrected to low/uncertain with defensive publication preferred; paper reframed as an engineering/systematisation report.

## 4. Next steps (in order)

1. Physical two-phone hardware validation per [HARDWARE_TEST_GUIDE.md](HARDWARE_TEST_GUIDE.md); archive checklist/logs/failures. Verify exact new UI strings on the APK.
2. If publishing an operator release: generate an offline operator issuer keypair, rebuild with `-PletheReleaseIssuerPub=<pub>`, provision rings/lists with the offline CLI, and sign the release APK with a real release key.
3. Optional formal work: parse/run/prove the Tamarin model, archive output; only then use "formally verified" wording.
4. Performance/hardware evaluation per [EVALUATION_PLAN_V2.md](EVALUATION_PLAN_V2.md); no baselines/measurements exist.
5. IP: prior-art search + attorney review; prefer defensive publication; check disclosure/IP obligations.
6. Optional hardening: native memory zeroisation, Keystore user-auth-bound keys/CryptoObject, tag tear/endurance, online revocation transport, PQ hybrid exploration, CoRDe coercion study.

## 5. Evidence map

- Audit reports: [AUDIT_CRYPTO_PROTOCOL.md](AUDIT_CRYPTO_PROTOCOL.md), [AUDIT_ANDROID_HARDWARE.md](AUDIT_ANDROID_HARDWARE.md), [AUDIT_CLAIMS_EVIDENCE.md](AUDIT_CLAIMS_EVIDENCE.md), [AUDIT_REDTEAM.md](AUDIT_REDTEAM.md), [AUDIT_PATENT_NOVELTY.md](AUDIT_PATENT_NOVELTY.md), [AUDIT_SRS_SDD_REPORT_GAPS.md](AUDIT_SRS_SDD_REPORT_GAPS.md), consolidated [AUDIT_SUMMARY_V2.md](AUDIT_SUMMARY_V2.md).
- Verification commands/results: [TESTING.md](TESTING.md); archived XML/lint/Python logs under `docs/test-results/`.
- Security/threat model/protocol/architecture/claims docs were corrected in the audit pass; the final remediation summary above supersedes any pre-remediation gap entries in them.
- Historical v1 sections in root README are marked historical; root v1 tests pass with the committed non-production fixture (`lethe/issuer.key` + `lethe/issuer.pub`; `lethe/ring.py` fails closed on missing/mismatched key).
