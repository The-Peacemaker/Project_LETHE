# LETHE Android — Final Residual Re-review (`d0d1e75`)


> **Provenance note (2027-01-01):** this historical review was an internal AI-assisted review by a delegated subagent using the same provider/model family as the implementation (`tokenharbor/deepseek-v4.1-flash-1214`), not an independent human/third-party audit. Earlier "independent" wording was corrected. See `AGENT_LOG.md` and `AUDIT_SUMMARY_V2.md`.

**Target:** `d0d1e75413530b09e07e1ec45e8ecc395f0bd756` — `fix(android): close follow-up review residuals (H5/R1, M-A, M-B)` (delta on `bfb188b`).
**Review date:** 31 Dec 2026
**Reviewer:** conformance (task-8), independent of the implementation work
**Baseline:** `docs/CONFORMANCE_REVIEW_FOLLOWUP.md` (task-6), `docs/CONFORMANCE_REVIEW.md` (task-4), `docs/SPEC_CONFORMANCE.md`.

**Verification.** I inspected the `bfb188b..d0d1e75` diff and re-ran `.\gradlew.bat :app:testDebugUnitTest --rerun-tasks --console=plain`: BUILD SUCCESSFUL, XML reports **4 tests, 0 failures** — 15/15 invariants, 15/15 attacks, 8/8 vector groups, plus `failedSlotDestructionIsNotReportedAsConfirmed`. The new instrumentation test `validlySignedNonPeerExpiredEnvelopeCannotDestroyTheSlot` is present at `VaultIntegrationTest.kt:290`; the lead reports **15/15 methods**. I did not re-run instrumentation/emulator, and no NFC hardware was available.

**Working-tree note.** At review time the app source matched `d0d1e75`, except for one post-commit `HomeScreen` string tweak ("Final view erases") and the untracked docs set. Findings below reference the committed code.

---

## 1. Per-item status

| Item | Status | Evidence |
|---|---|---|
| **H5 / R1 — `ensureAesKey` must not replace an existing wrapping key on transient `getKey` failure** | **Closed** | `KeystoreCrypto.kt:31-50`: strict `containsKeyStrict(alias)` first; if present, `getKey` errors return null/throw instead of falling through to `KeyGenerator.generateKey()`. `hasKey()` exception-swallowing helper removed. No fault-injection test (accepted residual). |
| **M-A — peer and signed hash must precede destructive expiry cleanup** | **Closed** | `VaultStore.kt:422-440`: signature, peer binding, and signed-hash/manifest checks now run before `destroyForPolicyExpiry` at `:449`; `enforcePolicy` follows. New test `validlySignedNonPeerExpiredEnvelopeCannotDestroyTheSlot` (`VaultIntegrationTest.kt:290`) confirms a validly signed non-peer expired envelope throws `"authenticated handshake peer"`, leaves the slot/wrapping key, and lists as `TAMPERED`. |
| **M-B — `KeySlot.destroyConfirmed` retry semantics** | **Closed** | `KeySlot.kt:32,83,118-123,133-143`: `destroyConfirmed` is set only after `onDestroy()` succeeds; failed destruction leaves it false; `destroyIfConsumed()` retries `destroy()` when not live and not confirmed; `tryView()` retries and throws `StorageError` if still unconfirmed. JVM test `failedSlotDestructionIsNotReportedAsConfirmed` (`CoreProtocolTest.kt:52`) exercises failure, false return, and successful retry (≥3 `onDestroy` calls). |
| **L-A — identity-exists sentinel only `KEY_MODE`** | **Closed** | `IdentityStore.kt:68-77`: if `KEY_MODE` is absent but any of `KEY_PUB`/`KEY_UID`/`KEY_CREATED`/`KEY_WRAPPED` exists, `loadOrCreate()` throws "Partial device-identity metadata..." instead of `createFresh()`. |
| **L-B — explicit reset partial-deletion message** | **Closed** | `IdentityStore.kt:95-99` now says a partial deletion may have occurred, no new identity was created, and retry/reset is required. |
| **L-C — vault clear/delete must clear all plaintext caches** | **Closed** | `VaultStore.kt:552-566`: `deletePackage` and `clearAllPackages` now call `clearOpenedCache()`, which removes `opened`, `stage`, and `lethe-verify` (`:571-575`). Side effect noted below. |
| **R4 — claim ledger counts** | **Partial (Low)** | `SettingsScreen.kt:176` now reports 15/15 instrumentation and the 4th JVM test, but `README.md:122-123` still says 3/3 and 14/14, `docs/TESTING.md` still otherwise lists 14, and `docs/test-results/android-instrumentation.xml` still contains the 14-test artifact (not refreshed). No runtime impact. |
| **R6 — "one view"/responder UI wording** | **Closed** | `HomeScreen.kt` changed to "Nine phases, one policy" and "Final view, then ash" (post-commit tweak "Final view erases"); `DeviceScreen.kt:135` clarifies the current single-phone Tap2/responder role. |
| **M-D — security/architecture docs updated for hardening** | **Partial (Low)** | `docs/SECURITY.md:106` and `docs/ARCHITECTURE.md:118` now correctly say an existing identity is never auto-rotated; `docs/PROTOCOL.md:167` still describes the old `tryView()` AccessError-only semantics without the unconfirmed-`StorageError` path, and `docs/STATUS.md:3` still names `bfb188b`, not `d0d1e75`. README/TESTING counts above are also stale. |
| **New tests** | **Closed (JVM), lead-reported (instrumentation)** | JVM 4/4 verified by rerun; instrumentation 15/15 lead-reported, with source test present; committed artifact still 14 (reporting item). |

No wire-format, KDF, framing, envelope-canonicalization, or policy-format code changed in `d0d1e75`; the JVM vector and reference suites continue to pass.

---

## 2. Remaining findings

**Blocker: none. High: none. Medium: none.**

Only Low/residual items remain:

- **R4/M-D reporting consistency (Low).** Update `README.md` and `docs/TESTING.md` to 4/4 JVM methods and 15/15 instrumentation, regenerate `docs/test-results/android-instrumentation.xml`, update `STATUS` to `d0d1e75`, and add the unconfirmed-destruction/`StorageError` semantics to `PROTOCOL.md`.
- **`deletePackage` now clears all package/view caches (Low, side effect of L-C).** `VaultStore.kt:552-554` calls `clearOpenedCache()`, which deletes every package's `opened` copy plus `stage`/`lethe-verify`, not just the deleted package's cache. This is fail-safe (more plaintext removed) but can interrupt an in-progress ceremony or invalidate another package's already-displayed cache path. Narrow to the deleted package's opened dir plus the transient staging/verify dirs if that matters; otherwise document it.
- **No Keystore fault-injection test for H5 (accepted residual).** The strict `ensureAesKey` code path is not exercised with a throwing `getKey`/`containsAlias`; the lead's accepted residual "no Keystore-daemon fault injection" covers this.
- **Other Low items unchanged:** `IdentityStore.reset()` can still partially delete its two aliases before reporting (message now honest); `KeySlot.tryView()` still increments `views` before persisting (L8); `documents` artifact/STATUS staleness above.

---

## 3. Accepted residual limits (unchanged)

- Unsigned app-private `meta.json` peer record vs a persisted handshake/session binding; v1 envelope has no session id.
- AES wrapping-key security level is not exposed by the public Android Keystore API; no TEE/StrongBox wrapping claim.
- NDEF/NTAG215 path and wrapped-software fallback are not hardware/API 26–32 tested.
- Embedded/uploaded demo issuer; debug-signed release; caller-supplied AOTBC; no Keystore-daemon fault injection; no two-device transport; no formal verification; v1 caveats (empty AAD, unkeyed manifest, random nonces, no domain-separated transcript, no FSKE) and no NIST physical-sanitisation claim.

---

## 4. Final verdict

**PASS for the single-phone LETHE POC.** The `d0d1e75` delta closes the remaining H5/R1, M-A and M-B code findings, the identity partial-metadata sentinel, the reset message and the vault cache-clear gap, and adds meaningful regression tests (JVM unconfirmed-destruction retry verified 4/4; validly-non-peer expired envelope test present and lead-reported in a 15/15 instrumentation run). No Blocker, High, or Medium remains. The only open items are Low documentation/reporting consistency (README/TESTING/STATUS/PROTOCOL and the 14-test artifact) and the broadly-scoped `deletePackage` cache clear, plus the accepted POC limits above. The result is a coherent, honestly bounded proof-of-concept; it is still not production-ready, formally verified, hardware-backed, radio-validated, or a two-device implementation.
