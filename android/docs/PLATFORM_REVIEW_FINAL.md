# LETHE Android — final platform review


> **Provenance note (2027-01-01):** this historical review was an internal AI-assisted review by a delegated subagent using the same provider/model family as the implementation (`tokenharbor/deepseek-v4.1-flash-1214`), not an independent human/third-party audit. Earlier "independent" wording was corrected. See `AGENT_LOG.md` and `AUDIT_SUMMARY_V2.md`.

**Review target:** commit `d0d1e75` (`fix(android): close follow-up review residuals (H5/R1, M-A, M-B)`), delta on `bfb188b`. Prior reviews: [PLATFORM_REVIEW.md](PLATFORM_REVIEW.md) and [PLATFORM_REVIEW_FOLLOWUP.md](PLATFORM_REVIEW_FOLLOWUP.md).

**Method.** Static diff review of `bfb188b..d0d1e75` and the resulting code. I did not modify app code and did not run instrumentation tests. The lead reports **JVM 4/4 test methods** and **instrumentation 15/15 test methods** after this commit; cited as lead-reported. The new tests were inspected.

**Working-tree note.** `HomeScreen.kt` had an uncommitted wording tweak at review time ("Final view erases" vs the commit's "Final view, then ash"); docs (`README.md`, `SECURITY.md`, etc.) remain untracked. Findings reference `d0d1e75`.

---

## 1. Verdict

**PASS for the scoped single-phone POC. No High or Blocking finding remains.**

R1, R2, R3, R4, and R6 are closed in `d0d1e75`. R1's strict `ensureAesKey` and R2's `destroyConfirmed` semantics are backed by code and tests; R3's reset message and partial-metadata guard are in; R4's in-app ledger now reports the current test set; R6's Home/Device wording is corrected. The new `validlySignedNonPeerExpiredEnvelopeCannotDestroyTheSlot` test also closes the destructive-cleanup ordering gap: peer binding and the signed hash are checked before any expiry-driven key deletion.

---

## 2. Residual items

| Item | Status | Evidence |
|---|---|---|
| **R1** — `ensureAesKey` treated a `getKey` exception as "absent" | **Closed** | `containsKeyStrict` first; if the alias exists, `getKey` must return a `SecretKey` or the call throws; only a confirmed-absent alias is generated (`KeystoreCrypto.kt:31-51`). `hasKey` was removed; no callers remain. No direct fault-injection test (accepted: no daemon-level fault injection). |
| **R2** — `destroyIfConsumed` returned true for `!live` after a failed `onDestroy` | **Closed** | `destroyConfirmed` flag (`KeySlot.kt:32`); `tryView` retries/throws when destruction is unconfirmed (`:81-90`); `destroyIfConsumed` retries `destroy()` when `!live` and not confirmed (`:118-129`); `destroy()` only sets `destroyConfirmed` after `onDestroy` succeeds (`:133-146`). New JVM test `failedSlotDestructionIsNotReportedAsConfirmed` (`CoreProtocolTest.kt:52-82`). |
| **R3** — `IdentityStore.reset` partial-delete message / partial metadata | **Closed** | `loadOrCreate` rejects partial identity metadata without a key mode (`IdentityStore.kt:67-80`); `reset` reports a possible partial deletion and that no new identity was created (`:93-103`). No dedicated test; code-verified. |
| **R4** — Claim ledger still said 8/8 instrumentation | **Closed** | Ledger now says 15/15 instrumentation and lists the new no-rotate, strict-deletion, missing-slot, unsigned-expiry, peer/manifest, non-peer expiry, and cache-cleanup cases; JVM notes the unconfirmed-destruction retry test (`SettingsScreen.kt:177`). |
| **R6** — Home "one view" wording / Device future Tap2 wording | **Closed** | Home now says "Nine phases, one policy" and "Final view, then ash" (`HomeScreen.kt:116,277`); Device explains that the current single-phone ceremony signs Tap1 and the envelope, with Tap2 responder signing reserved for the future two-device flow (`DeviceScreen.kt:135`). |
| **R5** — Working-tree `SECURITY.md` still has pre-`bfb188b` wording | **Low residual** | `SECURITY.md:102` still says losing the key generates a new identity/ring; code now throws and requires explicit reset. `SECURITY.md:92` ("displayed on the Device screen") and `:90` (cache list) are also stale relative to `SettingsScreen.kt:177-178` and `VaultStore.kt:571-575`. Docs were untracked; not part of `d0d1e75`. |
| **R7** — NFC read-back after `NdefFormatable.format` on blank tags | **Accepted hardware residual** | Read-back added (`NfcRing.kt:103-113`); blank-tag tech-list behavior remains hardware-untested (accepted NDEF hardware gap). |
| **R8** — Orphan slot/key after failed `createPackage` cleanup | **Accepted residual** | Cleanup failure is now logged (`VaultStore.kt:269-276`); no automatic orphan reconciliation (accepted orphan-cleanup residual). |
| **M9** — Fallback/NFC/fault-injection/FileProvider/backup tests | **Accepted residual** | 15 instrumentation methods now; still no API 26–32/forced fallback, NFC hardware, daemon-level fault injection, FileProvider, or backup/transfer tests. |
| **M10** — Reader-mode lifecycle | **Accepted residual** | NFC enabled state and debounce are fixed; reader mode is still enabled/disabled by a composition effect rather than explicit `onPause`/`onResume` (`NfcScreen.kt:147-213`). |
| **L4** — `DevSettings` uses `apply()` | **Accepted residual** | `DevSettings.kt:11,16,24` remain `apply()`; identity/ring/replay-save use `commit()`. |

---

## 3. New tests and additional hardening

- **JVM:** `failedSlotDestructionIsNotReportedAsConfirmed` (`CoreProtocolTest.kt:52-82`) — a failed host destruction returns false, throws `StorageError` on the next `tryView`, and succeeds on retry after the host recovers. Lead-reported JVM 4/4.
- **Instrumentation:** `validlySignedNonPeerExpiredEnvelopeCannotDestroyTheSlot` (`VaultIntegrationTest.kt:290-318`) — a validly signed envelope from a non-peer key with an expired policy is rejected at the peer binding before slot cleanup. Lead-reported instrumentation 15/15.
- **Code ordering fix:** `VaultStore.viewPackage` now verifies the envelope signature, binds `sender_pub` to the handshake-peer record, and checks the signed integrity hash **before** any expiry-driven `destroyForPolicyExpiry` (`VaultStore.kt:422-459`). This is the H5/M-A class fix; no regression found.
- **Other delta:** `createPackage` logs failed orphan cleanup (`VaultStore.kt:269-276`); `deletePackage`/`clearAllPackages` now call `clearOpenedCache()` (`VaultStore.kt:550-575`); `KeystoreCrypto.hasKey` removed (no callers); partial identity metadata guard (`IdentityStore.kt:67-80`).

---

## 4. Accepted residual limits (unchanged)

Unsigned `meta.json` peer record (app-private consistency data, not a trust boundary; cross-checked against the signed envelope and payload); AES wrapping-key security level not exposed by public API (claims now say so); NDEF path hardware-untested; wrapped-software fallback not runtime-tested on API 34; embedded demo issuer; debug-signed release; reader-mode lifecycle residual; `DevSettings` `apply()`; orphan cleanup; no daemon-level fault injection.

**Scope limit unchanged:** single-phone simulation only — no two-device transport, Wi-Fi Direct, QR, TCP, HCE, physical NFC tap, TEE/hardware-backed signing, production issuer, or NIST media-sanitisation claim.

---

## 5. Bottom line

**No High/Blocking finding remains.** R1, R2, R3, R4, and R6 are closed; the two new tests (lead-reported JVM 4/4, instrumentation 15/15) cover the unconfirmed-destruction retry and the validly-signed-non-peer expiry path. Remaining items are Low/accepted residuals (R5 docs, R7 blank-tag read-back, R8 orphan cleanup, M9 test gaps, M10 reader lifecycle, L4 `DevSettings` `apply()`), none of which blocks the scoped single-phone POC.

**Verdict: PASS for the single-phone POC. Still not evidence for a two-device/radio/NFC-tap/hardware-backed implementation.**
