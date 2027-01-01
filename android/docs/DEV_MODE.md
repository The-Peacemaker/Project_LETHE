# Developer mode

Developer mode is an in-app test bench that runs the same protocol core used by the ceremony. It is meant for showing failure cases, checking regression suites on a phone, and inspecting non-secret lifecycle state. It is not a formal verification tool and not a substitute for the paper's Tamarin/benchmark roadmap.

## Enable

**Settings → Developer mode** switch. A fourth bottom-bar tab, **Developer**, appears. The setting persists. Turning Developer mode off hides the tab; existing suite results in the current process remain until restart.

## Test bench

### 15 protocol invariants

Ports `lethe_self_test.py` to the Android core and runs it on the phone:

1. Phase 1 identity sign/verify
2. Phase 2 ring provisioning, issuer signature, pack/unpack, 504-byte bound
3. Stolen/cloned ring cannot authenticate
4. Signed Tap1 → Tap2 pipeline
5. Stale tap rejected
6. Mutual auth + independent keys over 5 handshakes (fresh keys each time)
7. ECDHE + HKDF agreement
8. Keys agree at AOTBC levels 1.0/0.9/0.8/0.7; weak 0.41 rejected
9. All-zero X25519 peer rejected
10. 200 KiB chunked AES-256-GCM transfer round-trip
11. Tampered chunk rejected
12. PCCP signature + integrity check; edited policy invalidates
13. Recipient + expiry enforcement
14. KeySlot view limit → key shred → file removed
15. Erasure: first view decrypts, then the slot is destroyed; ciphertext reveals nothing

Expected on-device summary: **15/15 passed**.

### 15 attack scenarios

Ports `lethe_attacks.py`:

1. Wiretap sees ciphertext noise and the key is absent from Tap1/Tap2 (raw bytes, hex, base64)
2. Tampered file chunk → manifest/GCM failure
3. Wrong key → tag failure
4. Forged ring → issuer seal failure
5. Signature forgery / swapped ephemeral key → tap signature failure
6. Replayed Tap1 → nonce replay detection
7. Stale timestamp → freshness rejection
8. MITM edit of eph_pub without re-sign → signature failure
9. Policy edit after encryption → signature failure
10. Wrong recipient → policy denial
11. Expired policy → denial
12. View limit → slot crypto-shredded on second attempt
13. Weak AOTBC 0.41 → fail-closed rejection at the gate
14. Cloned ring + alien keystore → signature failure
15. Malformed non-JSON and truncated-ring taps → strict decode rejects

Expected: **15/15 passed**. This is a deterministic, scripted battery, not a statistical or radio evaluation, and "15/15 blocked" must never be written as "unhackable".

### Python reference vectors

Reads `assets/lethe_vectors.json` (identical copy of `tools/vectors/lethe_vectors.json`) and checks 8 groups:

1. Ed25519 + RFC 8032 test 1
2. Rings (both images, recovery hashes, issuer seals)
3. Tap1 canonical bytes + signature + transport + meta JSON
4. Tap2 canonical bytes + response + signature
5. X25519 public/shared + HKDF AES key
6. AES-256-GCM frames + manifest + round-trip
7. PCCP canonical preimage + signature + envelope JSON
8. KeySlot 68-byte blob + Python float rendering samples

Expected: **8/8 passed**. This is the fastest way to confirm the Android core has not drifted from the reference byte formats.

## Ceremony conditions (next run only)

- **AOTBC admission score** slider 0.00–1.00 with quick presets 1.00, 0.90, 0.80, 0.70, 0.41. Default 1.00. The receiver gate requires ≥ 0.70.
- **Sender clock skew** presets −1 h, −120 s, 0, +120 s, +1 h. Applied only to Alpha's timestamps in the next ceremony; Bravo uses real time.
- **Reset knobs** returns both to defaults.
- Values are honoured only while Developer mode is enabled and affect only the next ceremony; they are persisted in `lethe_dev` prefs.

### Failure recipes (show the protocol failing closed)

1. **Weak tap / AOTBC:** set score **0.41**. Go Home → ceremony → run with the sample. Phase 4 (Mutual authentication) fails with `AOTBC: trust score 0.41 < 0.7 -- tap rejected fail-closed ...`; no package is created. The ceremony screen says "Ceremony stopped — Fail-closed at phase 4". Reset knobs to 1.00 and rerun.
2. **Stale tap:** set sender clock skew **+1 h** (or −1 h). Run the ceremony. Phase 4 fails with `tap is stale -- timestamp outside window`, before any Tap2 or package. Reset to 0 and rerun.
3. **Threshold sanity:** score 0.70 should be accepted (the gate rejects `< 0.70`, admits `>= 0.70`). 0.41 rejects.
4. **Threshold + skew independence:** keys for trust 1.0/0.9/0.8/0.7 are verified by invariant 8; the score never enters HKDF, so there is no key fork at admitted scores.

These runs also leave a `WARN` line in the audit log and no orphan package/slot (verify via Vault count and the cleanup in `CeremonyRunner`/`VaultStore`).

## On-device benchmark

**Run 4 sizes** seals, opens/verifies and hash-compares 0.1, 1, 5 and 20 MiB using local temp files, then deletes the files. The table shows chunk count, ciphertext size, seal ms and open/verify ms. Measured on the API 34 emulator (debug build) on 31 Dec 2026:

| Plaintext | Chunks | Ciphertext | Seal | Open/verify |
|---|---|---|---|---|
| 0.1 MiB (104,858 B) | 2 | 102.5 KiB | 3–4 ms | 4 ms |
| 1 MiB (1,048,576 B) | 16 | 1.00 MiB | 21 ms | 13 ms |
| 5 MiB (5,242,880 B) | 80 | 5.00 MiB | 46 ms | 67 ms |
| 20 MiB (20,971,520 B) | 320 | 20.01 MiB | 208 ms | 280 ms |

These are **local-file phone measurements**, not radio throughput or energy results, and not a comparison to the paper's PC numbers. They are logged to the audit log; the only committed artefact is the screenshot ([10-developer-benchmark.png](screenshots/10-developer-benchmark.png)).

## Audit log

The last 40 events are shown in Developer mode; **Copy** copies up to 200 formatted lines; **Clear** resets the log (and records that it was cleared). The log is bounded to 600 lines (trimming to 400) in `noBackupFilesDir/audit.log`. It records events such as identity created/load failure, ring provisioned, package sealed/viewed/denied/deleted, NFC read/write result, suite summaries, benchmark rows, developer-mode and knob changes. It never records private keys, seeds, session keys, plaintext or decrypted file bytes.

Use the log when reproducing a demo: it timestamps each phase/delivery and shows KeySlot destruction without exposing key material.

## What Developer mode deliberately does not do

- It does not bypass the policy gate or expose raw session keys.
- It does not add a "disable erasure" toggle; erasure is the point. To test destruction, create a package and view it.
- It does not add measured AOTBC, radio/transport, FSKE, TERA, CoRDe or Tamarin.
- It does not ship a network or camera permission.

See [TESTING.md](TESTING.md) for commands and coverage gaps, and [SECURITY.md](SECURITY.md) for what these tests do and do not establish.
