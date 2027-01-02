> **Final remediation update (2027-01-02):** the remaining SRS/SDD/Report gaps were implemented in code where technically real after the audit/claims rewrite: v3 FSKE ratchet schedule (`fske_ratchet_v3`, v2 wire/vectors preserved), replay-cache freshness/fail-closed hardening, AOTBC hard gates plus signed weak-tap extra verification round bound into v3 keys, per-tap signed TERA binding with pinned/monotonic peer counters, signed issuer revocation list Kotlin core + Android store/import + offline `revoke`/`recover` CLI, CoRDe reserved-package validation and auto-open after confirmed key destruction, release issuer trust-anchor split (`8fe343fc...9f44`, no release private seed stored), release TEE/StrongBox Ed25519 policy + app-level biometric/device-credential signing gate, `FLAG_SECURE`, and eager plaintext-cache clearing. Final evidence: **146/146 JVM, 63/63 API-34 emulator instrumentation, lint 0 errors, Python v2 33/33, v3 10/10, revocation 130/130**; debug/release APK hashes in [TESTING.md](TESTING.md), authoritative status and remaining limits in [STATUS.md](STATUS.md). Where this document still describes pre-remediation gaps (e.g. no v3 ratchet, no FLAG_SECURE, release pins test issuer key, no recovery flow, decoy not auto-opened), **STATUS.md supersedes it**.

# LETHE v2 — Hardware Test Guide (two phones + two NTAG215 rings)

**Date:** 2027-01-01 · **Audience:** hardware test operator (first physical hardware run) · **Build:** LETHE Android v2.0.0, debug factory APK (`app-debug.apk`)

This is the step-by-step script for testing LETHE v2 on **two real Android phones with two real NTAG215 rings**. Button labels below are taken from the v2 UI source (`ui/*.kt`). Do it in order; tick the acceptance checklist in §13 and send back the evidence listed in §12.

> **What is real vs untested.** The v2 protocol, data layer, link engine, UI and self-tests are implemented and the JVM/Python verification is complete (§14). **Nothing in this guide has yet been run on physical NFC hardware or a real Wi-Fi Direct group** — that is exactly what tonight's run establishes. If something fails, that is a useful result, not a mistake on your part: capture the error text and log.

---

## 1. What you need (prerequisites)

| Item | Requirement | Check |
|---|---|---|
| Phones | **2 Android phones**, Android 8.0+ (API 26+), both with **NFC** and **Wi-Fi** | Settings → About phone → Android version |
| Rings/tags | **2 NTAG215** rings/tags, **≥ 504 bytes** user memory, **writable** (not locked/read-only), NDEF-formattable | Fresh NTAG215 rings are fine |
| Optional | A 3rd NTAG215 (or a saved tag image) if you want to test the TERA rollback case; a PC with `adb` to install APKs and pull logs | Not required for the main flow |
| Network | A shared Wi-Fi network or one phone's hotspot for the manual-IP fallback. Wi-Fi Direct needs no router. | |
| Time | Turn **automatic date & time** ON on both phones (taps are rejected outside ±60 s) | Settings → Date & time |
| Battery | Both phones > 30%; disable battery saver for LETHE if it kills background sockets | |

**Build/install (do this before you start):**

Use the **debug** APK on both phones tonight. Debug builds are **factory-enabled** (`LETHE_FACTORY_MODE=true`) so each phone can auto-provision its own ring using the documented test issuer key. The release APK is **verifier-only** (no issuer private key) and cannot mint rings; it needs a ring image provisioned with `tools/issuer_cli.py` and imported. See §3B if you want to test release.

```powershell
# From the repo's android/ directory (Windows; use ./gradlew on macOS/Linux)
.\gradlew.bat :app:assembleDebug
# APK: app\build\outputs\apk\debug\app-debug.apk
# 2027-01-01 final build (after R1): 21,045,844 bytes, SHA-256 228C47027C9A1A5A8AFA81FD4B7833458E684464ED6897AADB2A177CD581BAA2

# Install on each connected phone (repeat per serial, or use adb -s <serial>)
adb install -r app\build\outputs\apk\debug\app-debug.apk
```

No PC? Copy `app-debug.apk` to each phone (USB/Drive/local) and open it to sideload (allow “Install unknown apps” for the file manager). Both phones must run the **same build**.

**Record first:** phone A model + Android version, phone B model + Android version, app version shown in Settings → Source & paper (should say `2.0.0-debug`), ring labels (A/B), date/time (UTC or local).

---

## 2. Prepare the rings (label them!)

Label the two rings physically: **Ring A** belongs to **Phone A**, **Ring B** belongs to **Phone B**. Each ring image is bound to that phone's device key; swapping rings between phones will fail issuer/device-key checks. Do not lock the tags (keep them writable for TERA increments and retests).

---

## 3. First launch on each phone

### A. Debug factory build (recommended for tonight)

1. Open **LETHE** on Phone A. On first launch the app creates the device identity (AndroidKeyStore Ed25519 on Android 13+ if the probe passes, otherwise a Keystore-wrapped software Ed25519 key) and **auto-provisions a 128-byte ring** using the debug factory issuer.
2. You land on **Home**. The **This device** card shows the device name, key mode, **Ring attested**, **TERA #0** and **128 / 504 B**.
3. Open **Settings** (gear icon, top right) → **Device name** → rename Phone A to **`alpha`** → **Save name**. Rename Phone B to **`bravo`** the same way. Names are labels only; the ring's device key is the identity.
4. Repeat on Phone B.

> If the app shows **“The vault could not open”** on launch, do **not** panic-reset. Note the exact error and go to §11 troubleshooting.

### B. Release verifier build (optional / issuer-custody check)

1. Install `app-release.apk` (verifier-only; still debug-signed for installation; uninstall any debug install first to test fresh import). Baseline 2027-01-01 build (pre-audit-remediation; final hashes in `STATUS.md`/`TESTING.md`): 14,864,387 bytes, SHA-256 `A56C31BF6ED88A7775406D082A90EC3C05BF5F98A2A3C33E4CE39B7DC2D4356C`. This build contains **no factory seed** hex or raw bytes (release seed scan hits=[] for the factory seed), but its assets still contain committed **public v1/v2 vector-fixture seeds** (separate, unpinned) — corrected wording: not "only the vector-fixture issuer seed".
2. On first launch the app creates an identity but **cannot provision a ring**; it shows the recovery screen **“The vault could not open”** with the message that no ring is provisioned, an **Import ring image** field, and (code-fix during audit remediation) the **device public key** with a Copy button. If the key is not shown on your build, use the Device screen or a factory build to read it.
3. Copy the phone's **Public key** (64 hex chars) from the recovery/Device screen. Note (audit finding): the pinned issuer public key is derived from the **public documented test seed**; anyone can mint rings the POC accepts — this is a demo issuer, **not a trust anchor**. No HSM/offline custody/production key rotation exists.
4. On a PC, provision a ring for that device key with the factory tool (the shipped debug factory key is documented test material, **not a secret**):
   ```powershell
   cd android
   python tools/issuer_cli.py provision --key tools/factory_test_key.json `
     --device-pub <64-hex-device-pub> --recovery-code test-recovery-1 --out ring.hex
   ```
5. Paste the printed `ring_image_hex` (256 hex chars) or `ring_image_base64` into the **Ring image (256 hex or base64)** field and tap **Import ring image**. The app checks the issuer seal under the pinned public key and that the ring is bound to this phone's device key.
6. Repeat for Phone B. This proves a verifier build can accept a factory ring without holding the issuer private key. Do the main transfer test on the debug build first.

---

## 4. Device screen: write ring, read, attest

Open the **Device** tab on each phone. The top card **Issuer mode · factory split** should show **Factory provisioning enabled** + **Debug build** (or **Verifier-only** on release). The **Ring + TERA** card shows **TERA counter 0** initially.

Do this on **each phone**, using that phone's own ring (Phone A with Ring A, Phone B with Ring B).

### 4.1 Write ring + TERA to the NFC tag

1. **Device** tab → under **Ring & identity actions**, tap **Write ring + TERA to NFC tag**.
2. The screen **“Write the ring + TERA”** opens with the instruction: “Hold an NTAG215 ring to the back of the phone to write this device's ring + TERA record.”
3. Hold **Ring A** flat against the back of Phone A, over the NFC antenna (usually upper-middle back; move it slowly until the phone reacts).
4. Keep the ring still until the success box appears: **“Wrote 2 NDEF MIME records (ring 128 B + TERA 105 B, counter 0) and verified by read-back: owner …, issuer seal and TERA signature valid.”**
5. Tap **Close** to return to Device. The screen also shows **Local TERA counter**.
6. Repeat with Phone B and Ring B.
7. If NFC is off, the Device screen shows “NFC is turned off on this phone…” and an **Open NFC settings** button; the NFC screen shows the same with an **Open NFC settings** button. Turn NFC on and retry.

### 4.2 Attest ring (TERA counter increments)

1. **Device** tab → tap **Attest ring (TERA increment)**.
2. The screen **“Attest this ring”** opens: “Hold THIS phone's ring to the back of the phone to self-attest and increment its TERA counter.”
3. Hold the same ring to the phone again and keep it still.
4. Expected success: **“Self-attestation passed: TERA counter 0 matched local counter, incremented to 1; new TERA record signed, written and read-back verified.”** The Device screen's **TERA counter** becomes 1 and the Home chip shows **TERA #1**.
5. Run it once more: counter should go 1 → 2. This proves the monotonic counter and write path.
6. If it reports a counter mismatch / tamper (for example “TERA rollback/clone tamper: counter X != local counter Y”), see §8. Do not keep retrying blindly.

### 4.3 Read & verify

1. **Device** tab → tap **Read & verify ring (TERA)**.
2. The screen **“Read a ring”** opens: “Hold a LETHE ring to the back of the phone to read and verify its ring and TERA record.”
3. Hold Ring A to Phone A. Expected success: “Ring verified: issuer seal valid, 128-byte ring payload, TERA signature valid (counter 2), owner …” and info rows **Issuer seal** (“Ed25519 signature valid under pinned issuer”), **TERA counter**, **Identity** (“This is this device's ring”).
4. Tap **Close**. Optionally hold Ring B to Phone A: it verifies as “A different device's ring (verified, not adopted)”.

### 4.4 Ring import (always available)

On the Device screen, the **Import factory-provisioned ring** section has the field **Ring image (256 hex or base64)** and the button **Import ring image**. It is available in both debug and release builds (and on the recovery screen). Use it when you have a ring image provisioned offline.

### 4.5 Other Device actions (only if needed)

- **Provision a new ring for this key** (factory builds only) → dialog **“Provision a new ring?”** → **Provision**. Generates a fresh owner id/recovery hash/issuer signature for the same device key; the old tag must be rewritten with the new ring + TERA.
- **Rotate device identity & ring** → dialog **“Rotate identity & ring?”** → **Rotate**. Deletes the old identity key, creates a new identity (and in factory builds a new ring; in verifier builds the recovery/rotation screen now shows the new device public key and you must import a new ring for it). **Received packages bound to the old device public key will no longer open.** (Code fix during audit remediation.)
- Do **not** use either during the main test.

---

## 5. Transfer flow — happy path

Keep both phones awake. Phone A = sender, Phone B = receiver.

### 5.1 Roles, permissions and entry points

1. **Phone A:** Home → **Send to the other phone**.
2. **Phone B:** Home → **Receive from the other phone**.
3. Android 13+ asks for **Nearby Wi-Fi Devices** when you start Wi-Fi Direct; Android 8–12 asks for **Location**. Allow it. For Wi-Fi Direct discovery, **Location services must be ON** in system settings (even on Android 13+). NFC needs no runtime permission — just make sure NFC is ON.

### 5.2 Pin the other phone's ring over NFC (records sender-reported AOTBC telemetry and checks TERA)

Do this on **both** phones before choosing a link. The button is in section **“2 · Pin the other phone's ring + TERA”**: **Read the other phone's ring (NFC)**.

1. **Phone A:** tap **Read the other phone's ring (NFC)**. The screen **“Read & measure a ring”** opens with: “Hold the OTHER phone's ring to the back of this phone to read it, verify TERA and measure AOTBC.” Reader mode stays active; accelerometer sampling starts as soon as this screen opens, and the screen shows `retries: 0`.
2. Hold **Ring B** (Phone B's ring) steadily to Phone A's NFC antenna and keep both the ring and the phone still until the read completes. The app reads ring + TERA, verifies the issuer seal and TERA signature, checks the TERA counter against the last-seen counter for that ring (rollback rejection), measures tap duration and accelerometer motion variance, and counts retries.
3. On success the NFC screen pins the peer and **closes automatically**, returning to the Transfer screen. Section 2 now shows chips **Peer ring pinned**, **TERA #<counter>**, **AOTBC <score>** and rows **Peer device key**, **Issuer seal**, **TERA counter**, **AOTBC score**, **tap_ms**, **motion_var**, **retries**, **attestation** (`true`).
4. **Phone B:** tap **Read the other phone's ring (NFC)** and hold **Ring A** steadily to Phone B. Same expected result.
5. Check the score is **≥ 0.700** and the hard range gates pass (`attestation=true`, `tap_ms` in 50–5000, `motion_var` ≤ 0.5, `retries` ≤ 3). If the Transfer screen shows the amber note, tap **Read the other phone's ring (NFC)** again (open a fresh NFC screen so retries reset) and read more steadily. A below-gate/hard-range-failed score is blocked locally before starting a transfer (the sender/receiver audit also enforces it if reached). **Honest caveat:** AOTBC inputs are sender-reported and signed; the receiver only recomputes consistency. A malicious peer can fabricate passing values; it is a heuristic, not a relay/distance or admission security control.
6. Sanity check: the two pinned device keys must be **different**. If you tapped this phone's own ring, the NFC screen shows **Identity: This is this device's ring**, does not pin, and does not close — tap **Close** and read the OTHER phone's ring.
7. There is no paste-ring fallback and no single-phone simulation in this build. The physical NFC read is the out-of-band pin.

### 5.3 Sender: payload and v2 policy (section “3 · Payload and v2 policy” on Phone A)

1. **Payload:** keep **Sample brief** (default `lethe-brief.txt`) for the first run, or tap **Choose a file** and pick a small test document (text/PDF under a few MB).
2. **Allowed views:** chips **1**, **2**, **3**, **5** — default **1**.
3. **Expiry:** chips **Never**, **1 hour**, **24 hours**, **7 days** — default **Never**.
4. **Time-lock · Not before:** chips **None**, **+1 min**, **+5 min**, **+30 min** — default **None**. `not_before` is computed as now + the selected delay and signed into the policy; the app denies the **view** before it. This is an app-enforced view gate, not cryptographic time-lock: the receiver holds the wrapped master key in its KeySlot before `not_before`.
5. **Policy note (signed in the envelope):** optional free text (default “One view, then the key is erased.”).
6. **Advanced: add additional recipient policies (carried/signed; not selectable on the peer phone)** (optional, for a second run): toggle the text button; fill **Recipient label (e.g. bravo)**, **Recipient device public key (64 hex)**, **Max views**, **Expiry sec (opt.)**, then tap **Add additional recipient policy**. Added policies appear as chips with a **Remove** button and are signed in the envelope. Note: the primary policy is bound to the pinned peer's device public key, and the receiver always matches that primary policy first; additional policies are carried, signed and shown in the Vault package detail (“Policies: N total”), and are selected only in core/vault tests, not reachable through the two-phone UI. (The UI label was updated during audit remediation to say "carried/signed; not selectable on the peer phone".)
7. The primary policy is bound to the pinned peer's device public key (`recipient_pub`) and its policy digest is mixed into every frame AAD.

### 5.4 Choose the peer link (section “4 · Peer link” on sender / “3 · Peer link” on receiver)

**Option A — Wi-Fi Direct (no router)**

1. Both phones: Wi-Fi ON, Location services ON, permission granted.
2. Both phones: tap the **Wi-Fi Direct** chip.
3. **Phone A (sender):** tap **Host**. It creates a Wi-Fi Direct group and waits.
4. **Phone B (receiver):** tap **Find host phone**, wait for **Nearby Wi-Fi Direct devices**, then tap **Connect to <Phone A device name>**.
5. The group forms; the app derives the socket role from `WifiP2pInfo.isGroupOwner` (group owner listens on TCP `8988`; joiner connects to the group owner address on `8988`). The group owner address and “This phone is GO” appear on screen. The transfer starts automatically once connected.

**Option B — Manual IP / hotspot (fallback; usually the most reliable)**

1. Put both phones on the **same Wi-Fi network or one phone's hotspot** (Phone A's hotspot or Phone B's is fine; a shared router is simplest).
2. Both phones: tap the **Manual IP / hotspot** chip.
3. **Phone A:** tap **Host: start listening**. It listens on port **8988** and shows **This phone's local IP(s)** with rows `IP <address> (port 8988)`.
4. **Phone B:** in **Host IP (joiner enters the host's IP)** replace the pre-filled `192.168.49.1` with Phone A's displayed IP address; leave **Port** at `8988`; tap **Joiner: connect**.
5. If Phone A shows several IPs, use the one on the shared Wi-Fi/hotspot interface (not `192.168.49.1`, which is Wi-Fi Direct's group-owner default).

### 5.5 Wait for handshake and transfer

- The **Transfer status** card appears with a stage chip: **Waiting** → **Connecting** → **Ring-pinned handshake** → **Transferring** → **Done** (or **Failed**).
- Phone A sends signed **Tap1 v2**; Phone B audits issuer seal, tap signature, ±60 s freshness, replay memory, addressing, sender-reported AOTBC heuristic (hard range gates + score ≥ 0.70) and ring pin, then answers **Tap2 v2** with the full-transcript challenge response.
- Phone A audits Tap2 against Ring B's pin, derives the v2 session keys (`masterKey`, `manifestKey`, `receiptKey`), seals the file with per-chunk HKDF subkeys (wire domain `FSKE`; not forward-secret) and 164-byte AAD, signs the PCCP v2 envelope and streams ciphertext.
- Phone B stages the ciphertext, checks size, digest, manifest MAC, envelope signature, pinned sender key, recipient binding, session id and policy, then **verifies every GCM tag with a discard sink** before sending the authenticated receipt.
- Keep both screens on and both phones awake. On a 1–5 MB file this should complete in seconds; larger files take longer.

### 5.6 Receiver: verify, accept, open once, second attempt denied

1. **Phone B** status chip shows **Awaiting receiver acceptance** and the card shows **Pre-accept verified** plus: “Pre-accept verified: envelope signature + sender pin + manifest MAC + ciphertext digest + every GCM tag (discard-sink pass). MIME type and original size are unverified transport hints; filename comes from the signed envelope.” The summary lists File, Sender signed id, Sender / peer key, Ciphertext, Manifest digest, Manifest MAC, Session id, Selected policy, Recipient pub, Not before, Expiry, Destruction, Note, Transfer.
2. Tap **Accept into this phone's vault**. The ciphertext is stored as a vault package with a fresh receiver-local AndroidKeyStore-wrapped KeySlot. Nothing is decrypted yet. When done, the button changes to **Open received package in the vault**.
3. Tap **Open received package in the vault**. The package detail shows the **Signed access contract · PCCP v2** card with chips **Envelope signature ✓**, **Peer-bound ✓**, **Signed digest = manifest ✓**, **Session-bound ✓**, **Manifest MAC ✓**, **Policy digest ✓**.
4. In the **Cryptographic destruction · KeySlot** card, tap **Take the permitted view (1 left)**.
5. Expected:
   - A **View granted** card appears with **1 of 1** and a **Key destroyed** chip, the granted plaintext preview (for the sample brief) or “Decrypted copy ready · N B”, and “Recovered N B in M v2 frame(s); policy, manifest digest, manifest MAC and every FSKE/GCM tag verified.”
   - The per-package wrapping key is destroyed on the final permitted view (alias absence confirmed), the wrapped slot file is 64-byte-overwritten and unlinked, and the in-memory key is wiped (best-effort). The section chip shows **Key destroyed**. **Key destruction only, not plaintext erasure:** the decrypted viewer copy remains in app cache until cleared (process start, lock/duress, delete, or Settings → Clear decrypted cache copies).
   - The action button changes to **Attempt access (key destroyed)**.
   - **Open decrypted copy** (if present) hands the cache file to an external viewer — that copy is outside the erasure guarantee. No FLAG_SECURE/screenshot protection is implemented unless code remediation adds it (see STATUS).
6. Tap **Attempt access (key destroyed)**. Expected card: **Access denied** with the exact message:
   > **Access denied. Cryptographic key has been destroyed.**
   The button then shows **Attempt access again** (tapping repeats the denial).
7. **Verify ciphertext still on disk, no plaintext left behind:**
   - In the app: the **Ciphertext remains** card shows `payload.enc · first 96 bytes` of hex; the vault list status is **Key destroyed**; **Signed PCCP v2 envelope** → **Show JSON** still shows the envelope.
   - From a PC with the debug APK (optional but good evidence):
     ```powershell
     # list app-private vault and slot dirs (debug build is debuggable)
     adb shell run-as com.projectlethe.app ls -l no_backup/packages
     adb shell run-as com.projectlethe.app ls -l no_backup/slots
     # find the received package id (rx-...) and inspect
     adb shell run-as com.projectlethe.app ls -l no_backup/packages/<pkg-id>
     ```
     Expected: the package dir still contains `payload.enc` (ciphertext), `envelope.json` and `meta.json`; the slot dir has **no** matching `.slot` file (destroyed). The decrypted viewer copy is in `cache/opened/<pkg-id>` — tap **Settings → Clear decrypted cache copies** first, then confirm `cache/opened` is empty. (The plaintext already shown to the viewer is outside the erasure guarantee; the ciphertext is not physically erased.)

### 5.7 Second run: policy variations (if time)

Repeat §5 with small changes:
- **Two views:** set **Allowed views** = 2 on Phone A. Phone B should get two views: first view shows **1 left** (not Key destroyed), second view shows **Key destroyed**, third attempt returns the access-denied line.
- **Time-lock:** set **Time-lock · Not before** = **+1 min** (or **+5 min**) on Phone A. Phone B receives the package normally (**Pre-accept verified**) and accepts it into its vault. The package card/detail shows a **Time-locked** chip and the action button reads **Attempt access (time-locked)**. Tapping it before `not_before` shows a **Could not open package** error card with **“policy not yet valid (time-locked)”**; the view is **not** consumed and the slot stays **Wrapped key slot armed**. After the time passes, re-open the package detail and tap **Take the permitted view (1 left)** — it works normally. (The receiver accepts and stages a valid future-`not_before` package at receipt; the lock is enforced only at view time.)
- **Expired:** **Expiry** = **1 hour**; view before it expires (do not wait an hour unless you want to test expiry cleanup).
- **Multi-policy (display only in this flow):** add an additional recipient policy with another device's public key (or any 64-hex key). The Vault package detail should show **Policies: 2 total (1 primary + 1 additional)** and the additional policy block. As noted in §5.3, the primary policy still matches this receiver.
- **Wrong recipient / wrong key:** not directly settable for the primary policy in the UI (it is pinned to the peer ring's key). The JVM tests cover wrong `recipient_pub` rejection.
- **Wrong ring:** tap **Read the other phone's ring (NFC)** and hold your OWN ring: the screen says **This is this device's ring** and does not pin. Or hold a different valid ring than the one expected by the other phone — Tap1/Tap2 fails with a ring-pin mismatch.

---

## 6. Vault lock (CoRDe) — duress PIN and reserved package

CoRDe (the internal name for the optional two-PIN vault lock) is **disabled by default** and must be set up explicitly. Do this on **Phone B** (receiver). You need **two packages** in Phone B's vault: one **real** package and one package to reserve as the **decoy** (run the transfer twice, e.g. two different files or the sample brief twice).

> **Privacy note (audit-corrected):** the UI copy was neutralized during audit remediation: the Settings card is labelled **Vault lock · two PINs + reserved package**, the PINs are **Primary PIN** / **Secondary PIN**, and the reserved package is labelled **Reserved package** (no "duress/decoy" wording in current UI strings). The reserved package is chosen only in the setup card while the lock is off. **Home/top bar now hide package metadata while locked** (visiblePackages returns empty while locked); the Developer route is blocked while locked. **Not undetectable:** the optional lock is procedural, revealing the primary PIN yields the real vault, logs still show a neutral `"Vault maintenance completed (N slot(s) cleared)"`, and app-private storage inspection or device compromise is outside the threat model. On lock, on duress, and on a locked-vault refresh the app clears decrypted cache copies, pending receiver keys and staged ciphertext.

1. **Reserve the package and set PINs:** **Settings** (gear) → **Vault lock · two PINs + reserved package** card (shown only while the lock is off).
   - Under **Reserved package**, tap the chip of the package you want as the reserved package. Enabling marks it as the single designated decoy and clears any previous decoy flag.
   - Enter **Primary PIN (min 6 characters)** and confirm in **Confirm primary PIN**; enter **Secondary PIN (must differ)** and confirm in **Confirm secondary PIN** (e.g. `246810` / `135791`). PINs must be at least 6 characters and not all the same character (code added during audit remediation).
   - Tap **Enable vault lock** (code-fix label; earlier builds said **Enable CoRDe**). Expected snackbar: **“Vault lock enabled - vault locked; enter a PIN to unlock”**. The vault locks immediately and the Settings card switches to the neutral **Vault lock** card (**Vault lock active** chip, **Lock vault**, **Disable lock**).
   - PINs are stored only as PBKDF2-HMAC-SHA256 verifiers (salted, 120,000 iterations by default); plaintext PINs are never stored or logged. PIN fields use composition-only state (`remember`, not `rememberSaveable`). No unlock throttle/lockout is implemented at audit (remediation status in STATUS).
2. **Locked vault gate:** go to the **Vault** tab. It shows **Vault locked** with the text “This vault is locked. Enter your PIN to unlock…”, a field labelled **Enter PIN to unlock vault**, and an **Unlock** button. No package list is rendered in Vault/Home/top bar while locked (code fix during audit remediation; verify in your build).
3. **Test the primary PIN:** enter the primary PIN → **Unlock**. Expected snackbar **“Vault unlocked”**; all packages are listed; the vault header shows a **Lock vault** text button; Settings shows the **Vault lock active** chip. Open the real package: it works normally (if already viewed/destroyed, it shows Key destroyed).
4. **Test the secondary (duress) PIN:** tap **Lock vault** (Vault header or Settings), then enter the **secondary PIN** → **Unlock**. Expected:
   - The snackbar is the same neutral **“Vault unlocked”**; the audit log records only the neutral event **“Vault unlocked”**.
   - Every other package's KeySlot was destroyed and confirmed via `destroyAllExceptDecoy(decoyId)` (including a sweep of orphan `.slot` files); the audit log records a neutral **“Vault maintenance completed (N slot(s) cleared)”** (code changed during audit remediation; earlier builds logged "Vault cleanup: N key(s) destroyed").
   - Only the **single reserved package** is visible in the vault and openable; it works normally (its key was not destroyed). It is **shown/filtered, not auto-opened**; tap it to open.
   - Other packages are hidden; opening one by stale navigation shows **Package not found** (“It may have been deleted or cleared from the vault.”). No real plaintext is shown. Decrypted cache copies, pending keys and staged ciphertext were cleared on lock/duress.
5. **Verify the other keys were destroyed:** tap **Lock vault**, then unlock with the **primary PIN** (normal vault). The other packages now show **Key destroyed**; opening one shows **Attempt access (key destroyed)** → **Access denied. Cryptographic key has been destroyed.** The reserved package still opens. From a PC: `adb shell run-as com.projectlethe.app ls -l no_backup/slots` should show the other packages' slots gone and the reserved package's slot present.
6. **Test a wrong PIN:** lock the vault and enter a wrong PIN → snackbar **“Incorrect PIN”**; stays locked, no destruction, no package list. (Corrupt CoRDe state also fails closed: the vault stays locked and no PIN can unlock it.)
7. **Disable the lock (optional cleanup, R1):** Settings → **Vault lock** card → **Disable lock** → dialog **“Disable vault lock?”** with a **Current PIN** field (composition-only state) → enter the **current primary/real PIN** → **Disable**. Only the real PIN removes the lock; entering the secondary PIN or a wrong PIN is rejected with **“Incorrect PIN”** and the lock stays active (nothing is disabled or unlocked). **Audit note:** this rejection distinguishes the duress PIN from the real one to an observer (the lock cannot be disabled with duress but the same PIN just unlocked the vault). A successful disable clears the PIN verifiers and reserved flag and unlocks the vault normally; existing packages/keys are unchanged.

> **Honest limits:** CoRDe/vault lock is procedural and **not undetectable**. A coercer who demands and receives the primary/real PIN gets the real vault. The reserved package must look plausible. Setup is explicit and off by default. No coercion/usability study has been done. A coercer inspecting app storage sees destroyed keys; the disable flow distinguishes duress; no unlock throttling. App-private storage inspection or device compromise is outside the threat model.

---

## 7. TERA negative tests (rollback / missing record)

Do these only if you have a spare NTAG215 or are comfortable re-writing a ring (you can always re-write the ring from the Device screen, but the TERA local counter must stay consistent with the tag).

### 7.1 Missing TERA record

1. Create a tag that carries **only** the `application/vnd.lethe.ring` record (no `application/vnd.lethe.tera`), for example by writing a ring with an older v1 tool. If you have no way to make one, skip this and note “not tested”.
2. On the other phone, tap **Read the other phone's ring (NFC)** and present that tag. Expected: the read fails with **“Tag is missing the required TERA attestation record”**; the NFC screen shows “That tap did not complete. Hold the ring steady and try again.”, increments `retries`, and **does not pin** the ring. (Audit correction: the UI rejects the read; there is no `attestation=false → score 0.6` path. Core `HandshakeV2.audit` trusts the signed `attestation` boolean and does not consult TERA; TERA is not bound into the tap transcript.)

### 7.2 Rollback / stale copy (requires a copied tag)

1. Copy Ring B's tag at counter c to a spare NTAG215 (or keep an image you can restore). You now have an “old copy” at counter c.
2. On Phone B, **Attest ring (TERA increment)** to move the real Ring B to counter c+1 (and write it back).
3. On Phone A, **Read the other phone's ring (NFC)** and read the **real Ring B** (counter c+1). This pins it and records `lastSeen = c+1` for Ring B's `ring_hash`.
4. Still on Phone A's NFC screen (tap **Read the other phone's ring (NFC)** again to reopen), present the **old copy** (counter c). Expected error: **“TERA rollback detected: counter c < last seen c+1”**; the read fails and the old copy is **not** pinned. **Note (audit UX finding):** the current code performs the last-seen check in `pinPeerRingV2` after the NFC screen reports success and closes, so the error may appear only as a transient snackbar on the Transfer screen rather than inline — watch for it; if your build shows it inline, use that. (The last-seen counter only rises when this phone successfully reads that ring, so you must read the newer ring before the old copy for the rollback check to trigger.)
5. Read the real Ring B again (counter c+1): accepted. **Equal counters are accepted** (strict `<` check); first contact is TOFU (accepts any/stale counter). TERA is device-self-signed, not issuer-signed, and the tag is rewritable — it is rollback evidence, not clone prevention.

### 7.3 Clone window (honest limit — expected to be accepted)

1. Copy Ring B's tag at counter c to a second tag; present either copy to a **new** peer phone that has never seen Ring B before Phone B's next attestation. Expected: **accepted** — TERA detects stale/rolled-back copies at the next check, it does not prevent a simultaneous clone made before the next increment.
2. After Phone B attests to c+1 and the peer reads the new tag, presenting the old copy should be rejected as in 7.2.

Record the counters and exact error messages for §12.

---

## 8. Troubleshooting — TERA and NFC

| Symptom | Likely cause | Fix |
|---|---|---|
| “No NFC reader is available on this device…” | Phone has no NFC adapter | Use NFC-capable phones. |
| “NFC is turned off…” / **Open NFC settings** | NFC disabled | Enable NFC in system settings, come back; reader mode restarts on resume. |
| “Tag is not NDEF-formatted” / “Tag is neither NDEF-formatted nor NDEF-formattable” | Fresh tag not formatted, or locked | Use a fresh NTAG215; the app can format NDEF-formatable tags. Locked tags cannot be written. |
| “Ring tag is read-only” | Tag lock bits set | Use a writable NTAG215; a locked tag can still be read but not re-written/attested. |
| “Ring tag is too small: need … B, tag has … B” | Not an NTAG215 (e.g. NTAG213 has less memory) | Use NTAG215 (504 B user memory); two records need well under 504 B. |
| “Expected one or two NDEF records on the ring” / “Unexpected ring MIME type” | Tag has other NDEF data, or an old v1 ring only | Re-write the tag from the Device screen; or use a blank tag. |
| “Tag is missing the required TERA attestation record” | Tag holds only the 128-byte ring record (v1 format) | Re-write the ring from the Device screen (**Write ring + TERA to NFC tag**), then attest. |
| “TERA rollback detected: counter X < last seen Y” | You presented an old copy of the ring, or re-wrote the tag with a lower counter after a peer saw a higher one | Present the current tag after attesting; if you re-provisioned the ring (new owner id), the ring hash changed so the peer must read the new ring. |
| “TERA rollback/clone tamper: counter X != local counter Y” | Owner self-attest saw a counter that does not match this phone's local counter (tag swapped/restored/written elsewhere). If the tag was validly written at local+1 (interrupted prior attestation after write/read-back failure), code now repairs the local counter; other mismatches still fail closed. | Use the phone that owns the ring and the tag it last wrote; re-provision a fresh ring for this phone if the tag state is lost, then rewrite and attest. |
| “This tag is not this phone's ring — refusing to attest another device's tag” | You presented the other phone's ring to **Attest ring** | Attest only your own ring on your own phone. |
| “that is this phone's ring - read the OTHER phone's ring” / screen says **This is this device's ring** | You tapped your own ring during peer pin | Tap **Close** and read the other phone's ring. |
| Read does nothing / phone doesn't react | NFC off, wrong spot, thick case, ring too small antenna | Enable NFC; remove case; move the ring slowly over the upper back; hold still for 1–2 s. |
| Write fails or read-back mismatch | Ring moved during write, tag marginal | Hold still; retry; try another NTAG215. |
| NFC works on one phone but not the other | OEM antenna position / case | Try different ring positions; note phone model. |

---

## 9. Troubleshooting — Wi-Fi Direct and manual IP

| Symptom | Check / fix |
|---|---|
| Permission prompt denied | System Settings → Apps → LETHE → Permissions → allow **Nearby Wi-Fi Devices** (Android 13+) or **Location** (Android 8–12). The app reports “Wi-Fi Direct permission denied — use Manual IP / hotspot instead”. |
| “Location services must be on for Wi-Fi Direct peer discovery…” | Turn on system **Location** (not just the app permission). |
| “Wi-Fi Direct is not supported on this phone…” | Use **Manual IP / hotspot**; some OEMs disable Wi-Fi Direct. |
| **Find host phone** is disabled | You must pin the other phone's ring first (section 2). |
| Peer list empty | Host must tap **Host** first; both Wi-Fi on; Location on; retry **Find host phone**; move phones close; remove any stale group by toggling Wi-Fi. |
| Wi-Fi Direct connects but socket hangs | OEM group-owner quirks; cancel, retry; fall back to Manual IP/hotspot. |
| Manual IP: joiner cannot connect | Both phones on the **same** Wi-Fi/hotspot; host tapped **Host: start listening**; you replaced the default `192.168.49.1` with the host's shown **This phone's local IP(s)** address; port **8988**; disable VPN; disable AP/client isolation on the router/hotspot; turn off mobile data on the joiner if it tries to route over cellular. |
| Hotspot client isolation blocks phones | Some hotspots isolate clients; use a shared router or Phone A's hotspot where the host is the hotspot. |
| Host shows several IPs | Pick the IPv4 address on the shared Wi-Fi/hotspot interface (often `192.168.x.x` or `172.20.10.x`); ignore `127.0.0.1`/cellular. |
| Transfer fails with “peer link read/write failed” | Link dropped; keep both screens awake and near the router; cancel and retry. |
| Sender says Done but receiver has nothing | Look at the receiver's screen; the package is only staged until **Accept into this phone's vault**. |

---

## 10. Clock sync and AOTBC expectations

### 10.1 Clock sync

- Tap freshness is **±60 seconds** between the two phones (`TP_WINDOW = 60`). Both phones must have automatic date & time enabled (network time). If one phone's clock is off by more than 60 s, the receiver rejects Tap1 as **stale** (or the sender rejects Tap2). Sync both clocks before testing and note any skew.
- Policy time-lock (`not_before`) and expiry (`expires_at`) also use the device wall clock. Do not test time-lock with a badly skewed clock.

### 10.2 AOTBC formula and what to expect

The admission score is:

```
s_dur = 1.0 if 80 <= tap_ms <= 1500, else max(0, 1 - dist(tap_ms, [80,1500]) / 3000)
s_mot = 1 / (1 + 4 * motion_var)          # population variance of |accelerometer|
s_ret = max(0, 1 - 0.15 * retries)        # failed taps on the NFC peer-read screen
s_att = 1.0 if attestation valid else 0.0 # true only when issuer + TERA verified
score = round3(0.20*s_dur + 0.20*s_mot + 0.20*s_ret + 0.40*s_att)
```

Threshold: **0.70**, fail-closed, plus **hard range gates** added during audit remediation: `attestation == true`, `tap_ms` in [50, 5000], `motion_var` ≤ 0.5, `retries` ≤ 3 (these reject one-component-bad cases that the weighted sum let through). The score is never an HKDF input. **v2 requires `meta.aotbc` on every tap** (the legacy `trust_score`-only path is removed): strict tap decode rejects missing/malformed `aotbc`, and audit requires `trust_score` in [0, 1], recomputes the score from the four components, requires `abs(score - trust_score) < 0.0005`, then applies the hard gates and 0.70 threshold. Missing/out-of-range/weak metadata fails closed. The UI records `tap_ms` from the NFC tag callback start to read completion, `motion_var` from the Android accelerometer collector while the **Read & measure a ring** screen is open, `retries` from failed taps on that screen, and sets `attestation=true` only after the issuer seal and TERA signature verified (the read requires TERA). **These values are sender-reported/self-signed and the receiver only recomputes consistency; AOTBC is heuristic telemetry, not a physical-tap/relay/distance security control and not independently calibrated.**

| Case | Expected score | Outcome |
|---|---|---|
| Steady tap, 80–1500 ms, still phone (motion_var ≈ 0.02), 0 retries, valid TERA | ≈ 0.985–1.0 | **Pass** |
| Steady tap, valid TERA, slight hand motion | typically > 0.90 | **Pass** |
| Tap too fast (< 50 ms) or too slow (> 5000 ms), valid TERA | hard range gate rejects | **Fail-closed** (hard gate added during remediation) |
| Missing/invalid TERA record | NFC read is rejected before pinning (“Tag is missing the required TERA attestation record”) and `retries` increments; there is no core `attestation=false` score-cap path | **Fail-closed** — no pin / no session |
| Many failed reads while moving (> 3 retries or high motion variance) | hard gates reject | **Fail-closed** at the local gate/audit |
| Wrong/missing AOTBC fields or inconsistent `trust_score` | validation error | Rejected at decode/audit |
| Malicious peer with its own key | can sign fabricated passing values | **Accepted** — the heuristic does not authenticate the physical tap; see AUDIT_SUMMARY_V2.md |

So: **if AOTBC fails on a normal steady tap with a freshly written ring, check that the ring carries a valid TERA record and that the read succeeded without retries.** Close and reopen the NFC screen to reset the retry count, keep the phone still from the moment the screen opens, and record the displayed `tap_ms`, `motion_var`, `retries`, `attestation` and score.

---

## 11. What to do if something fails

1. **Do not repeatedly reset identity or clear app data** until you have captured the error; the log may be lost.
2. Screenshot the exact error text.
3. Copy the audit log (see §12).
4. Note the step number in this guide, the phone (A/B), and the time.
5. If the app crashed, capture logcat (`adb logcat -d > crash.log`).
6. Retry once after checking the obvious cause in §8/§9. If it still fails, stop and report — a reproducible failure is valuable evidence.

---

## 12. Capturing logs and evidence

**In-app audit log (both phones):**

1. **Settings** → **Developer mode** switch ON. The **Developer** tab appears in the bottom bar.
2. **Developer** tab → **Audit log** card → tap **Copy**. Paste it into a note/file. The log contains protocol events and non-secret metadata only — never private keys, session keys, plaintext or PINs.

**Developer suites (optional on-device evidence):** on the **Developer** tab, run **v2 invariants**, **v2 attack battery**, **v2 Python vectors** with the **Run** buttons; expected chips reflect the current suites (baseline 22/22, 30/30, 14/14; post-audit-remediation counts in `TESTING.md`/`STATUS.md` — the Developer route is now blocked while the vault is locked, code-fix during remediation). On the debug factory build the v1 reference suites are shown below for comparison; they are hidden in verifier/release builds because v1 selftests require factory ring provisioning. **Run 4 sizes** runs the v2 file-flight benchmark (0.1, 1, 5, 20 MiB, local files only).

**From a PC with the debug APK (`adb`):**

```powershell
# Audit log file directly (debug build only; run-as works on debuggable builds)
adb shell run-as com.projectlethe.app cat no_backup/audit.log > phoneA-audit.log

# Crash / system logcat
adb logcat -d > phoneA-logcat.log

# Vault + slot directory state after the one-view erasure
adb shell run-as com.projectlethe.app ls -l no_backup/packages
adb shell run-as com.projectlethe.app ls -l no_backup/slots
adb shell run-as com.projectlethe.app ls -l cache/opened
```

(Repeat with `adb -s <serial>` for the second phone.)

**Evidence to send back:**

- Phone A / Phone B: model, Android version, app version (`2.0.0-debug`), build hash if available.
- Which build: debug factory or release verifier.
- Ring labels (A/B) and tag type (NTAG215), plus any spare tag used for rollback.
- Link used: Wi-Fi Direct or Manual IP / hotspot.
- Screenshots: Home device card (TERA #), Device screen before/after **Attest ring (TERA increment)**, Transfer pinned peer chips + AOTBC rows, receiver **Pre-accept verified**, Vault package detail after accept, **View granted** + **Key destroyed**, **Access denied** card with the exact line, **Vault locked** gate, primary-PIN vault, secondary-PIN unlock (single reserved package, neutral UI wording), time-lock denial (if tested), TERA rollback rejection.
- Both audit logs (`phoneA-audit.log`, `phoneB-audit.log`).
- The completed acceptance checklist below with pass/fail and notes.
- Any logcat crash file, exact error text, timestamp (with timezone), and whether it reproduced.

Do **not** send real secrets or personal files; use test files only.

---

## 13. Acceptance checklist

Tick each item; add notes/screenshots. “Pass” means observed on the physical hardware in tonight's run.

| # | Step | Expected result | Pass/Fail | Notes / evidence |
|---|---|---|---|---|
| 1 | Install debug APK on both phones | App launches, Home shows `2.0.0-debug` in Settings → Source & paper | | |
| 2 | First launch identity + ring (debug factory) | Home shows Ring attested, TERA #0, 128 / 504 B; Device shows **Factory provisioning enabled** | | |
| 3 | **Write ring + TERA to NFC tag** on Phone A (Ring A) | “Wrote 2 NDEF MIME records (ring 128 B + TERA 105 B, counter 0) and verified by read-back…” | | |
| 4 | **Write ring + TERA to NFC tag** on Phone B (Ring B) | Same success for Ring B | | |
| 5 | **Attest ring (TERA increment)** on both phones | “Self-attestation passed: TERA counter 0 … incremented to 1”; repeat → 2 | | |
| 6 | **Read & verify ring (TERA)** | Issuer seal valid, TERA valid, counter shown, Identity says this device's ring | | |
| 7 | Permissions granted | Nearby Wi-Fi Devices / Location allowed; Location services on | | |
| 8 | Phone A Send: payload + policy | File selected, Allowed views / Expiry / Time-lock shown; defaults 1 view, Never, None | | |
| 9 | Phone A **Read the other phone's ring (NFC)** with Ring B | Screen closes; **Peer ring pinned**, TERA #, AOTBC ≥ 0.700 | | |
| 10 | Phone B **Read the other phone's ring (NFC)** with Ring A | Screen closes; **Peer ring pinned**, TERA #, AOTBC ≥ 0.700 | | |
| 11 | Link established (Wi-Fi Direct **Host**/**Find host phone**/**Connect to …**, or Manual IP **Host: start listening** / **Joiner: connect** on port 8988) | Status moves through handshake to transfer | | |
| 12 | Tap1/Tap2 handshake + transfer | Sender **Done**; receiver **Awaiting receiver acceptance** with **Pre-accept verified** | | |
| 13 | **Accept into this phone's vault** | Button changes to **Open received package in the vault**; package in Vault with status **Sealed** | | |
| 14 | **Take the permitted view (1 left)** | **View granted** 1 of 1, plaintext shown, **Key destroyed** chip; slot row says deletion confirmed | | |
| 15 | Second access: **Attempt access (key destroyed)** | **Access denied** card with exact text “Access denied. Cryptographic key has been destroyed.”; button becomes **Attempt access again** | | |
| 16 | Ciphertext remains / no plaintext after cache clear | **Ciphertext remains** shows payload.enc; `no_backup/slots` has no `.slot`; `cache/opened` empty after **Clear decrypted cache copies** | | |
| 17 | Time-lock (optional): send with **Time-lock · Not before** = +1 min, accept on Phone B | Card/detail shows **Time-locked**; **Attempt access (time-locked)** shows "policy not yet valid (time-locked)" without consuming/destroying the slot; after the time passes the view works | | |
| 18 | Vault lock: Settings → select **Reserved package** chip, enter Primary PIN (min 6) + Confirm, Secondary PIN + Confirm, **Enable vault lock** | Snackbar "Vault lock enabled - vault locked; enter a PIN to unlock"; Settings switches to neutral **Vault lock** card; Vault tab shows **Vault locked** gate; Home/top bar show no package list | | |
| 19 | Primary PIN + **Unlock** | "Vault unlocked"; all packages visible; **Lock vault** button; real package opens normally | | |
| 20 | **Lock vault** + Secondary PIN + **Unlock** | Same neutral "Vault unlocked"; only the single reserved package visible and openable (not auto-opened); other keys destroyed ("Vault maintenance completed (N slot(s) cleared)"); no real plaintext | | |
| 21 | Lock + primary PIN again | Other packages show **Key destroyed**; opening gives access-denied line; reserved package still opens | | |
| 22 | Wrong PIN | "Incorrect PIN"; stays locked; no destruction; no package list | | |
| 22a | Disable lock (optional): Settings → **Disable lock** → **Current PIN** = secondary PIN or wrong PIN | "Incorrect PIN"; lock remains active, nothing disabled/unlocked (note: this distinguishes duress from real PIN to an observer) | | |
| 22b | Disable lock: Settings → **Disable lock** → **Current PIN** = primary/real PIN → **Disable** | Lock cleared, vault unlocks normally, existing packages/keys unchanged | | |
| 23 | TERA missing record (optional) | NFC read rejected with "Tag is missing the required TERA attestation record"; not pinned | | |
| 24 | TERA rollback (optional, spare tag; read new ring first) | "TERA rollback detected: counter c < last seen c+1" (may appear as Transfer snackbar after NFC screen closes); old copy not pinned; equal counters accepted | | |
| 25 | Clock sync / stale tap (optional) | ±60 s enforced; stale tap rejected | | |
| 26 | Developer suites (optional) | Current v2 suites pass (baseline 22/22, 30/30, 14/14; post-remediation counts in TESTING/STATUS); v1 suites on debug factory build only; Developer blocked while locked | | |
| 27 | Audit logs + screenshots captured | Sent with this checklist | | |

---

## 14. What is real vs what remains untested

**Baseline implemented/verified offline (2027-01-01, before the adversarial audit remediation; exact final post-remediation counts, hashes and fix status are synced in [STATUS.md](STATUS.md) and [TESTING.md](TESTING.md)):** JVM unit tests **85/85** (V2ProtocolTest 58 = 26 invariants + 32 attacks; V2SelfTestTest 3 methods wrapping 22/22 invariants, 30/30 attacks, 14/14 vectors; RealSessionV2Test 10; DataV2Test 7; legacy CoreProtocolTest 4, RealSessionTest 3), Android instrumentation **39/39 pass** on `smarterphone-test(AVD) - 14` (API 34 emulator; pre-R1; no NFC/Wi-Fi Direct/UI tests; orphan-slot sweep then had no test — a test was added during audit remediation), Python v2 reference **33/33** (output archived at `docs/test-results/v2-python-output.txt`), vector bundle SHA-256 `4e109aa6156e6f3133a962836d48890d87c43d651331a6c86c1a743079c053ea` (816,305 B, identical in three copies; vector-fixture issuer distinct from the debug factory issuer), `lintDebug` 0 errors / 13 warnings, debug + release APKs built. The release APK contains **no factory seed** hex or raw bytes (seed scan hits=[] for factory seed) but contains public v1/v2 vector-fixture seeds in assets; the debug APK contains the factory seed in DEX (expected). Audit remediation (verified in current tree where noted in STATUS/TESTING): mandatory `meta.aotbc` with hard range gates, PIN minimum length 6 + confirmation fields, neutralized vault-lock UI/log copy, Home/top-bar hidden while locked, Developer route blocked while locked, interrupted-attestation TERA repair, recovery screen shows device public key, orphan-slot sweep test, R1 real-PIN-gated disable. **Not fixed/remaining as of the audit unless STATUS says otherwise:** issuer trust anchor is the public test key; plaintext viewer cache remains until cleared; no FLAG_SECURE; no unlock throttle; TERA reset clears peer counters; exact widget labels may differ slightly — follow the app's current text. Evidence: `android/docs/test-results/` and [TESTING.md](TESTING.md).

**Implemented in the UI but not yet validated on physical hardware:** two-record NDEF ring+TERA write/read-back on NTAG215, TERA counter increments and rollback rejection on real tags, accelerometer motion-variance capture on a real hand-held tap, Wi-Fi Direct group formation/discovery, and the full two-phone UI flow. The emulator has no NFC and covered only loopback TCP (not Wi-Fi Direct). No hardware run exists yet.

**Explicit non-claims (audit-corrected):** no Tamarin/formal verification (draft model not run; no games/proofs); no post-quantum security; no physical flash sanitisation / NIST SP 800-88 claim (key destruction only; decrypted viewer cache remains until cleared); no TEE/StrongBox claim; AOTBC is a sender-reported heuristic, spoofable by a key-owning peer, arbitrary uncalibrated weights, and not a relay/distance or admission security control; TERA is a device-signed counter with TOFU first contact, equal counters accepted, no clone prevention; CoRDe/vault lock is procedural and not undetectable (revealing the primary/real PIN yields the real vault; static copy/logs/Dev/Settings have limits); "time-lock" is an app-enforced view gate, not cryptographic; FSKE is per-chunk HKDF, not forward-secret; the pinned issuer public key derives from the public test seed so anyone can mint POC rings; device compromise/malware/memory dump is out of scope.
