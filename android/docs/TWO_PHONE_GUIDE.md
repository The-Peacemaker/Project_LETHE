# Two-phone LETHE — operator guide

**Version:** 0.2.0-poc · **Scope:** real two-phone transfer with physical NFC ring pinning, Wi-Fi Direct or manual-IP TCP link, receiver-side vault enforcement.

> **Hardware status, stated plainly.** The link, ring-pin validation, tap handshake, envelope and receiver vault path were exercised end to end between **two Android 14 emulators** over a real forwarded TCP connection (manual IP). The emulator has no NFC, so each emulator used the documented **pasted ring image** test fallback. **Physical NTAG215 reads/writes and Wi-Fi Direct group formation/discovery have not been tested on two physical phones in this build.** The user has two rings and two NFC phones ready; the steps below are what to run on them. Do not treat a successful emulator run as proof that a particular phone's NFC antenna or OEM Wi-Fi Direct stack works.

## 1. What you need

- Two Android 8.0+ (API 26+) phones with NFC, Wi-Fi and (for the Wi-Fi Direct join path) Location services.
- Two NTAG215 rings. One ring is written per phone; the two images are different because each ring is bound to that phone's device key.
- The v0.2.0-poc APK installed on both phones.
- Optional: a shared Wi-Fi network or phone hotspot for the manual-IP fallback.

## 2. One-time setup on each phone

1. Open the app and accept the device identity and ring creation. The **Device** screen shows the current name (for example `alpha`), the device key and the ring's full 128-byte hex image.
2. On the **Device & ring** screen, tap **Write this ring to an NFC tag** and hold that phone's NTAG215 ring to the NFC antenna. The app writes one NDEF MIME record (`application/vnd.lethe.ring`, 128-byte payload) and reads it back to verify it. Move the ring away after success.
3. Label the rings physically (A for phone A, B for phone B). Do not use phone A's ring on phone B unless you deliberately re-provision it for phone B's device key.
4. To make the two phones distinguishable in the UI, rename one of them on the **Device** screen (for example, phone A `alpha`, phone B `bravo`). Names are labels; the ring's device key is the security identity. The app does not require distinct names.

The POC issuer private key is embedded in the APK. These are demo rings accepted by this build only, not a production factory trust chain.

## 3. Pin the other phone's ring (out-of-band step)

Do this on **both** phones before starting the link.

1. Phone A: **Home → Send to the other phone** → role **Send**.
2. Phone B: **Home → Send to the other phone** → role **Receive**.
3. On phone A, under **Pin the other phone's ring**, tap **Read the other phone's ring (NFC)**. Hold **phone B's ring (B)** to phone A's NFC antenna. The app verifies the issuer seal, rejects its own ring, and shows **Peer ring pinned** with the peer's device key.
4. On phone B, do the same with **phone A's ring (A)**.
5. Check that each phone shows the other's device key. The pinned ring image is the only expected peer identity for the session. A different ring — including an attacker's validly issued ring — makes Tap1 or Tap2 fail.

If either phone has no NFC (emulator), the **No NFC here? Paste the other phone's ring image** field accepts the other phone's 128-byte image as hex (256 chars) or base64. **This is an emulator/test fallback, not an OOB pin.** On real phones use the NFC read.

## 4. Choose the peer link

The link is untrusted. Only signed taps, the signed PCCP envelope and AES-256-GCM ciphertext travel over it. HELLO/READY names are informational.

### Option A — Wi-Fi Direct (no router)

1. Both phones: turn **Wi-Fi on**. Turn **Location services on** (required for peer discovery even on Android 13+).
2. Phone A: tap **Host**. Android 13+ asks for **Nearby Wi-Fi Devices**; Android 8–12 asks for fine location. Allow it. Phone A creates a Wi-Fi Direct group.
3. Phone B: tap **Find host phone** (allow its permission prompt), wait for the peer list, then tap **Connect to <phone A>**.
4. The group forms. The app derives the socket role from `WifiP2pInfo.isGroupOwner`: the group owner calls `ServerSocket` on port `8988`; the joiner connects to `groupOwnerAddress:8988`. A host typically becomes group owner on `192.168.49.1`, but the address is read from the API and not hardcoded.
5. The transfer starts automatically once connected. Keep both screens awake and on the transfer screen.

If the group or discovery fails, use Option B. Common causes: a stale group from a previous app/run, Wi-Fi or Location off, permission denied, or an OEM that restricts Wi-Fi Direct. The app removes a stale group and retries `createGroup` once.

### Option B — Manual IP / shared Wi-Fi or hotspot (fallback, also used for the emulator run)

1. Put both phones on the same Wi-Fi or one phone's hotspot. A phone-to-phone hotspot is fine where the carrier/OEM allows it; a shared router is simplest.
2. Phone A (sender): tap **Host: start listening**. The app listens on `0.0.0.0:8988` and lists its local IPv4 addresses. Give phone B the shown IP and port `8988`.
3. Phone B (receiver): enter that IP and port in the **Host IP** / **Port** fields, then tap **Joiner: connect**.
4. The same framed TCP protocol runs. If the host shows several IPs, use the one on the shared Wi-Fi/hotspot interface. On Android 11+, if the two phones cannot reach each other, check that the hotspot client-isolation setting is off and that no VPN is intercepting local traffic.

### Two-emulator test recipe (what was actually run)

The Android emulator has no NFC and emulator Wi-Fi Direct is unreliable. Use manual IP and the paste-ring fallback:

```powershell
# Host emulator 5554: start the app's Host: start listening, then:
adb -s emulator-5554 forward tcp:18988 tcp:8988
# Joiner emulator 5556: enter 10.0.2.2 port 18988 in the app, then Joiner: connect
```

Each emulator's ring image can be read from its debug app sandbox (`adb -s <serial> exec-out run-as com.projectlethe.app cat shared_prefs/lethe_ring.xml`) and pasted into the other emulator. The host listener binds all interfaces, so the forward reaches it. This was run on 31 Dec 2026: transfer reached **Done** on the sender, **Awaiting receiver acceptance** on the receiver, the receiver accepted into its vault, one view decrypted the sample and destroyed its wrapping key, and the slot directory was empty.

## 5. What happens on the wire

1. `HELLO` / `READY` — names, device public keys, nonces, timestamps. Hints only; not trusted for identity.
2. Sender (Alpha) sends signed **Tap1** (issuer-attested ring, X25519 ephemeral, nonce, challenge, session id, AOTBC score, receiver label). Receiver (Bravo) verifies the ring against the **NFC-pinned sender ring**, audits issuer seal, tap signature, ±60 s freshness, replay memory and AOTBC ≥ 0.70, then answers with signed **Tap2**.
3. Sender verifies Tap2 against the **NFC-pinned receiver ring** and challenge response. Both derive the same AES-256 key via X25519 + HKDF-SHA256. The key is never sent.
4. Sender seals the file to a temporary local ciphertext copy (64 KiB AES-256-GCM frames, SHA-256 manifest), signs a PCCP envelope, sends ENVELOPE + FLIGHT_META + raw FLIGHT_CHUNK frames. Receiver verifies the envelope signature, sender key = pinned sender ring key, recipient, signed hash = manifest, and the SHA-256 of the received ciphertext. It does not decrypt yet.
5. Receiver accepts into its vault: `VaultStore.ingestReceivedPackage` moves ciphertext to `payload.enc`, writes envelope and metadata, and creates a **fresh receiver-local** AndroidKeyStore-wrapped KeySlot. The receiver's view then enforces recipient, expiry, view budget, envelope/peer/hash checks and every GCM tag. The final permitted view deletes the receiver's wrapping key and unlinks its slot.

## 6. Receiver acceptance, view and erasure

- After the flight, the receiver shows the envelope summary and **Accept into this phone's vault**. Accepting stores ciphertext only; it does not decrypt.
- Tap **Open received package in the vault**, then **Take the permitted view (N views left)**. On a one-view package the result shows **Key destroyed**, the wrapping-key deletion confirmation, and the slot file removed.
- Returning to the vault shows **Key destroyed**. A second access is rejected with **“Access denied. Cryptographic key has been destroyed.”**
- The ciphertext file and its signed envelope remain on disk as unreadable noise. Plaintext already viewed/exported and the app's cache copy are outside the erasure guarantee.

## 7. Failure and security notes

- **Wrong ring** → sender rejects Tap2 or receiver rejects Tap1 before any envelope/flight. The message names the ring pin mismatch.
- **Tampered envelope/manifest/ciphertext** → receiver rejects before acceptance. It never calls `takeView`.
- **Wrong recipient or expired policy** → receiver vault rejects on accept or on view; expiry cleanup is bound to the authenticated peer.
- **Cancelled transfer** → sockets and server are closed; receiver staged ciphertext is deleted under `cache/transfer-verify`; pending receiver key bytes are wiped; any Wi-Fi Direct group is removed. Cleanup is best-effort: a killed process can leave ciphertext staging in cache until the next launch/cache clear. Accepting into the vault and discarding are serialized (Cancel/Discard is blocked while Accept runs).
- **Link encryption is not identity.** Wi-Fi Direct's link protection (WPA2/WPA3 depending on configuration) is transport-only. LETHE authenticity comes from the pinned ring's Ed25519 device key, the signed taps and the signed PCCP envelope.
- **NFC is OOB identity, not a file channel.** Only the 128-byte public ring image is read/written; the file never goes over NFC.
- **Still a POC:** embedded demo issuer, debug-signed release, no TLS, no measured AOTBC, no formal verification, no production factory custody. Do not use with real secrets.

## 8. If something fails

| Symptom | Check |
|---|---|
| NFC read does nothing | NFC enabled; ring is NTAG215; hold the ring flat on the phone's antenna; try moving it slowly; make sure the ring was written by the same app build/issuer. |
| "that is this phone's ring" | You tapped the wrong ring. Read the other phone's ring. |
| Wi-Fi Direct discovery empty | Wi-Fi and Location services on; permission granted; retry **Find host phone**; check the host tapped **Host**; try manual IP. |
| Permission denied | Android 13+ needs Nearby Wi-Fi Devices; Android 8–12 needs fine location. Grant it in system Settings → Apps → LETHE. |
| Joiner cannot connect | Both on the same Wi-Fi/hotspot; correct host IP and port; host is listening; client isolation/VPN off; host firewall on a phone hotspot may block it. |
| Sender says Done but receiver not accepting | Look at the receiver's screen; the package is only in memory until **Accept into this phone's vault**. If the receiver app died, restart the transfer. |
| Receiver rejects package | Rings must be the exact images pinned; envelope/manifest must match; recipient must be the receiver's label or `*`; package must not be expired. |

For background on Wi-Fi Direct permissions and emulator networking, see [WIFI_DIRECT_NOTES.md](WIFI_DIRECT_NOTES.md). For the test evidence, see [TESTING.md](TESTING.md#two-emulator-end-to-end-run). For the independent review, see [TWO_PHONE_REVIEW.md](TWO_PHONE_REVIEW.md).
