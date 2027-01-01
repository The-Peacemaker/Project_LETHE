# Wi-Fi Direct + local-socket transport for LETHE's two-phone path

**Status.** Originally research guidance for the two-phone work; the v0.2.0 build now implements the Wi-Fi Direct manager, the framed TCP link and the manual-IP fallback described here (manifest includes `INTERNET`, Wi-Fi state, `NEARBY_WIFI_DEVICES` and `ACCESS_FINE_LOCATION` max SDK 32). The transport was exercised between two emulators via manual IP and `adb forward`; **Wi-Fi Direct group formation/discovery itself remains hardware-untested**, and no physical NFC claim is made. Protocol bytes, channel separation and claim hygiene in [PROTOCOL.md](PROTOCOL.md) still apply.

**Interpretation.** "Port sealing time (WPS)" is not an Android or Wi-Fi Direct API term (web hits are physical telecom port seals), and it appears nowhere in the repo. It is read here as the WPS/group-formation timing window; §4 says what is and is not exposed.

**Checked** against Android Developers docs on 2026-12-31; URLs in §10. Physical-device and OEM behaviour is **not** tested by this research.

## 0. TL;DR

1. Host phone = GO: `createGroup()`. Client: `discoverPeers()` → `requestPeers()` → `connect(groupOwnerIntent = 0)`. Never have both call `createGroup()`.
2. Both sides wait for `WIFI_P2P_CONNECTION_CHANGED_ACTION`, call `requestConnectionInfo()`, and derive the socket role from `info.isGroupOwner` — not from the UI role. The GO serves on `0.0.0.0:8988`; the client connects to `info.groupOwnerAddress`.
3. Permissions: `NEARBY_WIFI_DEVICES` (`neverForLocation`) on API 33+, `ACCESS_FINE_LOCATION` (`maxSdkVersion=32`) on 26–32, plus `INTERNET`, `ACCESS_WIFI_STATE`, `CHANGE_WIFI_STATE`. **Location mode** must still be on for discovery, even on 33+.
4. Build the manual-IP fallback first: with a user-enabled hotspot it needs only `INTERNET`, works on two emulators, and exercises the socket layer before P2P.
5. Do not claim "Wi-Fi Direct" until the two physical phones have passed the test. No transport is authenticated; LETHE's ring/tap/GCM checks do the work.

## 1. Manifest and runtime permissions

```xml
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.ACCESS_WIFI_STATE" />
<uses-permission android:name="android.permission.CHANGE_WIFI_STATE" />
<uses-permission android:name="android.permission.NEARBY_WIFI_DEVICES"
    android:usesPermissionFlags="neverForLocation" />
<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION"
    android:maxSdkVersion="32" />
<uses-feature android:name="android.hardware.wifi.direct" android:required="false" />
```

| API | Runtime request | Why |
|---|---|---|
| 26–32 | `ACCESS_FINE_LOCATION` (must be **Precise** on Android 12) | Required by `discoverPeers`, `connect`, `createGroup`, `requestPeers`, `requestGroupInfo` on these releases. |
| 33–34 | `NEARBY_WIFI_DEVICES` | Required for `connect`, `createGroup`, `discoverPeers`, `requestPeers`, `requestGroupInfo`, `requestDeviceInfo`; with `neverForLocation` no location permission is needed. |
| 33+ without `neverForLocation` | `NEARBY_WIFI_DEVICES` + `ACCESS_FINE_LOCATION` | The API docs: a target-33+ app that does not assert `neverForLocation` must also hold fine location. |

- `NEARBY_WIFI_DEVICES` is a dangerous permission in the "Nearby devices" group; request it at runtime with `ActivityResultContracts.RequestPermission()` (already available through activity-compose) before any P2P call. If permanently denied, open `Settings.ACTION_APPLICATION_DETAILS_SETTINGS` with `package:$packageName`.
- Keep `ACCESS_FINE_LOCATION` capped at 32. If LETHE ever derives location from Wi-Fi, remove `neverForLocation` and declare fine location without the cap.
- `INTERNET` is needed for local TCP sockets even with no internet. `ACCESS_WIFI_STATE` / `CHANGE_WIFI_STATE` cover the Wi-Fi/P2P state checks. `CHANGE_NETWORK_STATE` / `ACCESS_NETWORK_STATE` are optional (listed by the P2P overview; needed only if you inspect/bind networks or read `LinkProperties`).
- `android:usesCleartextTraffic="false"` does **not** block raw `Socket`/`ServerSocket` (the flag is enforced by platform HTTP/FTP stacks, not raw sockets). No manifest relaxation is needed; the payload is already ciphertext.
- `WifiManager.startLocalOnlyHotspot` needs the same split (`NEARBY_WIFI_DEVICES` on 33+, `ACCESS_FINE_LOCATION` on ≤32). A hotspot the **user** enables in Settings plus a manually entered IP needs only `INTERNET` from the app.

Sources: [Wi-Fi permissions](https://developer.android.com/develop/connectivity/wifi/wifi-permissions), [Wi-Fi Direct guide](https://developer.android.com/develop/connectivity/wifi/wifi-direct), [local-only hotspot](https://developer.android.com/develop/connectivity/wifi/localonlyhotspot), [application element](https://developer.android.com/guide/topics/manifest/application-element).

## 2. Preflight: Wi-Fi, P2P support, location mode

```kotlin
val wifi = ctx.getSystemService(WifiManager::class.java)
val p2p = ctx.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
val supported = p2p != null && ctx.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT)
val wifiOn = wifi?.isWifiEnabled == true
val locOn = LocationManagerCompat.isLocationEnabled(ctx.getSystemService(LocationManager::class.java))
```

- P2P needs Wi-Fi on even though no internet is needed. On Android 10+ apps cannot toggle Wi-Fi (`WifiManager.setWifiEnabled` is deprecated and returns false for target 29+); open `Settings.ACTION_WIFI_SETTINGS`.
- **Location mode** (the global switch) must be on for `discoverPeers()`, `discoverServices()` and `requestPeers()` on every release, including 33+ with `NEARBY_WIFI_DEVICES`. `LocationManagerCompat.isLocationEnabled(...)` handles API 26–27; guide to `Settings.ACTION_LOCATION_SOURCE_SETTINGS`. This is separate from the app's permission grant.
- `WIFI_P2P_STATE_CHANGED_ACTION` carries `EXTRA_WIFI_STATE` = `WIFI_P2P_STATE_ENABLED` / `DISABLED`; re-run preflight when it changes.
- On Android 12 (API 31–32), asking for fine location shows the Precise/Approximate choice; P2P needs **Precise**. If only approximate is granted, `ACCESS_FINE_LOCATION` is denied — check that permission specifically.

Sources: [Wi-Fi Direct guide](https://developer.android.com/develop/connectivity/wifi/wifi-direct), [P2P overview](https://developer.android.com/develop/connectivity/wifi/wifip2p), [WifiManager](https://developer.android.com/reference/android/net/wifi/WifiManager).

## 3. Wi-Fi Direct flow (host GO / client)

```kotlin
manager = ctx.getSystemService(Context.WIFI_P2P_SERVICE) as WifiP2pManager
channel = manager.initialize(ctx.applicationContext, Looper.getMainLooper(), channelListener)
ctx.registerReceiver(receiver, IntentFilter().apply {
    addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
    addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
    addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
    addAction(WifiP2pManager.WIFI_P2P_THIS_DEVICE_CHANGED_ACTION)
})
```

- **Receiver flags.** These four are system broadcasts. For a target-34 app the Android 14 requirement to pass `RECEIVER_EXPORTED`/`RECEIVER_NOT_EXPORTED` does not apply when the receiver is registered only for system broadcasts, and the official Wi-Fi Direct sample registers without flags. If you prefer one code path (or add an app-defined action), use `ContextCompat.registerReceiver(ctx, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)`; it exists in core-ktx 1.13.1 and is ignored below API 33. Do not export it. Unregister in `stop()`/`onPause`.
- `WIFI_P2P_CONNECTION_CHANGED_ACTION` and `WIFI_P2P_THIS_DEVICE_CHANGED_ACTION` are **not sticky** since Android 10; call `requestConnectionInfo()` / `requestDeviceInfo()` at startup rather than relying on registration delivery.
- **Host:** cleanup (`removeGroup`, ignore failure), then `createGroup(channel, listener)`. On success call `requestGroupInfo` / `requestConnectionInfo`; the GO's group can be "formed" before a client joins. Start the server only after `groupFormed && isGroupOwner`.
- **Client:** cleanup first, then `discoverPeers(channel, listener)`. On `WIFI_P2P_PEERS_CHANGED_ACTION` call `requestPeers(channel, PeerListListener)`; `discoverPeers` `onSuccess` only means discovery started. Match the host by `deviceName`/`deviceAddress` (a host that already called `createGroup()` may report `WifiP2pDevice.isGroupOwner() == true`), then:

```kotlin
val config = WifiP2pConfig().apply {
    deviceAddress = host.deviceAddress      // String on minSdk 26
    wps.setup = WpsInfo.PBC
    groupOwnerIntent = 0                    // 0 = least inclination; 15 = max
}
manager.connect(channel, config, listener)  // onSuccess = request accepted, NOT connected
```

- `groupOwnerIntent` is a preference (0–15; default `GROUP_OWNER_INTENT_AUTO` on API 30+), not a guarantee. `createGroup()` pins the GO deterministically; the docs' normal all-P2P path is `connect()` on both sides and letting negotiation pick the GO, so do not assume intent 0 always wins when both call `connect()`. `createGroup()` is documented primarily for legacy clients but is supported and is the usual way to pin the GO.
- **Stale groups flip roles.** Per the `connect()` docs, if the current device is already in a group (or created one with `createGroup()`), `connect()` sends an *invitation to join that group* to the peer. A stale group on the client can therefore make the host join the client's group. `removeGroup()` on both sides before starting, then trust `WifiP2pInfo.isGroupOwner`.
- **Both sides:** on `WIFI_P2P_CONNECTION_CHANGED_ACTION` (and once at startup) call `requestConnectionInfo(channel, ConnectionInfoListener)`. Wait for `info.groupFormed`; then **role = `info.isGroupOwner`**. GO serves; client connects to `info.groupOwnerAddress.hostAddress`. The broadcast's `EXTRA_WIFI_P2P_INFO` also carries a `WifiP2pInfo`, but `requestConnectionInfo` is the reliable path.
- **Addressing.** AOSP's GO is `192.168.49.1` and clients get `192.168.49.x`; OEMs can differ, so never hardcode — use `groupOwnerAddress`. Do not use `WifiManager.getConnectionInfo()` for the P2P IP (deprecated API 31; it can return either network's info). The GO is the server and does not need the client's IP.
- **Cleanup** in `stop()`/`onDestroy`: close sockets, `stopPeerDiscovery`, `removeGroup` (ignore failure), unregister receiver. P2P does not replace the default network; the phone can stay on mobile or another Wi-Fi.
- **Error reasons** (`ActionListener.onFailure`): 0 `ERROR`, 1 `P2P_UNSUPPORTED`, 2 `BUSY`, 3 `NO_SERVICE_REQUESTS`, 4 `NO_PERMISSION` (added API 36; **not in compileSdk 34** — use `else` for unknown values and do not reference the constant).
- **WPS.** `wps.setup = WpsInfo.PBC` is the only WPS knob on this path. The old `WifiManager` WPS APIs are deprecated (API 28) and are for joining an AP, not for P2P.

Sources: [Wi-Fi Direct guide](https://developer.android.com/develop/connectivity/wifi/wifi-direct), [WifiP2pManager](https://developer.android.com/reference/android/net/wifi/p2p/WifiP2pManager), [WifiP2pConfig](https://developer.android.com/reference/android/net/wifi/p2p/WifiP2pConfig), [WifiP2pInfo](https://developer.android.com/reference/android/net/wifi/p2p/WifiP2pInfo), [Android 14 behavior changes](https://developer.android.com/about/versions/14/behavior-changes-14).

## 4. WPS / "port sealing" timing

- Android publishes **no** WPS-enrollment deadline, "port sealing" time, or group-formation duration. The framework opens WPS when `connect()`/an invitation is issued; the group exists from `createGroup()` (or joining) until `removeGroup()` or a teardown (Wi-Fi toggle, OEM battery/background policy, possibly idle). Drive the UI from the broadcasts; allow tens of seconds and offer Retry. Do not sleep for a magic number or assume a group survives a long NFC ceremony.
- Practical sequence: complete the ring reads and Tap1/Tap2 first if they take time, then form the group immediately before the flight. If the group drops, re-form and reconnect. Some builds reap long-idle groups (empirical; no fixed timeout is guaranteed).
- **Uncertainty flag:** if "port sealing" meant a LETHE protocol step rather than WPS, this note does not cover it.

## 5. Sockets and LETHE framing

- GO/hotspot host: `ServerSocket(8988)` binds `0.0.0.0`. Client: `Socket().apply { tcpNoDelay = true; connect(InetSocketAddress(host, 8988), 10_000) }`. Do both on `Dispatchers.IO`; set `soTimeout` (accept 60 s, reads 30–60 s); close in `finally`. Allow a short connect-retry loop after `groupFormed` (DHCP/route can lag; empirical, not documented).
- One TCP connection carries **exactly the protocol bytes**; the framing wrapper is not signed. A simple boundary-safe layout:
  - **Tap phase:** Tap1 sender → receiver, Tap2 receiver → sender, each as `BE32 length || UTF-8 JSON`. Parse and verify exactly as a tap read from NFC; the socket is untrusted.
  - **Flight:** `BE32 envelopeLen || envelope.json bytes || payload.enc bytes`, then `socket.shutdownOutput()`. The receiver reads the envelope, then the ciphertext frames until EOF, and verifies envelope signature + `integrity_hash` + GCM tags before producing plaintext. Cap `envelopeLen` (e.g. 1 MiB) and the ciphertext (policy limit); never trust the length.
  - The manifest is `integrity_hash` in the signed envelope, so a separate manifest blob is not needed with this layout. `payload.enc` is self-framing (nonce(12) + BE32 len + body). Do not concatenate two blobs without a length; the existing platform notes' warning in §3.5 applies to the old "read until close" idea.
  - Do not send the session key or plaintext. Each side derives the key from the Tap1/Tap2 X25519 exchange; the socket only carries signed taps and the sealed package.
- **Channel separation.** If taps and flight share the association, keep them as separate typed messages/connections and keep the `TapField` and flight ports distinct; record the actual channel in the UI/settings. Wi-Fi Direct's link encryption (WPA2 per the guide; newer configs may negotiate WPA3) is transport-level only; group ownership/SSID/IP is not peer authentication.

## 6. Pitfalls (Android 10–14, OEMs)

| Symptom | Likely cause | Fix |
|---|---|---|
| `discoverPeers`/`requestPeers` fails or returns empty | Location **mode** off; permission denied; Wi-Fi off | Preflight §2; guide to the right Settings screen; request the API-appropriate permission; retry discovery. |
| `SecurityException` or `onFailure(ERROR)` despite manifest | Runtime permission not granted, or wrong one for the API level | Check `checkSelfPermission`; 33+ → `NEARBY_WIFI_DEVICES`; ≤32 → `ACCESS_FINE_LOCATION` (Precise on Android 12). Missing permission can surface either way. |
| `createGroup` fails (`BUSY`) | A group already exists (stale from this or another app) | `removeGroup` both sides, wait briefly, retry; don't run P2P and hotspot together. |
| Both phones claim to be GO | Both called `createGroup`; stale group on the client; both `connect` with high intent | One host only; cleanup first; derive role from `WifiP2pInfo.isGroupOwner`; if both are GO, the non-host calls `removeGroup` and rejoins. |
| `connect` "succeeds" but no group | `onSuccess` only means the request was accepted; peer gone/out of range; WPS dialog declined; location off | Wait for `CONNECTION_CHANGED` + `groupFormed`; retry discovery/connect; accept any system dialog; fall back to manual IP. |
| Discovery empty only on some phones | OEM discovery cadence, peer already in a group, screen/background policy | Retry `discoverPeers`; have the other side stay in the foreground; keep both apps foreground; use the fallback. |
| Group drops mid-transfer | Wi-Fi toggled, OEM battery saver/background kill, idle reap, hotspot conflict | Keep the transfer foreground; close/re-form/reconnect; don't switch transports mid-flight. |
| Network confusion | Phone also on Wi-Fi/mobile; Android 11 and lower disconnect primary Wi-Fi when P2P forms, Android 12+ devices that support concurrency can keep both (the app targets 34) | Use `groupOwnerAddress` for P2P; use `ConnectivityManager`/`LinkProperties` only for the LAN fallback; don't assume both coexist. |
| Emulator has no P2P | Pre-36.5 emulator images don't support Wi-Fi Direct and are isolated | Test TCP via adb forward (§8). Emulator 36.5+ lists P2P as available (new, unverified) and shares a virtual Wi-Fi. |
| Port reachable on the LAN | Bound `0.0.0.0` | Expected for adb forward/hotspot; only ciphertext/signed taps cross; keep protocol verification; optionally bind the specific interface address if known. |

- `WIFI_P2P_*` intents need `ACCESS_WIFI_STATE` (and location/`NEARBY_WIFI_DEVICES`); register/unregister with the screen/service lifecycle.
- A peer's `deviceAddress` is a current connection target, not an authenticated identity; device names are not authenticated either. Do not treat either as the peer's LETHE identity.
- On API 33+ prefer typed `getParcelableExtra(key, Class)`; keep a pre-33 fallback (compileSdk 34 deprecates the untyped call).
- Some OEMs gate more than discovery on location mode and may show a system confirmation for an incoming connection; accept it and retry. This is not documented for AOSP.

Sources: [Wi-Fi Direct guide](https://developer.android.com/develop/connectivity/wifi/wifi-direct), [P2P overview](https://developer.android.com/develop/connectivity/wifi/wifip2p), [Android 12 behavior changes](https://developer.android.com/about/versions/12/behavior-changes-12).

## 7. Manual-IP / local-hotspot fallback

- **Host:** bind `0.0.0.0:8988`, show candidate IPv4 addresses + port, accept one connection. **Client:** enter IP + port (default 8988), connect, use the same framing.
- Enumerate local IPs without permissions:

```kotlin
fun localIpv4(): List<Pair<String, String>> =
    Collections.list(NetworkInterface.getNetworkInterfaces())
        .filter { it.isUp && !it.isLoopback }
        .flatMap { nif -> Collections.list(nif.inetAddresses)
            .filterIsInstance<Inet4Address>()
            .filter { !it.isLoopbackAddress && !it.isLinkLocalAddress }
            .map { nif.name to (it.hostAddress ?: "") } }
        .distinctBy { it.second }
```

- Show interface names: a phone on Wi-Fi + hotspot can have several addresses. For the hotspot/P2P AP interface (often `wlan0`, `ap0` or `swlan0`; AOSP local-only hotspot is commonly `192.168.43.1`), prefer the AP address; never hardcode `192.168.43.1` or `192.168.49.1`. For "both phones on the same Wi-Fi router", use the STA address from `ConnectivityManager.getLinkProperties(activeNetwork)` (needs `ACCESS_NETWORK_STATE`), not the hotspot address.
- **Hotspot options:** (a) the user enables the system hotspot and reads the host IP from LETHE — the app needs only `INTERNET`; (b) the app calls `WifiManager.startLocalOnlyHotspot(...)` (API 26+; same nearby/location permissions as P2P; the callback gives a reservation with SSID/passphrase; no internet). Prefer (a) for the permission-minimal fallback and when Nearby devices was denied.
- This path needs no location permission and no P2P support, and is also the two-emulator path. It is not a security downgrade: the socket still carries only signed taps and ciphertext. If the host has only mobile data, a hotspot is the only LAN-free fallback.

## 8. Two-emulator testing over TCP

**Emulator < 36.5** (isolated virtual routers; the task's recipe):

```bash
adb devices
adb -s emulator-5554 forward tcp:18988 tcp:8988
adb -s emulator-5554 shell ip addr show wlan0   # host emulator's own IP, not reachable from the other emulator
# In the client emulator, enter 10.0.2.2 and port 18988
adb forward --list
adb forward --remove tcp:18988
```

- `10.0.2.2` is the host loopback (`127.0.0.1`) from inside an emulator; the host-side forward delivers to `emulator-5554:8988`. The host app must bind `0.0.0.0:8988` (not only the emulator's Wi-Fi IP) or the forward won't reach it. Do not enter the host emulator's displayed Wi-Fi IP (`10.0.2.15`/`10.0.2.16`) in the other emulator — it is inside that emulator's own isolated router.
- **Emulator 36.5+:** instances share a virtual Wi-Fi; each gets `10.0.2.16`, `10.0.2.17`, …; they can reach each other directly and the docs list NSD and Wi-Fi Direct as available. Use `adb shell ip addr show wlan0` to get the host's IP and enter it in the client (no forward needed). `-feature -WiFiPacketStream` reverts to the old model. P2P between emulators is new — treat as unverified until tried.
- `adb forward` is host-side and per-serial; the client emulator needs no forward. `adb forward --remove tcp:18988` cleans up the mapping.

Sources: [Emulator network addresses](https://developer.android.com/studio/run/emulator-networking-address), [Interconnecting emulator instances](https://developer.android.com/studio/run/emulator-networking-interconnect), [adb](https://developer.android.com/tools/adb).

## 9. Recommended minimal Kotlin API shape

No new dependencies: `java.net`, `android.net.wifi.p2p`, `kotlinx-coroutines-android` and `androidx.core` are already present. Illustrative signatures only (not compiled).

```kotlin
sealed interface P2pState {
    data object Idle : P2pState
    data object Unsupported : P2pState
    data class NeedsPermission(val permission: String) : P2pState
    data object WifiOff : P2pState
    data object LocationOff : P2pState
    data class Discovering(val peers: List<WifiP2pDevice>) : P2pState
    data class GroupFormed(val isGroupOwner: Boolean, val groupOwnerAddress: String?) : P2pState
    data class Failed(val reason: Int) : P2pState
}

class WifiDirectManager(context: Context, private val scope: CoroutineScope) {
    val state: StateFlow<P2pState>
    fun startHost()                       // removeGroup -> createGroup
    fun startClient()                     // removeGroup -> discoverPeers
    fun connect(peer: WifiP2pDevice)      // groupOwnerIntent = 0, WpsInfo.PBC
    fun refresh()                         // requestConnectionInfo / requestPeers
    fun stop()                            // stopPeerDiscovery, removeGroup, unregister
}

class SocketPeerLink(private val scope: CoroutineScope, val port: Int = 8988) {
    suspend fun accept(timeoutMs: Long = 60_000): Socket   // ServerSocket on 0.0.0.0:port
    suspend fun connect(host: String, timeoutMs: Int = 10_000): Socket
    suspend fun sendFlight(socket: Socket, envelopeJson: ByteArray, ciphertext: File)
    suspend fun receiveFlight(socket: Socket, envelopeOut: File, ciphertextOut: File): ReceivedFlight
    fun close()
}
```

- `WifiDirectManager` owns the `WifiP2pManager`, `Channel`, receiver and lifecycle; emit `NeedsPermission`/`WifiOff`/`LocationOff` before calling any P2P API so the UI can guide. On `ChannelListener.onChannelDisconnected`, re-`initialize` and retry.
- `SocketPeerLink` is transport-only; it must not parse/verify LETHE JSON or frames — that stays in the core. `sendFlight`/`receiveFlight` should stream through `FileTransfer`/`Transfer` and the envelope checks, not a new crypto path.
- Optional helpers: `requiredP2pPermission(): String`, `localIpv4(): List<Pair<String, String>>`, `preflight(): P2pState`. Use `Dispatchers.IO` for all socket work.

## 10. LETHE-specific claims and sources

- This is guidance, not an implemented transport. Adding it changes the app's permission surface and must be reflected in README/STATUS/SECURITY and the claim ledger. Label the actual channel ("manual-IP TCP over hotspot" vs "Wi-Fi Direct") and do not claim radio performance or Wi-Fi Direct until the two-phone test passes.
- No transport trust: a Wi-Fi Direct group owner, hotspot client, or manually entered IP is not an authenticated peer. Keep ring/tap verification and flight GCM/manifest checks unchanged.
- Sources (Android Developers, fetched 2026-12-31): [Wi-Fi Direct guide](https://developer.android.com/develop/connectivity/wifi/wifi-direct) · [P2P overview](https://developer.android.com/develop/connectivity/wifi/wifip2p) · [Wi-Fi permissions](https://developer.android.com/develop/connectivity/wifi/wifi-permissions) · [local-only hotspot](https://developer.android.com/develop/connectivity/wifi/localonlyhotspot) · [WifiP2pManager](https://developer.android.com/reference/android/net/wifi/p2p/WifiP2pManager) · [WifiP2pConfig](https://developer.android.com/reference/android/net/wifi/p2p/WifiP2pConfig) · [WifiP2pInfo](https://developer.android.com/reference/android/net/wifi/p2p/WifiP2pInfo) · [WifiP2pDevice](https://developer.android.com/reference/android/net/wifi/p2p/WifiP2pDevice) · [Android 12 behavior changes](https://developer.android.com/about/versions/12/behavior-changes-12) · [Android 13 behavior changes](https://developer.android.com/about/versions/13/behavior-changes-13) · [Android 14 behavior changes](https://developer.android.com/about/versions/14/behavior-changes-14) · [application element](https://developer.android.com/guide/topics/manifest/application-element) · [Emulator addresses](https://developer.android.com/studio/run/emulator-networking-address) · [Interconnecting emulators](https://developer.android.com/studio/run/emulator-networking-interconnect) · [adb](https://developer.android.com/tools/adb).
- Local check: `ContextCompat.registerReceiver(..., int)` with `RECEIVER_NOT_EXPORTED`, and `LocationManagerCompat.isLocationEnabled(LocationManager)`, are present in the core 1.13.1 AAR already on the classpath.
