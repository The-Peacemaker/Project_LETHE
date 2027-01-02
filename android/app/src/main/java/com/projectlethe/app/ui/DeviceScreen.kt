package com.projectlethe.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.projectlethe.app.core.toHex
import com.projectlethe.app.data.KeyMode
import com.projectlethe.app.data.PocIssuer
import com.projectlethe.app.ui.theme.LetheAmber
import com.projectlethe.app.ui.theme.LetheBlue
import com.projectlethe.app.ui.theme.LetheMuted
import com.projectlethe.app.ui.theme.LetheOutline
import com.projectlethe.app.ui.theme.LetheRose
import com.projectlethe.app.ui.theme.LetheSurfaceHigh
import com.projectlethe.app.ui.theme.LetheTeal
import com.projectlethe.app.ui.theme.LetheText

@Composable
fun DeviceScreen(ui: LetheUiState, viewModel: LetheViewModel) {
    val context = LocalContext.current
    val identity = ui.identity
    val ring = ui.ring
    val nfcState = rememberNfcState()
    val nfcAvailable = nfcState.adapter != null
    val nfcOn = nfcAvailable && nfcState.enabled
    var nfcMode by remember { mutableStateOf<NfcMode?>(null) }
    var confirmRing by remember { mutableStateOf(false) }
    var confirmIdentity by remember { mutableStateOf(false) }
    var importText by rememberSaveable { mutableStateOf("") }

    if (identity == null || ring == null) {
        Text("Loading device…", color = LetheMuted, modifier = Modifier.padding(24.dp))
        return
    }

    if (nfcMode != null) {
        NfcRingScreen(
            mode = nfcMode!!,
            currentRing = ring,
            viewModel = viewModel,
            identity = identity,
            onBack = { nfcMode = null },
            onLog = viewModel::logNfcEvent
        )
        return
    }

    val factoryMode = PocIssuer.factoryMode
    val keystoreChipText = when {
        identity.keyMode == KeyMode.KEYSTORE_ED25519 && identity.securityLevel == "tee" -> "Keystore · TEE"
        identity.keyMode == KeyMode.KEYSTORE_ED25519 && identity.securityLevel == "software" -> "Keystore · software"
        identity.keyMode == KeyMode.KEYSTORE_ED25519 -> "Keystore · level unknown"
        else -> "Wrapped software"
    }
    val keystoreChipColor = if (identity.hardwareBackedSigning) LetheTeal else LetheAmber

    LazyColumn(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "head") {
            Column {
                SectionLabel("Device identity & wearable root · v2")
                Spacer(Modifier.height(5.dp))
                Text("Device & ring", style = MaterialTheme.typography.headlineMedium, color = LetheText)
                Spacer(Modifier.height(6.dp))
                Text(
                    "The signing identity is bound to a 128-byte issuer-attested ring. On the tag, a second NDEF record (TERA) carries a device-signed monotonic counter. The ring is public, copyable identity — not a vault.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = LetheMuted
                )
            }
        }

        item(key = "issuer") {
            LetheCard {
                SectionLabel("Issuer mode · factory split")
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    StatusChip(
                        if (factoryMode) "Factory provisioning enabled" else "Verifier-only",
                        if (factoryMode) LetheAmber else LetheTeal
                    )
                    if (factoryMode) StatusChip("Debug build", LetheMuted)
                }
                Spacer(Modifier.height(8.dp))
                InfoRow("Issuer pub", shortHex(PocIssuer.PUBLIC_KEY_HEX, 16, 8), mono = true)
                Spacer(Modifier.height(4.dp))
                MonoBlock(PocIssuer.PUBLIC_KEY_HEX.chunked(64).joinToString("\n"), textColor = LetheBlue)
                Spacer(Modifier.height(6.dp))
                Text(
                    if (factoryMode) {
                        "This build carries the documented, non-production test issuer seed, so it can provision rings locally (and provision a ring for the other test phone's device key via the offline tool). Release builds are verifier-only and pin a separate production-style issuer public key with no private seed compiled in. Recovery/replacement rings and signed revocation lists are produced only by the offline provisioning authority (issuer recover) and imported here; this app cannot self-recover without that authority."
                    } else {
                        "This verifier-only build pins only the 32-byte issuer public key (the release trust anchor shown above) and carries no factory issuer seed. Provision rings and signed revocation lists with the offline provisioning authority and import them here; provisioning is hidden. Recovery after loss/compromise requires the offline authority (issuer recover) to mint a replacement ring and a signed revocation list revoking the old ring. (Committed test vector fixtures in assets contain separate unpinned test seeds that cannot mint rings for this issuer.)"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
            }
        }

        item(key = "identity") {
            LetheCard {
                SectionLabel("Device identity")
                Spacer(Modifier.height(8.dp))
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(identity.name, style = MaterialTheme.typography.titleLarge, color = LetheText)
                        Spacer(Modifier.height(2.dp))
                        Text("Ed25519 · 16-byte device UUID", style = MaterialTheme.typography.bodySmall, color = LetheMuted)
                    }
                    StatusChip(keystoreChipText, keystoreChipColor)
                }
                Spacer(Modifier.height(10.dp))
                InfoRow("Device UID", identity.uidHex, mono = true)
                InfoRow("Key custody", identity.modeLabel)
                InfoRow("Security", identity.securityLabel, valueColor = if (identity.hardwareBackedSigning) LetheTeal else LetheAmber)
                InfoRow("Created", formatTimestamp(identity.createdAt))
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Public key · 32 B", style = MaterialTheme.typography.labelMedium, color = LetheMuted, modifier = Modifier.weight(1f))
                    TextButton(onClick = { copyText(context, "Public key", identity.publicKeyHex) }) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, tint = LetheTeal, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("Copy", color = LetheTeal)
                    }
                }
                MonoBlock(identity.publicKeyHex.chunked(64).joinToString("\n"), textColor = LetheBlue)
                Spacer(Modifier.height(8.dp))
                Text(
                    if (identity.keyMode == KeyMode.KEYSTORE_ED25519) {
                        "The private key was generated inside AndroidKeyStore and is non-exportable. In the two-phone flow this device signs Tap1/Tap2, its PCCP envelope and TERA ring attestations through Keystore; the app never sees the private bytes. Verification uses the raw 32-byte public key with BouncyCastle. Release builds require AndroidKeyStore Ed25519 at TEE or StrongBox (API 33+) and refuse wrapped-software identities; debug/POC builds may use Keystore-software keys. Release builds also require a real biometric or device-credential prompt (app-level gate) before any identity signing; cancellation or errors abort the operation."
                    } else {
                        "This device did not pass the AndroidKeyStore Ed25519 probe, so the debug/POC fallback is a 32-byte software Ed25519 seed wrapped under a non-exportable Keystore AES-256-GCM key. Signing unwraps the seed into app memory for the duration of one signature and then wipes it. This is not hardware-backed signing and release builds reject this mode."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
            }
        }

        item(key = "ring") {
            LetheCard {
                SectionLabel("Ring + TERA")
                Spacer(Modifier.height(8.dp))
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Issuer-attested identity + counter", style = MaterialTheme.typography.titleLarge, color = LetheText)
                        Spacer(Modifier.height(2.dp))
                        Text("NTAG215 image · 128 B ring + 105 B TERA record", style = MaterialTheme.typography.bodySmall, color = LetheMuted)
                    }
                    StatusChip("128 / 504 B", LetheBlue)
                }
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    StatusChip("Issuer seal valid", LetheTeal, icon = Icons.Rounded.VerifiedUser)
                    StatusChip("Bound to this key", LetheTeal)
                    StatusChip("TERA counter ${ui.teraCounter}", LetheBlue)
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    when {
                        ui.ownRingRevoked -> StatusChip("Revoked by list", LetheRose)
                        ui.revocationError != null -> StatusChip("Revocation unavailable", LetheRose)
                        ui.revocationLoaded -> StatusChip("Not revoked · epoch ${ui.revocationEpoch}", LetheTeal)
                        else -> StatusChip("No revocation list imported", LetheMuted)
                    }
                }
                Spacer(Modifier.height(8.dp))
                InfoRow("Owner ID", ring.ownerId.toHex(), mono = true)
                InfoRow("Recovery hash", ring.recoveryHash.toHex(), mono = true)
                InfoRow("Device key", ring.devicePub.toHex().take(24) + "…", mono = true)
                InfoRow("TERA counter", ui.teraCounter.toString(), mono = true, valueColor = LetheBlue)
                InfoRow("Issuer", shortHex(PocIssuer.PUBLIC_KEY_HEX, 16, 8), mono = true)
                Spacer(Modifier.height(10.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Ring image · 128 B", style = MaterialTheme.typography.labelMedium, color = LetheMuted, modifier = Modifier.weight(1f))
                    TextButton(onClick = { copyText(context, "Ring image", ring.pack().toHex()) }) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, tint = LetheTeal, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(5.dp))
                        Text("Copy", color = LetheTeal)
                    }
                }
                MonoBlock(ring.pack().toHex().chunked(64).joinToString("\n"), textColor = LetheBlue)
                Spacer(Modifier.height(8.dp))
                Text(
                    "Layout: owner_id(16) ‖ device_pub(32) ‖ SHA256(recovery_code)[:16] ‖ Ed25519_issuer_sig(64). " +
                        "TERA record: version 0x02 ‖ owner_id(16) ‖ SHA256(ring)[:16] ‖ counter(8 BE) ‖ Ed25519_device_sig(64), " +
                        "signed by the device key bound in the ring. TERA detects stale/replayed tag copies; it does not prevent a simultaneous clone made before the next attestation and does not replace the device private key.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
            }
        }

        item(key = "actions") {
            LetheCard {
                SectionLabel("Ring & identity actions")
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = { nfcMode = NfcMode.WRITE_OWN },
                    enabled = nfcOn,
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                    shape = RoundedCornerShape(14.dp)
                ) {
                    Icon(Icons.Rounded.Nfc, contentDescription = null, modifier = Modifier.size(19.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Write ring + TERA to NFC tag")
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { nfcMode = NfcMode.READ_VERIFY },
                    enabled = nfcOn,
                    modifier = Modifier.fillMaxWidth().height(46.dp),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, LetheOutline)
                ) {
                    Icon(Icons.Rounded.Nfc, contentDescription = null, tint = LetheTeal, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Read & verify ring (TERA)", color = LetheText)
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { nfcMode = NfcMode.ATTEST_OWN },
                    enabled = nfcOn,
                    modifier = Modifier.fillMaxWidth().height(46.dp),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, LetheOutline)
                ) {
                    Icon(Icons.Rounded.VerifiedUser, contentDescription = null, tint = LetheTeal, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Attest ring (TERA increment)", color = LetheText)
                }
                if (!nfcAvailable) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "No NFC reader is available here. NFC write/read/attest need a physical NFC-capable phone and an NTAG215 tag.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted,
                        lineHeight = 17.sp
                    )
                } else if (!nfcOn) {
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "NFC is turned off on this phone. Enable it in system settings to write, read or attest a ring.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheAmber,
                        lineHeight = 17.sp
                    )
                    TextButton(onClick = { openNfcSettings(context) }) {
                        Text("Open NFC settings", color = LetheAmber)
                    }
                }
                Spacer(Modifier.height(14.dp))
                SectionLabel("Import factory-provisioned ring")
                Spacer(Modifier.height(6.dp))
                Text(
                    "Always available (especially in verifier-only builds): paste the 128-byte ring image as 256 hex characters or base64. It must verify under the pinned issuer key and match this device's public key.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 17.sp
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = importText,
                    onValueChange = { importText = it },
                    label = { Text("Ring image (256 hex or base64)") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                    maxLines = 4
                )
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { viewModel.importRing(importText) },
                    enabled = importText.isNotBlank(),
                    modifier = Modifier.fillMaxWidth().height(46.dp),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, LetheOutline)
                ) {
                    Text("Import ring image", color = LetheText)
                }
                if (factoryMode) {
                    Spacer(Modifier.height(12.dp))
                    OutlinedButton(
                        onClick = { confirmRing = true },
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                        shape = RoundedCornerShape(14.dp),
                        border = BorderStroke(1.dp, LetheOutline)
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, tint = LetheBlue, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Provision a new ring for this key", color = LetheText)
                    }
                }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { confirmIdentity = true },
                    modifier = Modifier.fillMaxWidth().height(46.dp),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, LetheRose.copy(alpha = 0.5f))
                ) {
                    Text("Rotate device identity & ring", color = LetheRose)
                }
            }
        }

        item(key = "issuer-note") {
            LetheCard(containerColor = LetheSurfaceHigh.copy(alpha = 0.42f)) {
                SectionLabel("Issuer custody · v2 split")
                Spacer(Modifier.height(8.dp))
                Text(
                    "Factory builds (debug) carry the documented non-production test issuer seed so one test phone can provision rings for the other; it is not a production secret. Release builds are verifier-only: no issuer private key is compiled in, and rings and signed revocation lists must be imported from the offline provisioning authority. Production generates a fresh issuer keypair offline and ships only its 32-byte public key (the release trust anchor) in the verifier build. Import signed revocation lists in Settings; revocation is enforced only by devices holding the current list. Recovery uses the offline authority's issuer recover command to mint a replacement ring and signed revocation list, both imported here. Do not trust rings from this demo issuer for anything real.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
            }
        }
    }

    if (confirmRing) {
        AlertDialog(
            onDismissRequest = { confirmRing = false },
            containerColor = LetheSurfaceHigh,
            title = { Text("Provision a new ring?", color = LetheText) },
            text = {
                Text(
                    "A fresh owner ID, recovery hash and issuer signature will be generated for the same device key. Existing packages are unaffected. The old ring becomes an unrelated identity until it is rewritten; rewrite the tag with the new ring + TERA record.",
                    color = LetheMuted
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmRing = false
                    viewModel.resetRing()
                }) { Text("Provision", color = LetheTeal) }
            },
            dismissButton = { TextButton(onClick = { confirmRing = false }) { Text("Cancel", color = LetheText) } }
        )
    }

    if (confirmIdentity) {
        AlertDialog(
            onDismissRequest = { confirmIdentity = false },
            containerColor = LetheSurfaceHigh,
            title = { Text("Rotate identity & ring?", color = LetheText) },
            text = {
                Text(
                    if (factoryMode) {
                        "The old device key is deleted from AndroidKeyStore and cannot be recovered. A new Ed25519 identity and a new ring are created; TERA counters for the old ring are cleared. Existing packages keep their slot keys and sender-key records, but received packages bound to the old device public key will no longer open, and this device's ring and signed transcript identity change."
                    } else {
                        "The old device key is deleted from AndroidKeyStore and cannot be recovered. A new Ed25519 identity is created; this verifier-only build cannot provision a ring, so the recovery screen will show the new device public key and ask you to import a factory-provisioned ring image bound to it. Received packages bound to the old device public key will no longer open."
                    },
                    color = LetheMuted
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmIdentity = false
                    viewModel.resetIdentity()
                }) { Text("Rotate", color = LetheRose) }
            },
            dismissButton = { TextButton(onClick = { confirmIdentity = false }) { Text("Cancel", color = LetheText) } }
        )
    }
}
