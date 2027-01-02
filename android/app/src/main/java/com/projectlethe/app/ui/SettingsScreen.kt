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
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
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
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.projectlethe.app.BuildConfig
import com.projectlethe.app.data.PocIssuer
import com.projectlethe.app.ui.theme.LetheAmber
import com.projectlethe.app.ui.theme.LetheBlue
import com.projectlethe.app.ui.theme.LetheMuted
import com.projectlethe.app.ui.theme.LetheOutline
import com.projectlethe.app.ui.theme.LetheRose
import com.projectlethe.app.ui.theme.LetheTeal
import com.projectlethe.app.ui.theme.LetheText

@Composable
fun SettingsScreen(ui: LetheUiState, viewModel: LetheViewModel) {
    val context = LocalContext.current
    var name by rememberSaveable(ui.identity?.name) { mutableStateOf(ui.identity?.name ?: "") }

    // CoRDe setup form. PIN material is kept only in composition state
    // (remember, not rememberSaveable) so it never enters saved instance state.
    var realPin by remember { mutableStateOf("") }
    var realPinConfirm by remember { mutableStateOf("") }
    var duressPin by remember { mutableStateOf("") }
    var duressPinConfirm by remember { mutableStateOf("") }
    val visiblePackages = ui.visiblePackages
    val visibleIds = visiblePackages.joinToString(",") { it.meta.id }
    var selectedDecoy by remember(ui.coRdeEnabled, visibleIds) {
        mutableStateOf(
            if (!ui.coRdeEnabled) {
                ui.coRdeDecoyId
                    ?: visiblePackages.firstOrNull { it.meta.isDecoy }?.meta?.id
                    ?: visiblePackages.firstOrNull()?.meta?.id
                    ?: ""
            } else {
                ""
            }
        )
    }
    var confirmDisable by rememberSaveable { mutableStateOf(false) }
    var disablePin by remember { mutableStateOf("") }
    // Signed revocation list JSON paste box (kept only in composition memory).
    var revocationImport by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "head") {
            Column {
                SectionLabel("Settings & about")
                Spacer(Modifier.height(5.dp))
                Text("How this v2 build works", style = MaterialTheme.typography.headlineMedium, color = LetheText)
                Spacer(Modifier.height(6.dp))
                Text(
                    if (ui.coRdeEnabled) {
                        "Device preferences, vault lock, developer mode, data controls and the honest claim ledger for this build."
                    } else {
                        "Device preferences, optional two-PIN vault lock setup, developer mode, data controls and the honest claim ledger for this build."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = LetheMuted
                )
            }
        }

        item(key = "name") {
            LetheCard {
                SectionLabel("Device name")
                Spacer(Modifier.height(8.dp))
                Text(
                    "A human label bound into signed taps and policy recipient checks. It is not a cryptographic identity; the ring's device key is.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = name,
                    onValueChange = { if (it.length <= 40) name = it },
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("Device name") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = LetheTeal,
                        unfocusedBorderColor = LetheOutline,
                        focusedLabelColor = LetheTeal,
                        unfocusedLabelColor = LetheMuted,
                        cursorColor = LetheTeal,
                        focusedTextColor = LetheText,
                        unfocusedTextColor = LetheText
                    )
                )
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = { viewModel.updateDeviceName(name) },
                    enabled = name.trim().isNotEmpty() && name.trim() != ui.identity?.name,
                    shape = RoundedCornerShape(14.dp)
                ) { Text("Save name") }
            }
        }

        item(key = "corde") {
            LetheCard {
                if (ui.coRdeEnabled) {
                    SectionLabel("Vault lock")
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "Vault lock is active. The vault requires a PIN to unlock; PINs are stored only as PBKDF2-HMAC-SHA256 verifiers in app-private storage. Plaintext PINs are never stored or logged.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted,
                        lineHeight = 18.sp
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        StatusChip(
                            "Vault lock active",
                            if (ui.vaultUnlocked) LetheTeal else LetheAmber
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { viewModel.lockVault() },
                            shape = RoundedCornerShape(13.dp),
                            border = BorderStroke(1.dp, LetheAmber.copy(alpha = 0.55f))
                        ) { Text("Lock vault", color = LetheAmber) }
                        OutlinedButton(
                            onClick = { confirmDisable = true },
                            shape = RoundedCornerShape(13.dp),
                            border = BorderStroke(1.dp, LetheRose.copy(alpha = 0.5f))
                        ) { Text("Disable lock", color = LetheRose) }
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Unlock with a PIN in the Vault tab. Disabling the lock requires the current PIN and clears the PIN verifiers; existing packages and keys are not changed.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted,
                        lineHeight = 17.sp
                    )
                } else {
                    SectionLabel("Vault lock · two PINs + reserved package")
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "Optional vault lock with two distinct PINs and one reserved package. It is NOT undetectable if the primary PIN is coerced: entering the primary PIN yields the real vault. " +
                            "Entering the secondary PIN clears every other package KeySlot (each deletion confirmed), clears plaintext/staging caches, and immediately opens the reserved package with the same policy/slot enforcement; only that package is visible and openable. " +
                            "Enabling requires the reserved package to be valid and currently openable (signature, bindings, integrity, manifest, policy time-lock/expiry/views and a live slot with a remaining view, checked without consuming a view). " +
                            "PINs must be at least 6 characters and not all the same character. PINs are stored only as PBKDF2-HMAC-SHA256 verifiers in app-private storage; plaintext PINs are never stored or logged. Disabled by default; requires explicit setup.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted,
                        lineHeight = 18.sp
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        StatusChip("Vault lock off", LetheMuted)
                    }
                    Spacer(Modifier.height(12.dp))
                    Text("Reserved package", style = MaterialTheme.typography.labelMedium, color = LetheMuted)
                    Spacer(Modifier.height(6.dp))
                    if (visiblePackages.isEmpty()) {
                        Text(
                            "No packages in the vault yet. Receive a package into the vault first, then return here to reserve it.",
                            style = MaterialTheme.typography.bodySmall,
                            color = LetheMuted,
                            lineHeight = 17.sp
                        )
                    } else {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            visiblePackages.forEach { summary ->
                                ChoiceChip(
                                    text = summary.meta.displayName.take(26) +
                                        " · ${summary.meta.id.take(10)}…",
                                    selected = selectedDecoy == summary.meta.id,
                                    modifier = Modifier.fillMaxWidth(),
                                    onClick = { selectedDecoy = summary.meta.id }
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = realPin,
                        onValueChange = { realPin = it.take(64) },
                        label = { Text("Primary PIN (min 6 characters)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = realPinConfirm,
                        onValueChange = { realPinConfirm = it.take(64) },
                        label = { Text("Confirm primary PIN") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = duressPin,
                        onValueChange = { duressPin = it.take(64) },
                        label = { Text("Secondary PIN (must differ)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = duressPinConfirm,
                        onValueChange = { duressPinConfirm = it.take(64) },
                        label = { Text("Confirm secondary PIN") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                    val pinsMatch = realPin.isNotEmpty() && realPin == realPinConfirm &&
                        duressPin.isNotEmpty() && duressPin == duressPinConfirm
                    if (realPinConfirm.isNotEmpty() && duressPinConfirm.isNotEmpty() && !pinsMatch) {
                        Spacer(Modifier.height(4.dp))
                        Text("PINs do not match their confirmation fields.", style = MaterialTheme.typography.bodySmall, color = LetheRose)
                    }
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = {
                            viewModel.enableCoRDe(realPin, duressPin, selectedDecoy)
                            realPin = ""
                            realPinConfirm = ""
                            duressPin = ""
                            duressPinConfirm = ""
                        },
                        enabled = pinsMatch && selectedDecoy.isNotBlank(),
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text("Enable vault lock")
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Enabling locks the vault; unlock with a PIN in the Vault tab. To change the reserved package later, disable the lock first and re-enable with fresh PINs.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted,
                        lineHeight = 17.sp
                    )
                }
            }
        }

        item(key = "dev") {
            LetheCard {
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        SectionLabel("Developer mode")
                        Spacer(Modifier.height(5.dp))
                        Text("Test bench & protocol inspector", style = MaterialTheme.typography.titleMedium, color = LetheText)
                    }
                    Switch(checked = ui.devEnabled, onCheckedChange = { viewModel.setDeveloperMode(it) })
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    "Enables the Developer tab: v2 invariants (22), v2 attack battery (30), v2 Python vectors (14), optional v1 reference suites, v2 file-flight benchmark, audit log and AOTBC/TERA notes.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
                if (ui.devEnabled) {
                    Spacer(Modifier.height(10.dp))
                    StatusChip("Developer tab available in the bottom bar", LetheTeal)
                }
            }
        }

        item(key = "data") {
            LetheCard {
                SectionLabel("Data & cache controls")
                Spacer(Modifier.height(8.dp))
                Text(
                    "Ciphertext, signed envelopes and wrapped slots live in no-backup app storage. A decrypted view lands in app cache only for the current viewing session and is deleted when you leave the package view, lock the vault, use the secondary PIN, clear the cache, or restart the app; screenshots/screen recording are blocked with FLAG_SECURE. Clearing the cache does not change any package. An external viewer you launch may copy the plaintext outside the app's control.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
                Spacer(Modifier.height(10.dp))
                OutlinedButton(
                    onClick = { viewModel.clearOpenedCache() },
                    modifier = Modifier.fillMaxWidth().height(44.dp),
                    shape = RoundedCornerShape(13.dp),
                    border = BorderStroke(1.dp, LetheOutline)
                ) { Text("Clear decrypted cache copies", color = LetheText) }
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = { viewModel.clearLogs() },
                    modifier = Modifier.fillMaxWidth().height(44.dp),
                    shape = RoundedCornerShape(13.dp),
                    border = BorderStroke(1.dp, LetheOutline)
                ) { Text("Clear audit log", color = LetheText) }
                Spacer(Modifier.height(8.dp))
                Text(
                    "The audit log contains protocol events and non-secret metadata only. It never records private keys, seeds, session keys, plaintext, PINs or decrypted bytes.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 17.sp
                )
            }
        }

        item(key = "revocation") {
            LetheCard {
                SectionLabel("Signed revocation list · offline verifier check")
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    when {
                        ui.revocationError != null -> StatusChip("Revocation state error", LetheRose)
                        !ui.revocationLoaded -> StatusChip("No revocation list", LetheMuted)
                        else -> StatusChip("Revocation epoch ${ui.revocationEpoch}", LetheTeal)
                    }
                    if (ui.ownRingRevoked) StatusChip("Own ring revoked", LetheRose)
                }
                Spacer(Modifier.height(8.dp))
                if (ui.revocationLoaded) {
                    InfoRow("Epoch", ui.revocationEpoch?.toString() ?: "—", mono = true)
                    InfoRow("Revoked entries", ui.revocationEntries.toString(), mono = true)
                    InfoRow("List hash", shortHex(ui.revocationHash ?: "", 16, 8), mono = true, valueColor = LetheBlue)
                    InfoRow("Issuer signature", "verified under pinned issuer", valueColor = LetheTeal)
                    InfoRow(
                        "This phone's ring",
                        if (ui.ownRingRevoked) "revoked — rejected" else "not revoked",
                        valueColor = if (ui.ownRingRevoked) LetheRose else LetheTeal
                    )
                } else if (ui.revocationError != null) {
                    Text(
                        "Stored revocation state is corrupt or unreadable; revocation checks fail closed. ${ui.revocationError}",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheRose
                    )
                } else {
                    Text(
                        "No signed revocation list has been imported yet. Rings are still checked against the pinned issuer and per-tap TERA; importing a list enables revocation rejection at ring import/load, peer pin and session start.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted
                    )
                }
                Spacer(Modifier.height(8.dp))
                InfoRow("Pinned issuer", shortHex(PocIssuer.PUBLIC_KEY_HEX, 16, 8), mono = true)
                Spacer(Modifier.height(8.dp))
                Text(
                    "Import the JSON signed by the offline provisioning authority. The list is verified under the pinned issuer public key; rollback (lower epoch), forks (same epoch with a different list) and wrong-issuer/tampered lists are rejected, and corrupt stored state fails closed. Offline limit: a revoked ring is rejected only by verifiers that hold the current signed list — an un-updated device can still be shown the old ring. Recovery/replacement rings are minted only by the offline authority (issuer recover), which also emits a new signed revocation list; this app cannot self-recover without it.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = revocationImport,
                    onValueChange = { revocationImport = it },
                    label = { Text("Signed revocation list JSON") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                    maxLines = 6
                )
                Spacer(Modifier.height(8.dp))
                OutlinedButton(
                    onClick = {
                        viewModel.importRevocationList(revocationImport)
                        revocationImport = ""
                    },
                    enabled = revocationImport.isNotBlank(),
                    modifier = Modifier.fillMaxWidth().height(44.dp),
                    shape = RoundedCornerShape(13.dp),
                    border = BorderStroke(1.dp, LetheOutline)
                ) { Text("Import signed revocation list", color = LetheText) }
            }
        }

        item(key = "trust-anchor") {
            LetheCard {
                SectionLabel("Trust anchor · issuer public key")
                Spacer(Modifier.height(8.dp))
                Text(
                    if (PocIssuer.factoryMode) {
                        "Debug/factory build: pins the documented non-production test issuer public key and carries its test seed so one test phone can provision rings locally. Never use for real secrets."
                    } else {
                        "Release verifier-only build: pins the production-style issuer public key below and carries NO issuer private seed. Rings and signed revocation lists must be produced by the offline provisioning authority and imported."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
                Spacer(Modifier.height(6.dp))
                MonoBlock(PocIssuer.PUBLIC_KEY_HEX.chunked(64).joinToString("\n"), textColor = LetheBlue)
            }
        }

        item(key = "claims") {
            LetheCard(containerColor = androidx.compose.ui.graphics.Color(0xFF0B1626), borderColor = LetheBlue.copy(alpha = 0.25f)) {
                SectionLabel("Claim ledger · what this build shows")
                Spacer(Modifier.height(8.dp))
                ClaimLine(
                    "Implemented in code",
                    "Ed25519 identities and issuer-attested 128-byte rings; signed Tap1/Tap2 with full-transcript challenge binding and a signed per-tap TERA proof (meta.tera counter + 105-byte device-signed record; owner self-attest with interrupted-attestation repair; peer pin baseline and monotonic tap audit); X25519 + HKDF-SHA256 session keys; v3 per-chunk FSKE ratchet with AAD context and authenticated manifest (ciphertext digest + HMAC-SHA256 manifest MAC); AES-256-GCM frames; signed PCCP envelope with policy_digest, recipient_pub binding, time-lock not_before, expiry and carried multi-policy; wrapped KeySlot lifecycle with confirmed deletion; device-reported AOTBC telemetry (tap timing, accelerometer motion variance, retries, attestation) with hard range gates and a signed extra verification round (fresh challenge/nonce, second NFC tap, transcript hash bound into the keys) when valid gates score below 0.70; signed issuer revocation list import with epoch/rollback/fork/issuer checks (rejects revoked rings at load/import, peer pin and session start); optional two-PIN vault lock (PBKDF2 verifiers + reserved package validated before enabling) whose secondary PIN destroys all other slots, clears caches and auto-opens the reserved package with normal policy enforcement; real NFC + Wi-Fi Direct / manual-IP TCP transport; FLAG_SECURE; factory issuer split (debug factory-enabled, release verifier-only) with release hardware-backed identity requirement and app-level biometric/device-credential gate before signing; test bench 22 invariants / 30 attacks / 14 Python vectors plus v3 suites.",
                    LetheTeal
                )
                ClaimLine(
                    "Validated in this build",
                    "JVM unit tests cover the v1 reference suites, v2/v3 protocol, session, extra-round, TERA binding, revocation and hardware-policy logic; Android instrumentation tests exercise Keystore, data stores, vault, decoy validation/auto-open, revocation store and loopback session paths on an emulator; debug and release APKs build. Physical NFC + TERA + AOTBC and Wi-Fi Direct/manual-IP behavior must be validated on the two-phone hardware test. In release builds hardware-backed signing requires AndroidKeyStore Ed25519 at TEE/StrongBox (API 33+) with no wrapped-software fallback, and a real BiometricPrompt/device-credential authentication must succeed before signing; debug builds allow Keystore-software/wrapped-software and bypass the prompt for emulator automation. Keystore AES wrapping keys are used per package, but the public API does not report their security level, so no TEE/StrongBox wrapping claim is made.",
                    LetheBlue
                )
                ClaimLine(
                    "Limitations & honest limits",
                    "Not formally verified. No post-quantum migration yet. TERA detects stale/replayed tag copies and counter rollback at the next local check, but does not prevent a simultaneous clone made before the next attestation and does not replace the device private key. The AOTBC extra round and per-tap TERA are liveness/freshness and transcript-binding controls, not physical-distance or clone proofs; AOTBC inputs are device-reported, never HKDF input, and hard-gate failures still reject immediately. Revocation is enforced only by verifiers holding the current signed list (offline limit), and corrupt stored revocation state fails closed. The two-PIN vault lock with a reserved package is procedural and not undetectable if the primary PIN is coerced; each secondary-PIN auto-open consumes one policy view. Biometric gating is app-level (no Keystore CryptoObject/user-auth-bound key) and cancellation/errors fail closed. Plaintext cache copies are deleted on leaving a package, lock, secondary-PIN unlock and app start, but external viewers may copy already-delivered plaintext. AndroidKeyStore wrapping-key security level is not exposed via public API. There is no physical NAND sanitisation guarantee. Debug builds embed the documented non-production test issuer seed; release builds are verifier-only and require importing a factory-provisioned ring. Recovery requires the offline provisioning authority (issuer recover) to mint a replacement ring and signed revocation list.",
                    LetheAmber
                )
                ClaimLine(
                    "Out of scope",
                    "Device malware or compromise, relay/distance attacks, side channels, a malicious viewer that skips the cooperating gate, copies made of already-delivered plaintext, coercion beyond the optional two-PIN vault lock setup, un-updated verifiers that never import the revocation list, and flash-level physical sanitisation. Nothing here is formally verified or unhackable.",
                    LetheRose
                )
            }
        }

        item(key = "links") {
            LetheCard {
                SectionLabel("Source & paper")
                Spacer(Modifier.height(6.dp))
                LinkRow("Project_LETHE reference core", "github.com/The-Peacemaker/Project_LETHE") {
                    openUrl(context, "https://github.com/The-Peacemaker/Project_LETHE")
                }
                LinkRow("LETHE build-state dossier / paper notes", "blogs.benedictchacko.tech") {
                    openUrl(context, "https://blogs.benedictchacko.tech/blog/lethe-cryptographic-erasure")
                }
                LinkRow("This Android port", "github.com/The-Peacemaker/Project_LETHE/tree/main/android") {
                    openUrl(context, "https://github.com/The-Peacemaker/Project_LETHE/tree/main/android")
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    "LETHE Android ${BuildConfig.VERSION_NAME} · v2 protocol build · INTERNET permission is used only for local TCP peer sockets; no server, cloud or analytics.\nA research prototype for a paper; not for real secrets.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 17.sp
                )
            }
        }
    }

    if (confirmDisable) {
        AlertDialog(
            onDismissRequest = { confirmDisable = false; disablePin = "" },
            containerColor = com.projectlethe.app.ui.theme.LetheSurfaceHigh,
            title = { Text("Disable vault lock?", color = LetheText) },
            text = {
                Column {
                    Text(
                        "Enter the current PIN to remove the vault lock. Existing packages and keys are not changed.",
                        color = LetheMuted
                    )
                    Spacer(Modifier.height(10.dp))
                    OutlinedTextField(
                        value = disablePin,
                        onValueChange = { disablePin = it.take(64) },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Current PIN") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        shape = RoundedCornerShape(14.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = LetheTeal,
                            unfocusedBorderColor = LetheOutline,
                            focusedLabelColor = LetheTeal,
                            unfocusedLabelColor = LetheMuted,
                            cursorColor = LetheTeal,
                            focusedTextColor = LetheText,
                            unfocusedTextColor = LetheText
                        )
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val supplied = disablePin
                    disablePin = ""
                    confirmDisable = false
                    viewModel.disableCoRDe(supplied)
                    realPin = ""
                    realPinConfirm = ""
                    duressPin = ""
                    duressPinConfirm = ""
                }) { Text("Disable", color = LetheRose) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDisable = false }) { Text("Cancel", color = LetheText) }
            }
        )
    }
}

@Composable
private fun ClaimLine(title: String, body: String, color: androidx.compose.ui.graphics.Color) {
    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp), verticalAlignment = Alignment.Top) {
        Spacer(
            modifier = Modifier
                .padding(top = 6.dp)
                .size(6.dp)
                .then(Modifier)
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = color)
            Spacer(Modifier.height(2.dp))
            Text(body, style = MaterialTheme.typography.bodySmall, color = LetheMuted, lineHeight = 18.sp)
        }
    }
}

@Composable
private fun LinkRow(title: String, subtitle: String, onClick: () -> Unit) {
    TextButton(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(horizontal = 0.dp, vertical = 8.dp)
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = LetheText)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = LetheMuted)
        }
        Icon(Icons.Rounded.OpenInNew, contentDescription = null, tint = LetheTeal, modifier = Modifier.size(17.dp))
    }
}
