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
    var duressPin by remember { mutableStateOf("") }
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
                        "Device preferences, CoRDe duress-PIN vault setup, developer mode, data controls and the honest claim ledger for this build."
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
                        "Unlock with a PIN in the Vault tab. Disabling the lock requires the current real PIN and clears the PIN verifiers; existing packages and keys are not changed.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted,
                        lineHeight = 17.sp
                    )
                } else {
                    SectionLabel("CoRDe · duress PIN + pre-designated decoy")
                    Spacer(Modifier.height(8.dp))
                    Text(
                        "CoRDe is a duress PIN plus a pre-designated decoy package. It is NOT undetectable if the real PIN is coerced: entering the real PIN yields the real vault. " +
                            "Entering the duress PIN destroys every real package KeySlot (each deletion confirmed) and leaves only the decoy package visible and openable. " +
                            "PINs are stored only as PBKDF2-HMAC-SHA256 verifiers in app-private storage; plaintext PINs are never stored or logged. Disabled by default; requires explicit setup.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted,
                        lineHeight = 18.sp
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        StatusChip("CoRDe disabled", LetheMuted)
                    }
                    Spacer(Modifier.height(12.dp))
                    Text("Reserved decoy package", style = MaterialTheme.typography.labelMedium, color = LetheMuted)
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
                                        (if (summary.meta.isDecoy) " · decoy" else "") +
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
                        label = { Text("Real PIN") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(6.dp))
                    OutlinedTextField(
                        value = duressPin,
                        onValueChange = { duressPin = it.take(64) },
                        label = { Text("Duress PIN (must differ)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = {
                            viewModel.enableCoRDe(realPin, duressPin, selectedDecoy)
                            realPin = ""
                            duressPin = ""
                        },
                        enabled = realPin.isNotEmpty() && duressPin.isNotEmpty() && selectedDecoy.isNotBlank(),
                        modifier = Modifier.fillMaxWidth().height(46.dp),
                        shape = RoundedCornerShape(14.dp)
                    ) {
                        Text("Enable CoRDe")
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "Enabling locks the vault; unlock with a PIN in the Vault tab. To change the reserved package later, disable CoRDe first and re-enable with fresh PINs.",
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
                    "Ciphertext, signed envelopes and wrapped slots live in no-backup app storage. A decrypted view lands in app cache only for the current session; clearing it does not change any package.",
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

        item(key = "claims") {
            LetheCard(containerColor = androidx.compose.ui.graphics.Color(0xFF0B1626), borderColor = LetheBlue.copy(alpha = 0.25f)) {
                SectionLabel("Claim ledger · what this build shows")
                Spacer(Modifier.height(8.dp))
                ClaimLine(
                    "Implemented in code (v2)",
                    "Ed25519 identities and issuer-attested 128-byte rings; signed Tap1/Tap2 v2 with full-transcript challenge binding; X25519 + HKDF-SHA256 session keys; per-chunk FSKE keys with AAD context and authenticated manifest (ciphertext digest + HMAC-SHA256 manifest MAC); AES-256-GCM v2 frames; signed PCCP v2 envelope with policy_digest, recipient_pub binding, time-lock not_before, expiry and multi-policy; wrapped KeySlot lifecycle with confirmed deletion; measured AOTBC from real tap timing, accelerometer motion variance, retries and TERA attestation; TERA two-record NDEF ring + monotonic signed counter (owner self-attest, peer pin rollback check); CoRDe PBKDF2 duress PIN + pre-designated decoy with real-key destruction; real NFC + Wi-Fi Direct / manual-IP TCP transport; factory issuer split (debug factory-enabled, release verifier-only); v2 test bench 22 invariants / 30 attacks / 14 Python vectors.",
                    LetheTeal
                )
                ClaimLine(
                    "Validated in this build",
                    "JVM unit tests cover the v1 reference suites and the v2 suites: 22 v2 invariants, 30 v2 attacks, 14 v2 Python reference vectors, plus v2 data/session/vault tests. Android instrumentation tests compile; debug and release APKs build. Physical NFC + TERA + AOTBC and Wi-Fi Direct/manual-IP behavior must be validated on the two-phone hardware test. Keystore Ed25519 is used where the probe passes with a Keystore-wrapped software fallback otherwise; Keystore AES wrapping keys are used per package, but the public API does not report their security level, so no TEE/StrongBox wrapping claim is made.",
                    LetheBlue
                )
                ClaimLine(
                    "Limitations & honest limits",
                    "Not formally verified. No post-quantum migration yet. TERA detects stale/replayed tag copies and counter rollback, but does not prevent a simultaneous clone made before the next attestation and does not replace the device private key. CoRDe is a duress PIN + pre-designated decoy; it is not undetectable if the real PIN is coerced. AOTBC is a measured admission gate only (score >= 0.70) and is never an HKDF input. AndroidKeyStore wrapping-key security level is not exposed via public API. There is no physical NAND sanitisation guarantee. Debug builds embed the documented non-production test issuer seed; release builds are verifier-only and require importing a factory-provisioned ring.",
                    LetheAmber
                )
                ClaimLine(
                    "Out of scope",
                    "Device malware or compromise, relay/distance attacks, side channels, a malicious viewer that skips the cooperating gate, copies made of already-delivered plaintext, coercion beyond CoRDe's explicit duress-PIN setup, and flash-level physical sanitisation. Nothing here is formally verified or unhackable.",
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
                        "Enter the current real PIN to remove the vault lock. Existing packages and keys are not changed.",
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
                    duressPin = ""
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
