package com.projectlethe.app.ui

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
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Error
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.projectlethe.app.data.PocIssuer
import com.projectlethe.app.selftest.CheckResult
import com.projectlethe.app.selftest.SuiteResult
import com.projectlethe.app.ui.theme.LetheAmber
import com.projectlethe.app.ui.theme.LetheBlue
import com.projectlethe.app.ui.theme.LetheMuted
import com.projectlethe.app.ui.theme.LetheOutline
import com.projectlethe.app.ui.theme.LetheRose
import com.projectlethe.app.ui.theme.LetheTeal
import com.projectlethe.app.ui.theme.LetheText

@Composable
fun DevScreen(ui: LetheUiState, viewModel: LetheViewModel) {
    val context = LocalContext.current

    LazyColumn(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "head") {
            Column {
                SectionLabel("Developer mode")
                Spacer(Modifier.height(5.dp))
                Text("Test bench", style = MaterialTheme.typography.headlineMedium, color = LetheText)
                Spacer(Modifier.height(6.dp))
                Text(
                    "Everything here runs on the phone against the same v2 core the product flow uses. These are deterministic logic checks and local file measurements — not a formal verification, radio test or side-channel evaluation.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = LetheMuted
                )
            }
        }

        item(key = "v2-head") {
            Column {
                SectionLabel("Protocol v2 · primary suites")
                Spacer(Modifier.height(4.dp))
                Text("v2 verification", style = MaterialTheme.typography.titleLarge, color = LetheText)
            }
        }
        item(key = "invariants-v2") {
            SuiteCard(
                title = "v2 invariants (22)",
                subtitle = "PROTOCOL_V2.md core: TERA, vault lock, PCCP v2, FSKE/AAD, manifest MAC, AOTBC telemetry, policy time-lock/multi-policy",
                result = ui.selfTestV2,
                running = ui.runningSuite == "selftest_v2",
                anyRunning = ui.runningSuite != null,
                onRun = viewModel::runSelfTestV2
            )
        }
        item(key = "attacks-v2") {
            SuiteCard(
                title = "v2 attack battery (30)",
                subtitle = "Tampered AAD/chunk/reorder/truncate, policy edit, time-lock, wrong recipient, session swap, TERA rollback/replay, manifest/receipt forgery, AOTBC cases, malformed frames",
                result = ui.attackSuiteV2,
                running = ui.runningSuite == "attacks_v2",
                anyRunning = ui.runningSuite != null,
                onRun = viewModel::runAttackBatteryV2
            )
        }
        item(key = "vectors-v2") {
            SuiteCard(
                title = "v2 Python vectors (14)",
                subtitle = "Ed25519 · ring · TERA · vault lock · Tap v2 transcript · X25519 · HKDF · FSKE/GCM v2 frames · PCCP v2 · manifest MAC · AOTBC · JSON",
                result = ui.vectorSuiteV2,
                running = ui.runningSuite == "vectors_v2",
                anyRunning = ui.runningSuite != null,
                onRun = viewModel::runVectorChecksV2
            )
        }

        if (PocIssuer.factoryMode) {
            item(key = "v1-head") {
                Column {
                    SectionLabel("Protocol v1 · reference suites")
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "Kept for comparison with the original v1 vectors; the product flow no longer uses v1. Hidden in verifier-only builds because v1 selftests require factory ring provisioning.",
                        style = MaterialTheme.typography.bodySmall,
                        color = LetheMuted
                    )
                }
            }
            item(key = "invariants") {
                SuiteCard(
                    title = "v1 reference invariants (15)",
                    subtitle = "lethe_self_test.py port · phases 1–9",
                    result = ui.selfTest,
                    running = ui.runningSuite == "selftest",
                    anyRunning = ui.runningSuite != null,
                    onRun = viewModel::runSelfTest
                )
            }
            item(key = "attacks") {
                SuiteCard(
                    title = "v1 reference attacks (15)",
                    subtitle = "lethe_attacks.py port · stated threat model",
                    result = ui.attackSuite,
                    running = ui.runningSuite == "attacks",
                    anyRunning = ui.runningSuite != null,
                    onRun = viewModel::runAttackBattery
                )
            }
            item(key = "vectors") {
                SuiteCard(
                    title = "v1 reference Python vectors (8)",
                    subtitle = "Ed25519 · ring · Tap1/Tap2 · X25519 · HKDF · GCM frames · PCCP · KeySlot · JSON",
                    result = ui.vectorSuite,
                    running = ui.runningSuite == "vectors",
                    anyRunning = ui.runningSuite != null,
                    onRun = viewModel::runVectorChecks
                )
            }
        }

        item(key = "notes") {
            LetheCard {
                SectionLabel("AOTBC telemetry · TERA · policy notes")
                Spacer(Modifier.height(8.dp))
                Text(
                    "AOTBC sender-reported admission heuristic (hard range gates + score >= 0.70, fail-closed):",
                    style = MaterialTheme.typography.labelLarge,
                    color = LetheText
                )
                Spacer(Modifier.height(4.dp))
                MonoBlock(
                    "score = round3(0.20*s_dur + 0.20*s_mot + 0.20*s_ret + 0.40*s_att)\n" +
                        "s_dur = 1.0 if 80 <= tap_ms <= 1500 else max(0, 1 - dist(tap_ms,[80,1500])/3000)\n" +
                        "s_mot = 1 / (1 + 4*motion_var)      # population variance of |accel|\n" +
                        "s_ret = max(0, 1 - 0.15*retries)    # failed/retried taps on this screen\n" +
                        "s_att = 1.0 if attestation else 0.0 # issuer + TERA verified\n" +
                        "hard gates: attestation==true, 50 <= tap_ms <= 5000, motion_var <= 0.5, retries <= 3\n" +
                        "gate: score >= 0.70; score is NEVER an HKDF input; heuristic only, not a relay/distance proof",
                    textColor = LetheBlue
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    "Collected on the NFC peer-ring read: tap duration runs from the tag callback start to read completion, motion_var comes from the Android accelerometer collector, retries count failed taps while the reader screen is open, and attestation is true only when the issuer seal and TERA signature verified. These values are signed by the sender and are self-reported; the receiver recomputes the formula and enforces the hard range gates, but AOTBC is not independently measured by the receiver and not a relay/distance bound. There is no caller-supplied trust score and no clock-skew knob: the product flow uses real clocks and the ±60 s freshness window. v2 requires meta.aotbc on every peer tap: missing, out-of-range or weak AOTBC fails closed, and trust_score must be in [0,1] and match the recomputed score.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    "TERA (Tamper-Evident Ring Attestation): second NDEF MIME record (105 B) = version 0x02 ‖ owner_id(16) ‖ SHA256(ring)[:16] ‖ counter(8 BE) ‖ Ed25519_device_sig(64). Owner self-attest increments when counter == local counter (rewrite + read-back verified); counter == local+1 with a valid signature repairs an interrupted prior attestation by advancing the local counter; any other mismatch = clone/rollback tamper, fail closed. Peer pin requires counter >= last seen for that ring. Honest limit: detects stale/replayed tag copies, not a simultaneous clone made before the next attestation; does not replace the device private key.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
                Spacer(Modifier.height(10.dp))
                Text(
                    "PCCP v2 policy: signature → policy_digest binding → session binding → recipient selection (recipient_pub hex or *) → max_views → time-lock not_before → expiry → destruction = cryptographic_erasure. Policy digest is bound into every frame AAD. Vault lock: PBKDF2 PIN verifiers + a single reserved package; the secondary PIN clears every other KeySlot and preserves only the reserved package. Mandatory AOTBC telemetry: v2 requires meta.aotbc with hard range gates (attestation true, tap_ms 50-5000, motion_var <= 0.5, retries <= 3) plus score >= 0.70; missing/weak fails closed; trust_score must be in [0,1] and match the recomputed score.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
            }
        }

        item(key = "benchmark") {
            LetheCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        SectionLabel("v2 file-flight benchmark")
                        Spacer(Modifier.height(5.dp))
                        Text("FSKE + AES-256-GCM on this phone", style = MaterialTheme.typography.titleMedium, color = LetheText)
                    }
                    Button(
                        onClick = { viewModel.runBenchmark() },
                        enabled = !ui.benchmarkRunning,
                        shape = RoundedCornerShape(13.dp)
                    ) {
                        if (ui.benchmarkRunning) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), color = LetheTeal, strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(17.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Run 4 sizes")
                        }
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    "0.1, 1, 5 and 20 MiB; each is sealed into v2 frames and opened/verified (size, digest, manifest MAC and every GCM tag), then hash-compared using local temp files. No radio or energy measurement.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
                if (ui.benchmark.isNotEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    ui.benchmark.forEach { row ->
                        Column(modifier = Modifier.padding(vertical = 5.dp)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(row.label, style = MaterialTheme.typography.titleSmall, color = LetheText)
                                Text(
                                    "${row.chunkCount} frames · ${formatBytes(row.ciphertextBytes)} sealed",
                                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                    color = LetheBlue
                                )
                            }
                            Text(
                                "seal ${row.sealMs} ms · open/verify ${row.openMs} ms · ${formatBytes(row.plaintextBytes)} plaintext",
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                color = LetheMuted
                            )
                        }
                    }
                }
            }
        }

        item(key = "log") {
            LetheCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        SectionLabel("Audit log")
                        Spacer(Modifier.height(4.dp))
                        Text("${ui.logs.size} recent event(s)", style = MaterialTheme.typography.bodySmall, color = LetheMuted)
                    }
                    TextButton(onClick = {
                        copyText(context, "Audit log", ui.logs.takeLast(200).joinToString("\n") { it.line() })
                    }) { Text("Copy", color = LetheTeal) }
                    TextButton(onClick = { viewModel.clearLogs() }) { Text("Clear", color = LetheRose) }
                }
                Spacer(Modifier.height(8.dp))
                if (ui.logs.isEmpty()) {
                    Text("No events recorded yet.", style = MaterialTheme.typography.bodySmall, color = LetheMuted)
                } else {
                    MonoBlock(
                        ui.logs.takeLast(40).joinToString("\n") { it.line() },
                        textColor = LetheMuted
                    )
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    "Logs contain protocol events and non-secret metadata only. Session keys, private keys, seeds, PINs and plaintext are never written here.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 17.sp
                )
            }
        }

        item(key = "dev-foot") {
            Text(
                "Operator note: these suites are deterministic scripted checks run once per invocation — not statistical trials, radio tests, memory-safety proofs or formal verification. Hardware NFC/TERA/AOTBC and Wi-Fi Direct/manual-IP behavior must be validated on physical phones; formal verification, post-quantum migration and physical NAND sanitisation guarantees remain out of scope.",
                style = MaterialTheme.typography.bodySmall,
                color = LetheMuted,
                lineHeight = 17.sp
            )
        }
    }
}

@Composable
private fun SuiteCard(
    title: String,
    subtitle: String,
    result: SuiteResult?,
    running: Boolean,
    anyRunning: Boolean,
    onRun: () -> Unit
) {
    var expanded by remember(result) { mutableStateOf(result != null) }
    LetheCard {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleMedium, color = LetheText)
                Spacer(Modifier.height(3.dp))
                Text(subtitle, style = MaterialTheme.typography.bodySmall, color = LetheMuted, lineHeight = 17.sp)
            }
            Spacer(Modifier.width(10.dp))
            Button(
                onClick = onRun,
                enabled = !anyRunning,
                shape = RoundedCornerShape(13.dp),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
            ) {
                if (running) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), color = LetheTeal, strokeWidth = 2.dp)
                } else {
                    Icon(Icons.Rounded.PlayArrow, contentDescription = null, modifier = Modifier.size(17.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Run")
                }
            }
        }
        if (result != null) {
            Spacer(Modifier.height(12.dp))
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                StatusChip(
                    "${result.passed}/${result.total} passed" + if (result.failed > 0) " · ${result.failed} failed" else "",
                    if (result.ok) LetheTeal else LetheRose,
                    icon = if (result.ok) Icons.Rounded.CheckCircle else Icons.Rounded.Error
                )
                Spacer(Modifier.weight(1f))
                TextButton(onClick = { expanded = !expanded }) {
                    Text(if (expanded) "Hide details" else "Show details", color = LetheTeal)
                }
            }
            if (expanded) {
                Spacer(Modifier.height(6.dp))
                result.results.forEach { check -> CheckRow(check) }
            }
        }
    }
}

@Composable
private fun CheckRow(check: CheckResult) {
    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp), verticalAlignment = Alignment.Top) {
        Icon(
            if (check.passed) Icons.Rounded.CheckCircle else Icons.Rounded.Error,
            contentDescription = null,
            tint = if (check.passed) LetheTeal else LetheRose,
            modifier = Modifier.padding(top = 1.dp).size(16.dp)
        )
        Spacer(Modifier.width(8.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                "${check.id.toString().padStart(2, '0')}. ${check.name}",
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
                color = if (check.passed) LetheText else LetheRose
            )
            if (check.detail.isNotBlank()) {
                Text(check.detail, style = MaterialTheme.typography.bodySmall, color = LetheMuted, lineHeight = 17.sp)
            }
        }
    }
}
