package com.projectlethe.app.ui

import android.content.Context
import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.NfcManager
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import com.projectlethe.app.core.Ring
import com.projectlethe.app.core.toHex
import com.projectlethe.app.core.v2.AotbcInput
import com.projectlethe.app.core.v2.SelfAttestAction
import com.projectlethe.app.core.v2.TeraV2
import com.projectlethe.app.core.v2.V2
import com.projectlethe.app.data.AotbcCollector
import com.projectlethe.app.data.DeviceIdentity
import com.projectlethe.app.data.NfcRing
import com.projectlethe.app.data.NfcRingRead
import com.projectlethe.app.data.PocIssuer
import com.projectlethe.app.ui.theme.LetheAmber
import com.projectlethe.app.ui.theme.LetheBlue
import com.projectlethe.app.ui.theme.LetheMuted
import com.projectlethe.app.ui.theme.LetheOutline
import com.projectlethe.app.ui.theme.LetheRose
import com.projectlethe.app.ui.theme.LetheTeal
import com.projectlethe.app.ui.theme.LetheText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

enum class NfcMode {
    /** Read the other phone's ring + TERA and measure AOTBC from the tap. */
    READ_PEER,
    /** Read any ring + TERA and display verified info. */
    READ_VERIFY,
    /** Write this phone's ring + current-counter TERA record. */
    WRITE_OWN,
    /** Owner self-attest: verify counter == local, increment, rewrite, read back. */
    ATTEST_OWN
}

data class NfcState(val adapter: NfcAdapter?, val enabled: Boolean)

/** Adapter existence + enabled state, refreshed whenever the screen resumes. */
@Composable
fun rememberNfcState(): NfcState {
    val context = LocalContext.current
    val adapter = remember(context) {
        (context.getSystemService(Context.NFC_SERVICE) as? NfcManager)?.defaultAdapter
    }
    var enabled by remember { mutableStateOf(false) }
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner, adapter) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                enabled = try {
                    adapter?.isEnabled == true
                } catch (_: Exception) {
                    false
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        enabled = try {
            adapter?.isEnabled == true
        } catch (_: Exception) {
            false
        }
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    return NfcState(adapter, enabled)
}

fun openNfcSettings(context: Context) {
    try {
        context.startActivity(Intent(Settings.ACTION_NFC_SETTINGS))
    } catch (_: Exception) {
        try {
            context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
        } catch (_: Exception) {
        }
    }
}

/**
 * Real NDEF read/write UI for the 128-byte ring image plus the 105-byte TERA
 * record (PROTOCOL_V2.md §6).
 *
 * Uses reader mode without FLAG_READER_SKIP_NDEF_CHECK so the platform reads
 * the NDEF message before handing us the Tag. All tag I/O happens off the main
 * thread. This path requires a physical NFC-capable phone and an NTAG215 tag.
 */
@Composable
fun NfcRingScreen(
    mode: NfcMode,
    currentRing: Ring,
    viewModel: LetheViewModel,
    identity: DeviceIdentity?,
    onBack: () -> Unit,
    onLog: (String, String) -> Unit,
    onPeerRead: ((NfcRingRead, AotbcInput, Double, Int) -> Unit)? = null
) {
    val context = LocalContext.current
    val activity = remember(context) { context.findActivity() }
    val nfcState = rememberNfcState()
    val adapter = nfcState.adapter
    val nfcOn = nfcState.enabled
    val scope = rememberCoroutineScope()
    val busy = remember { AtomicBoolean(false) }
    val collector = remember { AotbcCollector(context) }
    var retries by remember { mutableIntStateOf(0) }
    var localOwnCounter by remember(currentRing.pack().contentHashCode()) {
        mutableStateOf(viewModel.teraStore.ownCounter(currentRing))
    }

    var instruction by remember(mode) {
        mutableStateOf(
            when (mode) {
                NfcMode.READ_PEER -> "Hold the OTHER phone's ring to the back of this phone to read it, verify TERA and measure AOTBC."
                NfcMode.READ_VERIFY -> "Hold a LETHE ring to the back of this phone to read and verify its ring and TERA record."
                NfcMode.WRITE_OWN -> "Hold an NTAG215 ring to the back of the phone to write this device's ring + TERA record."
                NfcMode.ATTEST_OWN -> "Hold THIS phone's ring to the back of the phone to self-attest and increment its TERA counter."
            }
        )
    }
    var busyNow by remember { mutableStateOf(false) }
    var success by remember { mutableStateOf<Boolean?>(null) }
    var detail by remember { mutableStateOf("") }
    var scannedRing by remember { mutableStateOf<Ring?>(null) }
    var scannedTeraCounter by remember { mutableStateOf<Long?>(null) }
    var scannedAotbc by remember { mutableStateOf<AotbcInput?>(null) }
    var scannedDurationMs by remember { mutableStateOf<Double?>(null) }
    var scannedRetries by remember { mutableStateOf(0) }
    var scannedIsThisDevice by remember { mutableStateOf<Boolean?>(null) }

    BackHandler(onBack = onBack)

    DisposableEffect(activity, adapter, mode, nfcOn) {
        if (activity == null || adapter == null || !nfcOn) {
            onDispose { }
        } else {
            if (mode == NfcMode.READ_PEER) {
                collector.startSampling()
            }
            val callback = NfcAdapter.ReaderCallback { tag ->
                if (!busy.compareAndSet(false, true)) return@ReaderCallback
                val startedNs = System.nanoTime()
                scope.launch {
                    busyNow = true
                    success = null
                    scannedRing = null
                    scannedTeraCounter = null
                    scannedAotbc = null
                    scannedDurationMs = null
                    scannedRetries = 0
                    scannedIsThisDevice = null
                    try {
                        when (mode) {
                            NfcMode.READ_PEER -> {
                                val read = withContext(Dispatchers.IO) {
                                    NfcRing.readV2(tag, PocIssuer.publicKey, requireTera = true)
                                }
                                val durationMs = (System.nanoTime() - startedNs) / 1_000_000.0
                                val aotbc = collector.measure(durationMs, retries, attestation = true)
                                val score = aotbc.score()
                                val isOwn = read.ring.devicePub.contentEquals(currentRing.devicePub)
                                scannedRing = read.ring
                                scannedTeraCounter = read.teraRecord?.counter
                                scannedAotbc = aotbc
                                scannedDurationMs = durationMs
                                scannedRetries = retries
                                scannedIsThisDevice = isOwn
                                success = true
                                detail = "Ring verified: issuer seal valid, TERA signature valid (counter ${read.teraRecord?.counter}), " +
                                    "AOTBC ${String.format(Locale.US, "%.3f", score)} " +
                                    "(tap ${String.format(Locale.US, "%.1f", durationMs)} ms, " +
                                    "motion_var ${String.format(Locale.US, "%.4f", aotbc.motionVar)}, " +
                                    "retries ${aotbc.retries}, attestation ${aotbc.attestation})."
                                instruction = "Ring read. Hold another ring, or close this screen."
                                onLog(
                                    "INFO",
                                    "NFC peer ring read: issuer seal + TERA verified, counter ${read.teraRecord?.counter}, " +
                                        "AOTBC ${String.format(Locale.US, "%.3f", score)} " +
                                        "(${if (isOwn) "this device" else "another device"})"
                                )
                                if (!isOwn) {
                                    onPeerRead?.invoke(read, aotbc, durationMs, retries)
                                }
                            }

                            NfcMode.READ_VERIFY -> {
                                val read = withContext(Dispatchers.IO) {
                                    NfcRing.readV2(tag, PocIssuer.publicKey, requireTera = true)
                                }
                                val isOwn = read.ring.devicePub.contentEquals(currentRing.devicePub)
                                scannedRing = read.ring
                                scannedTeraCounter = read.teraRecord?.counter
                                scannedIsThisDevice = isOwn
                                success = true
                                detail = "Ring verified: issuer seal valid, 128-byte ring payload, TERA signature valid " +
                                    "(counter ${read.teraRecord?.counter}), owner ${read.ring.ownerId.toHex().take(16)}…"
                                instruction = "Ring read. You can hold another ring, or close this screen."
                                onLog(
                                    "INFO",
                                    "NFC ring read: issuer seal + TERA verified, counter ${read.teraRecord?.counter}, owner ${read.ring.ownerId.toHex().take(16)}… " +
                                        "(${if (isOwn) "this device" else "another device"})"
                                )
                            }

                            NfcMode.WRITE_OWN -> {
                                val signer = identity
                                    ?: throw IOException("No device identity is available to sign the TERA record")
                                if (!viewModel.ensureSigningAuth(
                                        "Authenticate to sign LETHE ring record",
                                        "Confirm you are the device owner"
                                    )
                                ) {
                                    throw IOException("Authentication required to sign the TERA ring record")
                                }
                                val (counter, writeResult) = withContext(Dispatchers.IO) {
                                    val tera = viewModel.teraStore
                                    val own = tera.ownCounter(currentRing)
                                    val payload = TeraV2.createRecord(currentRing, signer, own)
                                    // writeV2 performs the strict byte-for-byte read-back
                                    // on already NDEF-formatted tags; no duplicate read.
                                    val result = NfcRing.writeV2(tag, currentRing, PocIssuer.publicKey, payload)
                                    own to result
                                }
                                localOwnCounter = counter
                                scannedRing = currentRing
                                scannedTeraCounter = counter
                                scannedIsThisDevice = true
                                success = true
                                if (writeResult.readBackVerified) {
                                    detail = "Wrote 2 NDEF MIME records (ring 128 B + TERA 105 B, counter $counter) and verified by read-back: " +
                                        "owner ${currentRing.ownerId.toHex().take(16)}…, issuer seal and TERA signature valid."
                                    instruction = "Ring + TERA written and read-back verified. Close this screen."
                                    onLog(
                                        "INFO",
                                        "NFC ring + TERA written and read-back verified: ring ${Ring.NDEF_MIME_TYPE}, TERA ${V2.TERA_MIME}, counter $counter"
                                    )
                                } else {
                                    detail = "Formatted the tag and wrote 2 NDEF MIME records (ring 128 B + TERA 105 B, counter $counter). " +
                                        "A newly formatted tag cannot be read back on the same discovery; tap the tag once more with " +
                                        "'Read & verify ring' to confirm."
                                    instruction = "Formatted and written — tap once more to verify."
                                    onLog(
                                        "INFO",
                                        "NFC ring + TERA formatted and written; read-back verification pending a second tap: " +
                                            "ring ${Ring.NDEF_MIME_TYPE}, TERA ${V2.TERA_MIME}, counter $counter"
                                    )
                                }
                            }

                            NfcMode.ATTEST_OWN -> {
                                val signer = identity
                                    ?: throw IOException("No device identity is available to sign the TERA record")
                                if (!viewModel.ensureSigningAuth(
                                        "Authenticate to sign LETHE ring attestation",
                                        "Confirm you are the device owner"
                                    )
                                ) {
                                    throw IOException("Authentication required to sign the TERA ring attestation")
                                }
                                val (action, before, after) = withContext(Dispatchers.IO) {
                                    val read = NfcRing.readV2(tag, PocIssuer.publicKey, requireTera = true)
                                    if (!read.ring.pack().contentEquals(currentRing.pack())) {
                                        throw IOException("This tag is not this phone's ring — refusing to attest another device's tag")
                                    }
                                    val tera = viewModel.teraStore
                                    val local = tera.ownCounter(currentRing)
                                    val payload = read.teraPayload
                                        ?: throw IOException("Tag is missing the required TERA record")
                                    // Hard fail-closed decision: equal -> increment;
                                    // local+1 with a valid signature -> repair an
                                    // interrupted prior attestation; anything else is tamper.
                                    val decision = TeraV2.checkSelfAttestForUpdate(payload, currentRing, local)
                                    when (decision.action) {
                                        SelfAttestAction.REPAIR -> {
                                            tera.setOwnCounter(currentRing, decision.targetCounter)
                                            Triple(SelfAttestAction.REPAIR, decision.targetCounter, decision.targetCounter)
                                        }
                                        SelfAttestAction.INCREMENT -> {
                                            val next = decision.targetCounter
                                            val newPayload = TeraV2.createRecord(currentRing, signer, next)
                                            val result = NfcRing.writeV2(tag, currentRing, PocIssuer.publicKey, newPayload)
                                            if (!result.readBackVerified) {
                                                throw IOException(
                                                    "TERA record was written but read-back could not be confirmed on this tap; " +
                                                        "local counter is unchanged — tap again to confirm/repair."
                                                )
                                            }
                                            // Local counter advances only after the strict read-back succeeded.
                                            tera.setOwnCounter(currentRing, next)
                                            Triple(SelfAttestAction.INCREMENT, decision.record.counter, next)
                                        }
                                    }
                                }
                                localOwnCounter = after
                                scannedRing = currentRing
                                scannedTeraCounter = after
                                scannedIsThisDevice = true
                                success = true
                                if (action == SelfAttestAction.REPAIR) {
                                    detail = "Interrupted attestation recovered: tag TERA counter $after already equals local counter + 1 " +
                                        "with a valid device signature; local counter repaired to $after (no rewrite needed)."
                                    instruction = "Local TERA counter repaired. Close this screen."
                                    onLog("INFO", "NFC TERA self-attest repaired interrupted counter: local counter set to $after")
                                } else {
                                    detail = "Self-attestation passed: TERA counter $before matched local counter, incremented to $after; " +
                                        "new TERA record signed, written and read-back verified."
                                    instruction = "Ring attested and read-back verified. Close this screen."
                                    onLog("INFO", "NFC TERA self-attest succeeded: counter $before -> $after")
                                }
                                viewModel.onOwnTeraCounterUpdated(after)
                            }
                        }
                    } catch (e: Exception) {
                        success = false
                        detail = e.message ?: "NFC operation failed"
                        instruction = "That tap did not complete. Hold the ring steady and try again."
                        if (mode == NfcMode.READ_PEER) {
                            retries += 1
                            scannedAotbc = null
                        }
                        onLog(
                            "WARN",
                            "NFC ${mode.name.lowercase(Locale.US)} failed: ${e.message}"
                        )
                    } finally {
                        try {
                            adapter.ignore(tag, 800, null, Handler(Looper.getMainLooper()))
                        } catch (_: Exception) {
                        }
                        busyNow = false
                        busy.set(false)
                    }
                }
            }
            try {
                adapter.enableReaderMode(
                    activity,
                    callback,
                    NfcAdapter.FLAG_READER_NFC_A,
                    null
                )
            } catch (e: Exception) {
                onLog("ERROR", "NFC reader mode could not be enabled: ${e.message}")
            }
            onDispose {
                if (mode == NfcMode.READ_PEER) {
                    collector.stopSampling()
                }
                try {
                    adapter.disableReaderMode(activity)
                } catch (_: Exception) {
                }
            }
        }
    }

    val heading = when (mode) {
        NfcMode.READ_PEER -> "Read & measure a ring"
        NfcMode.READ_VERIFY -> "Read a ring"
        NfcMode.WRITE_OWN -> "Write the ring + TERA"
        NfcMode.ATTEST_OWN -> "Attest this ring"
    }
    val label = when (mode) {
        NfcMode.READ_PEER -> "Two-phone pin · NTAG215 ring + TERA + AOTBC telemetry"
        NfcMode.READ_VERIFY -> "NTAG215 ring + TERA"
        NfcMode.WRITE_OWN -> "NTAG215 ring + TERA"
        NfcMode.ATTEST_OWN -> "TERA counter increment"
    }
    val description = when (mode) {
        NfcMode.READ_PEER ->
            "Reads the other phone's 128-byte issuer-attested ring and its 105-byte TERA record, requires a valid TERA signature, " +
                "and measures AOTBC from tap duration, accelerometer motion variance, retries on this screen and TERA attestation."
        NfcMode.READ_VERIFY ->
            "Reads the 128-byte issuer-attested ring and its 105-byte TERA record (strict v2: a tag without a valid TERA record is rejected)."
        NfcMode.WRITE_OWN ->
            "Writes two NDEF MIME records: the 128-byte ring image and the 105-byte TERA record signed by this device key at the current local counter. Writes to already NDEF-formatted tags are strictly verified by read-back; a newly formatted tag asks for one more tap to verify."
        NfcMode.ATTEST_OWN ->
            "Reads this phone's ring + TERA record. Counter == local counter increments and writes a new signed TERA record with read-back verification; counter == local+1 with a valid signature repairs an interrupted prior attestation by advancing the local counter; any other mismatch reports clone/rollback tamper and fails closed."
    }

    LazyColumn(
        modifier = Modifier.fillMaxWidth(),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item(key = "head") {
            Column {
                SectionLabel(label)
                Spacer(Modifier.height(5.dp))
                Text(heading, style = MaterialTheme.typography.headlineMedium, color = LetheText)
                Spacer(Modifier.height(6.dp))
                Text(description, style = MaterialTheme.typography.bodyMedium, color = LetheMuted)
            }
        }

        if (adapter == null || activity == null) {
            item(key = "no-nfc") {
                LetheCard(containerColor = LetheAmber.copy(alpha = 0.07f), borderColor = LetheAmber.copy(alpha = 0.4f)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(Icons.Rounded.Nfc, contentDescription = null, tint = LetheAmber, modifier = Modifier.size(22.dp))
                        Text(
                            "No NFC reader is available on this device. Ring read/write requires a physical NFC-capable phone and an NTAG215 tag.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = LetheText
                        )
                    }
                }
            }
        } else if (!nfcOn) {
            item(key = "nfc-off") {
                LetheCard(containerColor = LetheAmber.copy(alpha = 0.07f), borderColor = LetheAmber.copy(alpha = 0.4f)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(Icons.Rounded.Nfc, contentDescription = null, tint = LetheAmber, modifier = Modifier.size(22.dp))
                        Text(
                            "NFC is turned off. Enable it in system settings, then come back; reader mode starts again when this screen resumes.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = LetheText
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = { openNfcSettings(context) },
                        shape = RoundedCornerShape(13.dp),
                        border = BorderStroke(1.dp, LetheAmber.copy(alpha = 0.55f))
                    ) { Text("Open NFC settings", color = LetheAmber) }
                }
            }
        } else {
            item(key = "nfc-status") {
                LetheCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(58.dp)
                                .clip(CircleShape)
                                .background(LetheTeal.copy(alpha = 0.12f)),
                            contentAlignment = Alignment.Center
                        ) {
                            if (busyNow) CircularProgressIndicator(color = LetheTeal, strokeWidth = 2.dp, modifier = Modifier.size(24.dp))
                            else Icon(Icons.Rounded.Nfc, contentDescription = null, tint = LetheTeal, modifier = Modifier.size(28.dp))
                        }
                        Spacer(Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(instruction, style = MaterialTheme.typography.bodyMedium, color = LetheText)
                            Spacer(Modifier.height(4.dp))
                            Text(
                                if (mode == NfcMode.READ_PEER) {
                                    "Reader mode stays active. Accelerometer sampling: ${if (collector.hasAccelerometer()) "on" else "no sensor (conservative variance)"} · retries: $retries"
                                } else {
                                    "Reader mode stays active while this screen is open."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = LetheMuted
                            )
                        }
                    }
                    if (success != null) {
                        Spacer(Modifier.height(12.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .background((if (success == true) LetheTeal else LetheRose).copy(alpha = 0.1f))
                                .padding(12.dp),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalAlignment = Alignment.Top
                        ) {
                            Icon(
                                if (success == true) Icons.Rounded.VerifiedUser else Icons.Rounded.Nfc,
                                contentDescription = null,
                                tint = if (success == true) LetheTeal else LetheRose,
                                modifier = Modifier.size(18.dp)
                            )
                            Text(detail, style = MaterialTheme.typography.bodySmall, color = LetheText)
                        }
                    }
                    if (scannedRing != null) {
                        val r = scannedRing!!
                        Spacer(Modifier.height(10.dp))
                        InfoRow("Owner ID", r.ownerId.toHex(), mono = true, labelWidth = 100.dp)
                        InfoRow("Device key", r.devicePub.toHex().take(24) + "…", mono = true, labelWidth = 100.dp)
                        InfoRow("Issuer seal", "Ed25519 signature valid under pinned issuer", labelWidth = 100.dp, valueColor = LetheTeal)
                        InfoRow(
                            "TERA counter",
                            scannedTeraCounter?.toString() ?: "missing",
                            mono = true,
                            labelWidth = 100.dp,
                            valueColor = if (scannedTeraCounter != null) LetheTeal else LetheRose
                        )
                        InfoRow(
                            "Identity",
                            if (scannedIsThisDevice == true) "This is this device's ring" else "A different device's ring (verified, not adopted)",
                            labelWidth = 100.dp,
                            valueColor = if (scannedIsThisDevice == true) LetheTeal else LetheBlue
                        )
                        if (mode == NfcMode.READ_PEER) {
                            val aotbc = scannedAotbc
                            if (aotbc != null) {
                                Spacer(Modifier.height(10.dp))
                                val score = aotbc.score()
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                    StatusChip(
                                        "AOTBC ${String.format(Locale.US, "%.3f", score)}",
                                        if (score >= V2.AOTBC_MIN) LetheTeal else LetheAmber
                                    )
                                    if (score < V2.AOTBC_MIN) {
                                        Text("valid gates, below ${V2.AOTBC_MIN} — extra tap required", style = MaterialTheme.typography.bodySmall, color = LetheAmber)
                                    }
                                }
                                Spacer(Modifier.height(6.dp))
                                InfoRow("tap_ms", String.format(Locale.US, "%.1f", aotbc.tapMs), mono = true, labelWidth = 100.dp)
                                InfoRow("motion_var", String.format(Locale.US, "%.5f", aotbc.motionVar), mono = true, labelWidth = 100.dp)
                                InfoRow("retries", aotbc.retries.toString(), mono = true, labelWidth = 100.dp)
                                InfoRow("attestation", aotbc.attestation.toString(), mono = true, labelWidth = 100.dp, valueColor = if (aotbc.attestation) LetheTeal else LetheRose)
                            }
                        }
                    }
                    if (mode == NfcMode.ATTEST_OWN || mode == NfcMode.WRITE_OWN) {
                        Spacer(Modifier.height(10.dp))
                        InfoRow("Local TERA counter", localOwnCounter.toString(), mono = true, labelWidth = 120.dp, valueColor = LetheBlue)
                    }
                }
            }
        }

        item(key = "payload") {
            LetheCard {
                SectionLabel(
                    when (mode) {
                        NfcMode.WRITE_OWN, NfcMode.ATTEST_OWN -> "Ring + TERA payload"
                        else -> "This phone's ring (for reference)"
                    }
                )
                Spacer(Modifier.height(8.dp))
                MonoBlock(currentRing.pack().toHex().chunked(64).joinToString("\n"), textColor = LetheBlue)
                Spacer(Modifier.height(8.dp))
                Text(
                    "NDEF: 2 MIME records · ${Ring.NDEF_MIME_TYPE} (128 B) + ${V2.TERA_MIME} (105 B). " +
                        "TERA = version 0x02 ‖ owner_id(16) ‖ ring_hash16(16) ‖ counter(8 BE) ‖ Ed25519_device_sig(64). " +
                        "The ring is public identity and never stores a file or symmetric key.",
                    style = MaterialTheme.typography.bodySmall,
                    color = LetheMuted,
                    lineHeight = 18.sp
                )
            }
        }

        item(key = "close") {
            OutlinedButton(
                onClick = onBack,
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, LetheOutline)
            ) { Text("Close", color = LetheText) }
        }
    }
}
