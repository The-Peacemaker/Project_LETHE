# LETHE v2 — Verification Artefacts

**STATUS: DRAFT — NOT YET MACHINE-CHECKED (tamarin-prover not available in build environment).**

This directory indexes formal-verification artefacts for LETHE v2. Nothing in
this tree has been machine-checked. No lemma is proved, and no verification
claim may be derived from these files yet.

## Index

| Path | Purpose | Status |
|---|---|---|
| `tamarin/lethe_v2.spthy` | Symbolic Tamarin multiset-rewrite model of the v2 protocol core: provisioning/ring pin, Tap1/Tap2, X25519+HKDF key schedule, PCCP policy envelope, FSKE/AAD flight, KeySlot erasure, TERA counters, CoRDe trace branches. | **DRAFT — NOT YET MACHINE-CHECKED** |
| `tamarin/README.md` | Model scope, assumptions/abstractions, expected lemma list, how to run, explicit non-claims, status ledger. | **DRAFT** |
| `tamarin/run.sh` | Runner: detects `tamarin-prover`, runs `--prove`, tees to `tamarin/output.txt`; exits 2 if tool missing. | **DRAFT** (not executed against Tamarin) |
| `tamarin/Makefile` | `verify`, `executable`, `check`, `clean` targets with missing-tool detection. | **DRAFT** (not executed against Tamarin) |
| `tamarin/output.txt` | Raw Tamarin output from a real run. | **Absent** — no Tamarin run has occurred |

Related design/specification documents (not owned by this artefact set):

- `docs/PROTOCOL_V2.md` — normative v2 protocol specification.
- `docs/THREAT_MODEL_V2.md` — attacker model, properties P1–P8, out-of-scope list.
- `docs/TAMARIN_PLAN_V2.md` — verification plan and modelling traps.
- `app/src/main/java/com/projectlethe/app/core/v2/` — v2 implementation referenced by the model.

## Evidentiary status

| Evidence | What it can support | What it cannot support |
|---|---|---|
| `tamarin/lethe_v2.spthy` (draft) | Review of intended symbolic rules/lemmas; basis for a future proof run | Any claim of formal verification, Tamarin-proven, machine-checked, or "proven secure" |
| Future `tamarin/output.txt` + pinned Tamarin version | Symbolic results for the model under documented assumptions, once every intended lemma is verified and archived | Computational security; Android/JCE/BouncyCastle implementation correctness; Keystore/flash sanitisation; AOTBC physical measurement; NFC/NDEF/TCP/JSON parser; CoRDe coercion resistance beyond trace lemmas; unbounded replay/policy/time |
| Tests / vectors (`V2ProtocolTest.kt`, `tools/check_v2_reference.py`, etc.) | Implementation conformance and attack-battery behaviour (separate evidence) | Formal proofs |

## How to run (once Tamarin is available)

```sh
cd tamarin
./run.sh            # or: make verify
```

If `tamarin-prover` is not on `PATH`, the runner exits with status `2` and a
clear message; it does not fabricate `output.txt`. See `tamarin/README.md` for
the pinned-version/Docker guidance and the full assumptions/non-claims list.

## Claim discipline

Until a clean, archived run exists:

- Do **not** write "formally verified", "Tamarin-proven", "machine-checked",
  "proven secure", or list lemma names as results in the paper, README, UI,
  patent text, or claim ledger.
- If a run later completes, record the Tamarin version, command, date, commit
  and per-lemma status, and report failures/counterexamples honestly.
- Keep the out-of-scope list from `docs/THREAT_MODEL_V2.md` §6 and
  `tamarin/README.md` attached to any reported result.
