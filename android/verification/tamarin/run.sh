#!/usr/bin/env sh
# LETHE v2 Tamarin runner.
# STATUS: DRAFT -- NOT YET MACHINE-CHECKED (tamarin-prover not available in build environment).
#
# Usage: ./run.sh [extra tamarin-prover args...]
# Requires tamarin-prover on PATH.  If it is missing, exits 2 with a clear
# message and does not write output.txt.  On success, tees the proof output
# to output.txt next to this script.

set -u

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
THEORY="$SCRIPT_DIR/lethe_v2.spthy"
OUT="$SCRIPT_DIR/output.txt"

if ! command -v tamarin-prover >/dev/null 2>&1; then
  echo "ERROR: tamarin-prover not found on PATH." >&2
  echo "STATUS: DRAFT -- NOT YET MACHINE-CHECKED (tamarin-prover not available in build environment)." >&2
  echo "Install Tamarin (pin a version, e.g. 1.8.x) and re-run: $0" >&2
  echo "See README.md for Docker alternative." >&2
  exit 2
fi

echo "Using: $(tamarin-prover --version 2>&1 | head -n 1)" >&2
echo "Theory: $THEORY" >&2
echo "Output: $OUT" >&2

# shellcheck disable=SC2086
tamarin-prover --prove "$@" "$THEORY" 2>&1 | tee "$OUT"
status=$?

if [ "$status" -eq 0 ]; then
  echo "Tamarin run completed. Check per-lemma results in $OUT; do not claim verification unless every intended lemma says 'verified'." >&2
else
  echo "Tamarin run failed with exit status $status; see $OUT" >&2
fi
exit "$status"
