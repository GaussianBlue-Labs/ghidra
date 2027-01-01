#!/usr/bin/env bash
# End-to-end test of the headless Ghidra -> ghidra_cleanup bridge on the attached sample.
#
# Usage:
#   tests/run_headless_bridge_test.sh [<ghidra_install>] [<python3>]
#
# Environment:
#   GHIDRA_HOME                    Ghidra 12.2+ installation (1st argument wins)
#   GHIDRA_CLEANUP_PYTHON          Python 3 interpreter (2nd argument wins)
#   GHIDRA_CLEANUP_PROJECT_DIR     Parent directory for the temporary Ghidra project
#                                  (must not contain path elements starting with '.';
#                                  default: <repo parent>/ghidra_work)
#
# Steps:
#   1. Run the rule-engine unit tests (python/tests).
#   2. analyzeHeadless -import fixtures/solution_O0 and solution_O2, then run
#      RunDecompilerCleanupScript.java -function main through the bridge.
#   3. Diff each cleaned output against the golden fixture (must be byte-identical).
#   4. Compile g++ -O2 -Wall -Wextra (0 warnings) and compare behavior on the 25
#      randomized cases from fixtures/cases.json via tests/verify_cleaned.py.
set -euo pipefail

EXT="$(cd "$(dirname "$0")/.." && pwd)"
GHIDRA="${1:-${GHIDRA_HOME:-}}"
PY="${2:-${GHIDRA_CLEANUP_PYTHON:-python3}}"

if [[ -z "$GHIDRA" || ! -x "$GHIDRA/support/analyzeHeadless" ]]; then
  echo "Usage: $0 <ghidra_install> [<python3>]" >&2
  echo "Ghidra installation not found (set GHIDRA_HOME or pass it as the first argument)." >&2
  exit 2
fi
if ! command -v "$PY" >/dev/null 2>&1; then
  echo "Python 3 interpreter not found: $PY" >&2
  exit 2
fi

echo "== [1/4] rule-engine unit tests"
(cd "$EXT/python" && "$PY" -m unittest discover -s tests -v)

PARENT="${GHIDRA_CLEANUP_PROJECT_DIR:-$(cd "$EXT/../../../.." && pwd)/ghidra_work}"
mkdir -p "$PARENT"
WORK="$(mktemp -d "$PARENT/ghidra_cleanup_bridge_test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

for OPT in O0 O2; do
  echo "== [$OPT] headless bridge run"
  OUT="$WORK/out_$OPT"
  mkdir -p "$OUT" "$WORK/proj_$OPT"
  "$GHIDRA/support/analyzeHeadless" "$WORK/proj_$OPT" "proj_$OPT" \
    -import "$EXT/tests/fixtures/solution_$OPT" \
    -scriptPath "$EXT/ghidra_scripts" \
    -postScript RunDecompilerCleanupScript.java -out "$OUT" -function main \
    -python "$PY" -engine "$EXT/python" \
    -deleteProject > "$WORK/headless_$OPT.log" 2>&1

  CLEANED="$(find "$OUT" -maxdepth 1 -name 'main_*.cpp' | head -1)"
  if [[ -z "$CLEANED" ]]; then
    echo "Bridge produced no main_*.cpp for $OPT; see $WORK/headless_$OPT.log" >&2
    tail -40 "$WORK/headless_$OPT.log" >&2
    exit 1
  fi
  grep -E "CLEANED |DecompilerCleanup:" "$WORK/headless_$OPT.log" || true

  echo "== [$OPT] compare against golden fixture"
  diff -u "$EXT/tests/fixtures/golden/cleaned_${OPT}_main.cpp" "$CLEANED"
  echo "[$OPT] byte-identical to golden"

  echo "== [$OPT] compile + behavioral parity"
  "$PY" "$EXT/tests/verify_cleaned.py" "$CLEANED" \
    --cases "$EXT/tests/fixtures/cases.json" --binary "$WORK/cleaned_$OPT"
done

echo "== [4/4] PASS: bridge outputs byte-identical to golden; compile clean; 25/25 parity at O0 and O2"
