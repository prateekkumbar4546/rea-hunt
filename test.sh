#!/usr/bin/env bash
# Validation for rea-hunt's planted labs. There is no unit-test suite;
# these labs are the tests. Expected counts (validated 2026-10-18 and
# re-validated 2026-12-19):
#   targets/vulnlab          accepted=12 rejected=0
#   targets/cleanapp         accepted=0  rejected=0
#   targets/native-lab/vuln  accepted=9  rejected=0   (--native only)
#   targets/native-clean     accepted=0  rejected=0   (--native only)
#
# Usage:
#   ./test.sh            JS/Electron stage only (needs: npm install)
#   ./test.sh --native   JS stage + native stage (needs Ghidra 12.1.4 and
#                        JDK 21: set GHIDRA_INSTALL_DIR / JAVA_HOME: and
#                        the native labs built; see README "Native stage".
#                        Compiled binaries are not committed)
set -euo pipefail
cd "$(dirname "$0")"

check() {
  # $1 = description, $2 = expected "accepted=N rejected=M", rest = command
  local desc="$1" expected="$2"; shift 2
  echo "== $desc (expect $expected)"
  local out
  out="$("$@" 2>&1)"
  echo "$out" | tail -3
  if ! grep -q "$expected" <<<"$out"; then
    echo "FAIL: $desc did not report '$expected'" >&2
    exit 1
  fi
  echo "PASS: $desc"
}

echo "== SARIF export (fixture + structure checks)"
python3 tests/test_sarif.py
echo "PASS: SARIF export"

check "JS vulnlab"  "accepted=12 rejected=0" \
  python3 hunt.py --target targets/vulnlab --label test-vulnlab
check "JS cleanapp" "accepted=0 rejected=0" \
  python3 hunt.py --target targets/cleanapp --label test-cleanapp

if [ "${1:-}" = "--native" ]; then
  for bin in targets/native-lab/vuln targets/native-clean/clean; do
    if [ ! -x "$bin" ]; then
      echo "FAIL: $bin not built. See README 'Building the native labs'." >&2
      exit 1
    fi
  done
  check "native vuln"  "accepted=9 rejected=0" \
    python3 hunt_native.py --target targets/native-lab/vuln --label test-native-vuln
  check "native clean" "accepted=0 rejected=0" \
    python3 hunt_native.py --target targets/native-clean/clean --label test-native-clean
fi

echo "ALL VALIDATION CHECKS PASSED"
