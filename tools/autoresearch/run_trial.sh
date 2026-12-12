#!/usr/bin/env bash
# One fixed build/evaluate trial. Run as a non-privileged user in a dedicated VM/container.
set -euo pipefail
KIT="$(cd "$(dirname "$0")" && pwd)"
REPO="$(realpath "${1:?usage: run_trial.sh REPO NEW_OUTPUT_DIR [REPEAT]}")"
OUT="$(realpath -m "${2:?new output dir required}")"
REPEAT="${3:-3}"
test ! -e "$OUT" || { echo "Output already exists" >&2; exit 2; }
mkdir -p "$OUT"
git -C "$REPO" diff --quiet && git -C "$REPO" diff --cached --quiet || { echo "Commit trial source first" >&2; exit 2; }
git -C "$REPO" rev-parse HEAD > "$OUT/commit.txt"
# GNU timeout bounds each build/test command; no sudo or system install.
cd "$REPO"
timeout 300 make -j"${JOBS:-4}" > "$OUT/build.log" 2>&1
timeout 120 make install > "$OUT/install.log" 2>&1
timeout 180 make pytest > "$OUT/pytest.log" 2>&1 || { echo "upstream Python suite failed; inspect $OUT/pytest.log" >&2; exit 3; }
# Upstream runner may return zero for skipped or missing tests. Require all 12.
grep -Eq '^total[[:space:]]+12[[:space:]]+Tests executed \(success: 100\.00%\)' "$OUT/pytest.log" || { echo "Unexpected Python test total or score" >&2; exit 3; }
grep -Eq '^[[:space:]]*OK:[[:space:]]+12[[:space:]]+Test succeeded[[:space:]]*$' "$OUT/pytest.log" || { echo "Python test pass count not 12" >&2; exit 3; }
python3 "$KIT/eval.py" --uftrace "$REPO/_install/bin/uftrace" --repo "$REPO" --out "$OUT/eval" --repeat "$REPEAT"
