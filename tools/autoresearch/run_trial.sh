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
# Count the tracked native Python tests on this baseline. The agent cannot
# edit test files, and the original 12 must still be present.
TEST_COUNT="$(git ls-files 'tests/p[0-9][0-9][0-9]_*.py' | wc -l)"
test "$TEST_COUNT" -ge 12 || { echo "Missing Python tests" >&2; exit 3; }
for n in {001..012}; do
    test "$(git ls-files "tests/p${n}_*.py" | wc -l)" -eq 1 || {
        echo "Missing original Python test $n" >&2; exit 3;
    }
done
timeout 180 make -j"${TEST_JOBS:-1}" pytest TESTARG="-t 35 -l off" > "$OUT/pytest.log" 2>&1 || {
    echo "Native Python suite failed; inspect $OUT/pytest.log" >&2; exit 3;
}
# The runner may return zero for skips, missing tests or mismatches.
grep -Eq "^total[[:space:]]+$TEST_COUNT[[:space:]]+Tests executed \(success: 100\.00%\)" "$OUT/pytest.log" || {
    echo "Unexpected Python test total or score" >&2; exit 3;
}
grep -Eq "^[[:space:]]*OK:[[:space:]]+$TEST_COUNT[[:space:]]+Test succeeded[[:space:]]*$" "$OUT/pytest.log" || {
    echo "Python test pass count is not $TEST_COUNT" >&2; exit 3;
}
# Opt-in integration workload: the real runner needs Manager IPC.
# Never silently substitute the pool-only diagnostic.
case "${RUNTEST_TRACE:-0}" in
    0) ;;
    1|diagnostic)
        if ! timeout 240 python3 "$KIT/runtest_cases.py" --repo "$REPO" \
            --out "$OUT/runtest-trace" > "$OUT/runtest-trace.log" 2>&1; then
            echo "Parallel runner tracing failed; inspect $OUT/runtest-trace.log" >&2
            if [ "$RUNTEST_TRACE" = 1 ]; then exit 3; fi
        fi
        ;;
    *) echo "RUNTEST_TRACE must be 0, 1 or diagnostic" >&2; exit 2 ;;
esac
python3 "$KIT/eval.py" --uftrace "$REPO/_install/bin/uftrace" --repo "$REPO" --out "$OUT/eval" --repeat "$REPEAT"
