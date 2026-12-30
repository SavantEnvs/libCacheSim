#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# RUN the glib-TAP test programs built by mayhem/build.sh (normal flags, _build_mayhem_test/bin),
# all in parallel. A program counts only through the TAP lines it prints: every `ok N ...` is a pass,
# every `not ok` a failure, and a program that exits non-zero or prints no `ok` line at all is one
# failure -- so a neutered binary (exit 0, no output) fails here instead of passing on its exit code.
BIN="$SRC/_build_mayhem_test/bin"
OUT="$(mktemp -d)"
TESTS="testReader testSyntheticReader testDistUtils testProfilerLRU testMRC testAdmissionAlgo
       testPrefetchAlgo testDataStructure testUtils testEvictionAlgo"
for t in $TESTS; do
  [ -x "$BIN/$t" ] || { echo "missing test binary $BIN/$t (mayhem/build.sh builds it)" >&2; exit 1; }
  ( "$BIN/$t" >"$OUT/$t.log" 2>&1; echo $? >"$OUT/$t.rc" ) &
done
wait

passed=0; failed=0
for t in $TESTS; do
  ok=$(grep -c '^ok ' "$OUT/$t.log" || true)
  bad=$(grep -c '^not ok ' "$OUT/$t.log" || true)
  rc=$(cat "$OUT/$t.rc")
  passed=$((passed + ok)); failed=$((failed + bad))
  if [ "$rc" -ne 0 ] || [ "$ok" -eq 0 ]; then
    failed=$((failed + 1)); echo "FAIL $t: rc=$rc, $ok ok lines" >&2; tail -5 "$OUT/$t.log" >&2
  fi
done

# Known-answer probes through the cachesim CLI (a dynamically linked binary the sabotage shim stops):
# LRU on the bundled cloudPhysicsIO trace. 71704 / 113872 misses at 1 GiB is the truth value of
# test/test_evictionAlgo.c (miss ratio 0.6297); the 128 MiB row is 0.8200.
probe() { # <description> <expected substring> <actual output>
  if printf '%s' "$3" | grep -qF "$2"; then passed=$((passed + 1)); else
    failed=$((failed + 1)); echo "FAIL probe $1: expected '$2' in:" >&2; printf '%s\n' "$3" | tail -5 >&2; fi
}
cli_out="$("$BIN/cachesim" data/cloudPhysicsIO.oracleGeneral.bin oracleGeneral lru 1gb,128mb -o "$OUT/cli" 2>&1 || true)"
probe "lru 1GiB"   "LRU cache size     1024MiB, 113872 req, miss ratio 0.6297, byte miss ratio 0.7009" "$cli_out"
probe "lru 128MiB" "LRU cache size      128MiB, 113872 req, miss ratio 0.8200, byte miss ratio 0.9648" "$cli_out"
cli_out="$("$BIN/cachesim" data/cloudPhysicsIO.oracleGeneral.bin oracleGeneral fifo 1gb -o "$OUT/cli2" 2>&1 || true)"
probe "fifo 1GiB"  "FIFO cache size     1GiB,           113872 req, miss ratio 0.6335, byte miss ratio 0.7046" "$cli_out"
rm -rf "$OUT"

emit_ctrf "glib-tap+kat" "$passed" "$failed" 0
