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

# mimalloc's own functional tests (built by build.sh with normal flags, no sanitizers): every test
# upstream's CMakeLists.txt registers with add_test on a default Linux build.
#   testhelper.h tests (api api-fill arena bitmap secure profile pprof): CHECK()s; each prints
#     "succeeded: N" / "failed: M" (and "skipped: K", e.g. secure's guard-page checks on a
#     non-secure build). Each check counts as one test; a missing summary is a failure.
#   stress stress-heaps stress-subprocs: multi-threaded alloc/free stress with content checks; one
#     test each, passed iff exit 0 AND the run reached "iterations left:   0".
#   fork: one test, passed iff exit 0 AND it prints "forks: N, failed: 0" with N > 0.
# Like ctest, the tests run in a scratch working directory holding the profile/ directory that
# CMakeLists.txt creates for the profiling tests (they write their snapshots there).
T="$SRC/out/mayhem/test"
W=$(mktemp -d "${TMPDIR:-/tmp}/mimalloc-test.XXXXXX"); mkdir -p "$W/profile"
trap 'rm -rf "$W"' EXIT
passed=0; failed=0; skipped=0
run() {  # <test> [env...] -> sets out, rc
  local t="$1"; shift
  out=$(cd "$W" && env "$@" "$T/test-$t" 2>&1); rc=$?
}
for t in api api-fill arena bitmap secure profile pprof; do
  if [ ! -x "$T/test-$t" ]; then echo "missing $T/test-$t (build.sh bug)" >&2; failed=$((failed+1)); continue; fi
  run "$t"
  ok=$(printf '%s\n' "$out" | sed -n 's/^succeeded *: *\([0-9][0-9]*\).*/\1/p' | tail -1)
  bad=$(printf '%s\n' "$out" | sed -n 's/^failed *: *\([0-9][0-9]*\).*/\1/p' | tail -1)
  skip=$(printf '%s\n' "$out" | sed -n 's/^skipped *: *\([0-9][0-9]*\).*/\1/p' | tail -1)
  skip=${skip:-0}
  if [ -z "$ok" ] || [ -z "$bad" ] || [ $((ok + skip)) -eq 0 ]; then
    echo "test-$t: no test summary (rc=$rc)" >&2; failed=$((failed+1)); continue
  fi
  echo "test-$t: succeeded=$ok failed=$bad skipped=$skip rc=$rc"
  [ "$rc" -eq 0 ] || [ "$bad" -gt 0 ] || bad=1
  passed=$((passed+ok)); failed=$((failed+bad)); skipped=$((skipped+skip))
done
for t in stress stress-heaps stress-subprocs; do
  if [ ! -x "$T/test-$t" ]; then echo "missing $T/test-$t (build.sh bug)" >&2; failed=$((failed+1)); continue; fi
  if [ "$t" = stress-heaps ]; then  # upstream's add_test env for this test
    run "$t" MIMALLOC_ARENA_EAGER_COMMIT=0 MIMALLOC_PAGE_COMMIT_ON_DEMAND=0
  else run "$t"; fi
  if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -q 'iterations left: *0$'; then
    echo "test-$t: ok"; passed=$((passed+1))
  else echo "test-$t: FAILED (rc=$rc)" >&2; failed=$((failed+1)); fi
done
if [ -x "$T/test-fork" ]; then
  run fork
  if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -qE '^forks: *[1-9][0-9]*, failed: *0$'; then
    echo "test-fork: ok"; passed=$((passed+1))
  else echo "test-fork: FAILED (rc=$rc)" >&2; failed=$((failed+1)); fi
else echo "missing $T/test-fork (build.sh bug)" >&2; failed=$((failed+1)); fi

emit_ctrf "mimalloc-testhelper" "$passed" "$failed" "$skipped"
