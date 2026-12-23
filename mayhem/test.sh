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

total_p=0; total_f=0; total_s=0

# 1) upstream's own gtest suite (every helio_cxx_test(... LABELS CI), built by build.sh into build-mayhem/upstream).
# Every test case runs in its own process (gtest_list_tests + --gtest_filter), because helio's tests CHECK-fail
# (abort) when the host refuses io_uring_setup, as Docker's default seccomp profile does, and that would
# otherwise take the whole binary down. A case counts as passed on gtest's "[  PASSED  ] 1 test", as skipped
# when it is GTEST_SKIP()ed or aborted on "Error initializing io_uring" (the host's refusal, not the code's
# behavior; on a host that allows io_uring those cases run and are counted), and as failed otherwise
# (assertion failure, crash, timeout, missing binary).
UP="$SRC/build-mayhem/upstream"
[ -f "$UP/list.txt" ] || { echo "$UP/list.txt missing (build.sh should have built the upstream tests)" >&2; exit 2; }
while read -r name; do
  [ -x "$UP/$name" ] || { echo "$name missing (build.sh should have built it)" >&2; exit 2; }
  cases=$(cd "$UP" && "./$name" --gtest_list_tests 2>/dev/null | awk '/^[^ ]/ {suite=$1} /^  / {print suite $1}')
  [ -n "$cases" ] || { echo "$name: lists no tests" >&2; total_f=$(( total_f + 1 )); continue; }
  np=0; nf=0; ns=0
  while read -r c; do
    out=$(cd "$UP" && GLOG_logtostderr=1 timeout 300 "./$name" --logtostderr --gtest_filter="$c" 2>&1); rc=$?
    if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -qE '^\[  PASSED  \] 1 test\.'; then np=$(( np + 1 ))
    elif [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -qE '^\[  SKIPPED \] '; then ns=$(( ns + 1 ))
    elif printf '%s\n' "$out" | grep -q 'Error initializing io_uring'; then ns=$(( ns + 1 ))
    else nf=$(( nf + 1 )); echo "FAILED $name $c (exit $rc)"; printf '%s\n' "$out" | tail -15; fi
  done <<< "$cases"
  echo "$name: passed=$np failed=$nf skipped=$ns"
  total_p=$(( total_p + np )); total_f=$(( total_f + nf )); total_s=$(( total_s + ns ))
done < "$UP/list.txt"

# 2) Two known-answer binaries (parsers; sockets/HTTP/TLS), each printing "SELFTEST passed=N failed=M".
# EXPECTED_* are their assertion counts: a run that executes fewer assertions fails the missing ones.
run_suite() {  # <binary> <expected>
  local bin="$1" expected="$2" out line p f
  [ -x "$SRC/$bin" ] || { echo "$bin missing (build.sh should have built it)" >&2; exit 2; }
  out=$("$SRC/$bin" 2>&1); echo "$out"
  line=$(printf '%s\n' "$out" | grep -E '^SELFTEST passed=[0-9]+ failed=[0-9]+$' | tail -1 || true)
  if [ -z "$line" ]; then
    # no verdict line: the program did not run its assertions
    total_f=$(( total_f + expected )); return
  fi
  p=$(echo "$line" | sed -E 's/.*passed=([0-9]+).*/\1/'); f=$(echo "$line" | sed -E 's/.*failed=([0-9]+)/\1/')
  if [ "$p" -ne "$expected" ] && [ "$f" -eq 0 ]; then f=$(( expected - p )); fi
  total_p=$(( total_p + p )); total_f=$(( total_f + f ))
}
run_suite helio_selftest 23
run_suite helio_net_selftest 24
emit_ctrf "gtest+helio-selftest" "$total_p" "$total_f" "$total_s"
