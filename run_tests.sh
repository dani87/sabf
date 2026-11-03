#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
# Runs every test/*.sab and compares its output with test/<name>.expected.
# The expected output is stdout, then "[stderr]" + stderr if any, then "[exit N]" if non-zero.
# A first line "# flags: ..." gives sabf options for that test. In stderr, the parts of audit records
# that change from run to run (time, pid, uid, ms) are replaced with fixed values. Tests run with
# TZ=Europe/Berlin and the zone files in test/zoneinfo.
#
#   ./run_tests.sh            run all tests
#   ./run_tests.sh --update   rewrite every .expected file from the current output (review the diff!)

cd "$(dirname "$0")" || exit 1

# Time zones come from test/zoneinfo, and the local zone is Berlin, so tests don't depend on the machine
export TZDIR=test/zoneinfo TZ=Europe/Berlin

update=0
[ "$1" = "--update" ] && update=1

run_case() {
  local errfile status flags
  errfile=$(mktemp)
  flags=$(sed -n '1s/^# flags: //p' "$1")
  # shellcheck disable=SC2086  # the flags are split on purpose
  ./sabf $flags "$1" 2>"$errfile"
  status=$?
  if [ -s "$errfile" ]; then
    echo "[stderr]"
    sed -E 's/"time":"[^"]*"/"time":"T"/; s/"pid":[0-9]+/"pid":0/; s/"uid":[0-9]+/"uid":0/; s/"ms":[0-9.]+/"ms":0/' "$errfile"
  fi
  [ $status -ne 0 ] && echo "[exit $status]"
  rm -f "$errfile"
}

pass=0
fail=0
for file in test/*.sab; do
  [ -e "$file" ] || continue
  expected="${file%.sab}.expected"

  if [ $update -eq 1 ]; then
    run_case "$file" > "$expected"
    continue
  fi

  if [ ! -f "$expected" ]; then
    echo "MISSING $expected (run ./run_tests.sh --update)"
    fail=$((fail + 1))
  elif diff -u "$expected" <(run_case "$file") > /dev/null; then
    pass=$((pass + 1))
  else
    echo "FAIL $file"
    diff -u "$expected" <(run_case "$file") | tail -n +3
    fail=$((fail + 1))
  fi
done

if [ $update -eq 1 ]; then
  echo "Updated expected output for test/*.sab"
  exit 0
fi

echo "$pass passed, $fail failed"
[ $fail -eq 0 ]
