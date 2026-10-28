#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
# Runs every test/*.sab and compares its output with test/<name>.expected.
# The expected output is stdout, then "[stderr]" + stderr if any, then "[exit N]" if non-zero.
#
#   ./run_tests.sh            run all tests
#   ./run_tests.sh --update   rewrite every .expected file from the current output (review the diff!)

cd "$(dirname "$0")" || exit 1

update=0
[ "$1" = "--update" ] && update=1

run_case() {
  local errfile status
  errfile=$(mktemp)
  ./sabf "$1" 2>"$errfile"
  status=$?
  if [ -s "$errfile" ]; then
    echo "[stderr]"
    cat "$errfile"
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
