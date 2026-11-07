#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
# Runs every test/*.sab and compares its output with test/<name>.expected.
# The expected output is stdout, then "[stderr]" + stderr if any, then "[exit N]" if non-zero.
# A first line "# flags: ..." gives sabf options for that test. In stderr, the parts of audit records
# that change from run to run (time, pid, uid, ms) are replaced with fixed values. Tests run with
# TZ=Europe/Berlin and the zone files in test/zoneinfo. A test with a line "# needs: netns" runs in a
# new network namespace (unshare -rn, or sudo -n unshare -n) with nft on the PATH, and is skipped
# where that isn't possible. A test with "# needs: systemd" changes systemd units and unit files, so it
# only runs with SABF_TEST_SYSTEMD=1, as root in a throwaway container that runs systemd:
#   podman run -d --name sd --systemd=always -v "$PWD":/src:ro,Z <image with systemd and a compiler>
#   podman exec sd sh -c 'cp -r /src /w && cd /w && make && SABF_TEST_SYSTEMD=1 ./run_tests.sh'
# A test with "# needs: python3" (test servers) is skipped where there's no python3.
# Tests of fw, net's netlink functions, systemd, journal, http and serve have "# needs: full": a `make
# MODULES=core` build leaves those out. Tests with "# needs: core" run only in such a build.
#
#   ./run_tests.sh            run all tests
#   ./run_tests.sh --update   rewrite every .expected file from the current output (review the diff!)

cd "$(dirname "$0")" || exit 1

# Time zones come from test/zoneinfo, and the local zone is Berlin, so tests don't depend on the machine
export TZDIR=test/zoneinfo TZ=Europe/Berlin
unset SABF_PATH  # modules are found next to the tests only

# fw.apply(confirm=) keeps its watcher's socket here instead of /run/sabf
SABF_RUNTIME_DIR=$(mktemp -d /tmp/sabf-test.XXXXXX)  # short: it holds a socket
export SABF_RUNTIME_DIR
trap 'rm -rf "$SABF_RUNTIME_DIR"' EXIT

update=0
netns=""
if command -v nft >/dev/null; then
  if unshare -rn nft list ruleset >/dev/null 2>&1; then netns="unshare -rn"
  elif unshare -n nft list ruleset >/dev/null 2>&1; then netns="unshare -n"
  elif sudo -n unshare -n nft list ruleset >/dev/null 2>&1; then
    netns="sudo -n --preserve-env=TZ,TZDIR,SABF_RUNTIME_DIR,ASAN_OPTIONS,UBSAN_OPTIONS unshare -n"
  fi
fi
[ "$1" = "--update" ] && update=1

run_case() {
  local errfile status flags wrap=""
  errfile=$(mktemp)
  flags=$(sed -n '1s/^# flags: //p' "$1")
  grep -q '^# needs: netns' "$1" && wrap=$netns
  # shellcheck disable=SC2086  # the flags and wrapper are split on purpose
  $wrap ./sabf $flags "$1" 2>"$errfile"
  status=$?
  if [ -s "$errfile" ]; then
    echo "[stderr]"
    sed -E 's/"time":"[^"]*"/"time":"T"/; s/"pid":[0-9]+/"pid":0/; s/"uid":[0-9]+/"uid":0/; s/"ms":[0-9.]+/"ms":0/' "$errfile"
  fi
  [ $status -ne 0 ] && echo "[exit $status]"
  rm -f "$errfile"
}

# A `make MODULES=core` build skips the tests marked "# needs: full" and runs those marked "# needs: core"
core=
./sabf --version | grep -q '(core)' && core=1
pass=0
fail=0
skip=0
for file in test/*.sab; do
  [ -e "$file" ] || continue
  if [ -z "$netns" ] && grep -q '^# needs: netns' "$file"; then
    skip=$((skip + 1))
    continue
  fi
  if [ "$SABF_TEST_SYSTEMD" != 1 ] && grep -q '^# needs: systemd' "$file"; then
    skip=$((skip + 1))
    continue
  fi
  if ! command -v python3 >/dev/null && grep -q '^# needs: python3' "$file"; then
    skip=$((skip + 1))
    continue
  fi
  if { [ -n "$core" ] && grep -q '^# needs: full' "$file"; } || { [ -z "$core" ] && grep -q '^# needs: core' "$file"; }; then
    skip=$((skip + 1))
    continue
  fi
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

summary="$pass passed, $fail failed"
[ $skip -gt 0 ] && summary="$summary, $skip skipped (no network namespace or nft, no python3, no SABF_TEST_SYSTEMD=1, or not in this build)"
echo "$summary"
[ $fail -eq 0 ]
