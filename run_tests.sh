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
# A test with "# needs: python3" (test servers) is skipped where there's no python3. A test with "# needs: root"
# runs as root (through sudo -n when not root already), and is skipped where neither works.
# Tests of fw, net's netlink functions, systemd, journal, http and serve have "# needs: full": a `make
# MODULES=core` build leaves those out. Tests with "# needs: core" run only in such a build.
#
# Then the examples in docs/ run through tools/doctest.py (python3), with the same wrappers for netns and root.
#
# Progress: in a log (CI) one line per test with its time, on a terminal one line rewritten in place; skipped
# tests say why, failures show the diff, and the summary names the five slowest tests.
#
#   ./run_tests.sh            run all tests
#   ./run_tests.sh --update   rewrite every .expected file and failing example output (review the diff!)

cd "$(dirname "$0")" || exit 1

# Time zones come from test/zoneinfo, and the local zone is Berlin, so tests don't depend on the machine
export TZDIR=test/zoneinfo TZ=Europe/Berlin
unset SABF_PATH  # modules are found next to the tests only

# fw.apply(confirm=) keeps its watcher's socket here instead of /run/sabf
SABF_RUNTIME_DIR=$(mktemp -d /tmp/sabf-test.XXXXXX)  # short: it holds a socket
export SABF_RUNTIME_DIR
rootdir=""
trap 'rm -rf "$SABF_RUNTIME_DIR"; [ -z "$rootdir" ] || sudo -n rm -rf "$rootdir"' EXIT

update=0
netns=""
if command -v nft >/dev/null; then
  if unshare -rn nft list ruleset >/dev/null 2>&1; then netns="unshare -rn"
  elif unshare -n nft list ruleset >/dev/null 2>&1; then netns="unshare -n"
  elif sudo -n unshare -n nft list ruleset >/dev/null 2>&1; then
    # root's watchers refuse a directory another user owns, so root gets one of its own
    rootdir=$(sudo -n mktemp -d /tmp/sabf-root.XXXXXX)
    netns="sudo -n --preserve-env=TZ,TZDIR,ASAN_OPTIONS,UBSAN_OPTIONS env SABF_RUNTIME_DIR=$rootdir unshare -n"
  fi
fi
asroot=""
if [ "$(id -u)" = 0 ]; then asroot=" "
elif sudo -n true 2>/dev/null; then asroot="sudo -n --preserve-env=TZ,TZDIR,SABF_RUNTIME_DIR,ASAN_OPTIONS,UBSAN_OPTIONS"
fi
[ "$1" = "--update" ] && update=1

run_case() {
  local errfile status flags wrap=""
  errfile=$(mktemp)
  flags=$(sed -n '1s/^# flags: //p' "$1")
  grep -q '^# needs: netns' "$1" && wrap=$netns
  grep -q '^# needs: root' "$1" && wrap=$asroot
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

# Why a test can't run here, or nothing
skip_reason() {
  if [ -z "$netns" ] && grep -q '^# needs: netns' "$1"; then echo "needs a network namespace and nft"
  elif [ "$SABF_TEST_SYSTEMD" != 1 ] && grep -q '^# needs: systemd' "$1"; then echo "needs SABF_TEST_SYSTEMD=1"
  elif ! command -v python3 >/dev/null && grep -q '^# needs: python3' "$1"; then echo "needs python3"
  elif [ -z "$asroot" ] && grep -q '^# needs: root' "$1"; then echo "needs root or sudo -n"
  elif [ -n "$core" ] && grep -q '^# needs: full' "$1"; then echo "not in a MODULES=core build"
  elif [ -z "$core" ] && grep -q '^# needs: core' "$1"; then echo "only in a MODULES=core build"
  fi
}

# Progress: one line per test when the output is a log (CI), one line rewritten in place on a terminal
tty=
[ -t 1 ] && tty=1
now_us() { local t=${EPOCHREALTIME/[.,]/}; echo "${t:-0}"; }  # bash 5; 0 (no times) elsewhere
seconds() { printf '%d.%02ds' $(($1 / 1000)) $(($1 % 1000 / 10)); }
report() {  # report STATUS NAME [DETAIL]: a finished test
  if [ -n "$tty" ]; then
    [ "$1" = ok ] && return
    printf '\r\033[K'
  fi
  printf '[%3d/%d] %-5s %s%s\n' "$n" "$total" "$1" "$2" "${3:+ $3}"
}

files=(test/*.sab)
[ -e "${files[0]}" ] || files=()
total=${#files[@]}
n=0
pass=0
fail=0
skip=0
times=""
out=$(mktemp)
trap 'rm -rf "$SABF_RUNTIME_DIR" "$out"; [ -z "$rootdir" ] || sudo -n rm -rf "$rootdir"' EXIT
for file in "${files[@]}"; do
  n=$((n + 1))
  name=${file#test/}
  name=${name%.sab}
  reason=$(skip_reason "$file")
  if [ -n "$reason" ]; then
    skip=$((skip + 1))
    report skip "$name" "($reason)"
    continue
  fi
  [ -n "$tty" ] && printf '\r\033[K[%3d/%d] %s' "$n" "$total" "$name"
  expected="${file%.sab}.expected"
  started=$(now_us)
  run_case "$file" > "$out"
  ms=$((($(now_us) - started) / 1000))
  times="$times$ms $name"$'\n'

  if [ $update -eq 1 ]; then
    cp "$out" "$expected"
    report ok "$name" "$(seconds $ms)"
  elif [ ! -f "$expected" ]; then
    report FAIL "$name" "(no $expected: run ./run_tests.sh --update)"
    fail=$((fail + 1))
  elif diff -u "$expected" "$out" > /dev/null; then
    pass=$((pass + 1))
    report ok "$name" "$(seconds $ms)"
  else
    report FAIL "$name" "$(seconds $ms)"
    diff -u "$expected" "$out" | tail -n +3
    fail=$((fail + 1))
  fi
done
[ -n "$tty" ] && printf '\r\033[K'

slowest=$(printf '%s' "$times" | sort -rn | head -5 | while read -r ms name; do printf '%s %s, ' "$name" "$(seconds "$ms")"; done)
[ -n "$slowest" ] && echo "slowest: ${slowest%, }"

# The examples in docs/
docs=0
if [ -d docs ]; then
  if ! command -v python3 >/dev/null; then echo "examples in docs/: skipped (needs python3)"
  elif [ $update -eq 1 ]; then DOCTEST_NETNS=$netns DOCTEST_ROOT=$asroot python3 -I tools/doctest.py --update
  else DOCTEST_NETNS=$netns DOCTEST_ROOT=$asroot python3 -I tools/doctest.py || docs=1
  fi
fi

if [ $update -eq 1 ]; then
  echo "Updated expected output for test/*.sab"
  exit 0
fi

summary="$pass passed, $fail failed"
[ $skip -gt 0 ] && summary="$summary, $skip skipped"
echo "$summary"
[ $fail -eq 0 ] && [ $docs -eq 0 ]
