#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# Runs libFuzzer targets for SECONDS each, as many at once as there are CPUs (CI's fuzz workflow runs this):
#
#   tools/fuzz/libfuzzer/run.sh SECONDS BIN CORPUS OUT [TARGET...]
#
# BIN is a sabf-fuzz from build.sh. CORPUS holds one directory per target (created as needed, new inputs go
# there); the seeds (test/*.sab for parse and script, seeds.py's for tzif, http, dbus, password and age) are read
# beside it.
# OUT gets TARGET.log, and TARGET-crash-* (or -timeout-, -oom-) for an input that failed. Without TARGETs, all of
# them. Exits 1 if any target failed.
set -e
root=$(cd "$(dirname "$0")/../../.." && pwd)
here="$root/tools/fuzz/libfuzzer"

if [ "$1" = --one ]; then  # internal: one target (run by xargs below)
    seconds=$2 bin=$3 corpus=$4 out=$5 t=$6
    case $t in
        parse | script) mode=$t seeds="$root/test" ;;
        tzif) mode=tzif seeds="$out/seeds/tzif" ;;
        *) mode="$here/targets/$t.sab" seeds="$out/seeds/$t" ;;
    esac
    [ -d "$seeds" ] || seeds=
    mkdir -p "$corpus/$t"
    status=0
    # shellcheck disable=SC2086  # no seeds: no argument
    SABF_FUZZ=$mode "$bin" -max_total_time="$seconds" -timeout=10 -rss_limit_mb=2048 -close_fd_mask=3 \
        -artifact_prefix="$out/$t-" "$corpus/$t" $seeds >"$out/$t.log" 2>&1 || status=$?
    if [ $status = 0 ]; then
        printf '%-9s ok   %s\n' "$t" "$(grep DONE "$out/$t.log" | tail -1 | sed 's/.*DONE *//')"
    else
        printf '%-9s FAILED (exit %s)\n' "$t" "$status"
        grep -E 'ERROR|SUMMARY|runtime error|^FUZZ:' "$out/$t.log" | head -5 | sed 's/^/          /'
        echo "$t" >>"$out/failed"
    fi
    exit 0
fi

if [ $# -lt 4 ]; then
    echo "usage: $0 SECONDS BIN CORPUS OUT [TARGET...]" >&2
    exit 2
fi
seconds=$1 bin=$(cd "$(dirname "$2")" && pwd)/$(basename "$2") corpus=$3 out=$4
shift 4
targets=${*:-"parse script tzif $(cd "$here/targets" && ls ./*.sab | sed 's|^\./||; s|\.sab$||' | tr '\n' ' ')"}
mkdir -p "$corpus" "$out"
rm -f "$out/failed"
python3 -I "$here/seeds.py" "$out/seeds"
echo "fuzzing $seconds s each, $(nproc) at a time: $targets"
# shellcheck disable=SC2086  # the targets are split on purpose
printf '%s\n' $targets | xargs -P "$(nproc)" -I{} "$0" --one "$seconds" "$bin" "$corpus" "$out" {}
if [ -s "$out/failed" ]; then
    echo "failed: $(tr '\n' ' ' <"$out/failed")(logs and inputs in $out)"
    exit 1
fi
