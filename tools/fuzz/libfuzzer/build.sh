#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# Builds the libFuzzer driver with clang, ASan and UBSan, in a copy of the tree (so build/ is left alone):
#
#   tools/fuzz/libfuzzer/build.sh [OUT] [EXTRA_CFLAGS]       # OUT defaults to fuzz-out/libfuzzer
#   tools/fuzz/libfuzzer/build.sh fuzz-out/gc -DSABF_GC_STRESS
#
# Writes OUT/sabf-fuzz. Needs clang with libFuzzer (Debian/Ubuntu: clang, libclang-rt-dev).
set -e
root=$(cd "$(dirname "$0")/../../.." && pwd)
out=${1:-fuzz-out/libfuzzer}
mkdir -p "$out"
out=$(cd "$out" && pwd)
extra=$2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$root/Makefile" "$root/src" "$root/include" "$root/third_party" "$work/"
flags="-std=c99 -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all $extra"
make -C "$work" -j"$(nproc)" CC=clang CFLAGS="$flags -fsanitize=fuzzer-no-link" BUILD_FLAGS= COLD_FLAGS= \
    LINK_FLAGS= sabf >"$out/build.log" 2>&1 || { tail -30 "$out/build.log"; exit 1; }
objs=$(ls "$work"/build/*.o "$work"/build/mbedtls/*.o 2>/dev/null | grep -v '/build/main\.o$')
# shellcheck disable=SC2086  # the flags and objects are split on purpose
clang $flags -fsanitize=fuzzer -I"$work/include" -isystem "$work/third_party/mbedtls/include" \
    -o "$out/sabf-fuzz" "$root/tools/fuzz/libfuzzer/fuzz.c" $objs -lm -pthread
echo "built $out/sabf-fuzz"
