#!/usr/bin/env bash
# Runs the benchmarks: bench/run.sh [name...] (SABF=path picks the binary, ./sabf by default). Each bench/<name>.sab runs 5 times and the best
# time is shown, next to bench/<name>.py under python3 when it's installed (their output must match).
# hello is the startup time, the best of 5 rounds of 20 runs. logs and grep read a generated 200,000-line access
# log. Set RUNS to change the number of runs.
set -u
cd "$(dirname "$0")/.." || exit 1
sabf=${SABF:-./sabf}
names=("$@")
[ ${#names[@]} -eq 0 ] && names=(hello loop calls data logs grep)
runs=${RUNS:-5}
python=$(command -v python3 || true)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# a deterministic access log: 200,000 lines from 5,000 addresses
awk 'BEGIN {
  srand(42); split("GET POST PUT DELETE", m, " "); split("200 200 200 200 301 304 404 500", c, " ")
  for (i = 0; i < 200000; i++) {
    ip = sprintf("10.%d.%d.%d", int(rand() * 20), int(rand() * 250), int(rand() * 10))
    printf "%s - - [04/Nov/2026:10:%02d:%02d +0100] \"%s /api/v%d/item/%d?q=%d HTTP/1.1\" %s %d \"-\" \"curl/8\" %.3f\n",
      ip, int(i / 3600) % 60, i % 60, m[int(rand() * 4) + 1], int(rand() * 3), int(rand() * 400), i,
      c[int(rand() * 8) + 1], int(rand() * 50000), rand() * rand()
  }
}' > "$tmp/access.log"

now() { date +%s%N; }

# best time in ms of $runs runs of "$@" (each repeated $reps times), output in $tmp/out
best() {
  local reps=$1 b="" t0 t1 ms r i
  shift
  for ((r = 0; r < runs; r++)); do
    t0=$(now)
    for ((i = 0; i < reps; i++)); do "$@" > "$tmp/out" 2>&1 || { echo "failed: $*" >&2; cat "$tmp/out" >&2; return 1; }; done
    t1=$(now)
    ms=$(( (t1 - t0) / reps ))
    [ -z "$b" ] || [ "$ms" -lt "$b" ] && b=$ms
  done
  echo "$b"
}

ms() { awk -v ns="$1" 'BEGIN { v = ns / 1e6; printf(v < 10 ? "%.2f ms" : v < 100 ? "%.1f ms" : "%.0f ms", v) }'; }

printf '%-8s %12s %12s %8s\n' bench sabf python3 ratio
for name in "${names[@]}"; do
  args=()
  case $name in logs|grep) args=("$tmp/access.log") ;; esac
  reps=1
  [ "$name" = hello ] && reps=20
  s=$(best $reps "$sabf" "bench/$name.sab" "${args[@]}") || exit 1
  cp "$tmp/out" "$tmp/sabf.out"
  if [ -n "$python" ] && [ -f "bench/$name.py" ]; then
    p=$(best $reps "$python" "bench/$name.py" "${args[@]}") || exit 1
    if ! cmp -s "$tmp/out" "$tmp/sabf.out"; then
      echo "$name: sabf and python3 print different things:" >&2
      diff "$tmp/sabf.out" "$tmp/out" >&2
      exit 1
    fi
    printf '%-8s %12s %12s %7.2fx\n' "$name" "$(ms "$s")" "$(ms "$p")" "$(awk -v a="$s" -v b="$p" 'BEGIN { print a / b }')"
  else
    printf '%-8s %12s\n' "$name" "$(ms "$s")"
  fi
done
