#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# Runs crypto.decrypt on every age test vector of a C2SP/CCTV checkout (https://github.com/C2SP/CCTV), including the
# zlib-compressed ones that test/age_vectors leaves out. It writes the vectors, decompressed, to a temporary
# directory and runs test/crypto_age_vectors.sab there. Post-quantum (hybrid) vectors are expected to fail, because
# SABF refuses those keys; such a failure is counted as unsupported. Exits 1 if any other vector goes wrong.
#
#   git clone https://github.com/C2SP/CCTV /tmp/cctv
#   python3 -I tools/age_cctv.py /tmp/cctv/age/testdata [./sabf]
import os
import subprocess
import sys
import tempfile
import zlib


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: age_cctv.py CCTV/age/testdata [sabf]")
    src, sabf = sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else "./sabf"
    with tempfile.TemporaryDirectory() as tmp:
        hybrid = set()
        for name in sorted(os.listdir(src)):
            with open(os.path.join(src, name), "rb") as f:
                raw = f.read()
            head, _, body = raw.partition(b"\n\n")
            lines = head.split(b"\n")
            if b"compressed: zlib" in lines:
                lines.remove(b"compressed: zlib")
                body = zlib.decompress(body)
            if b"hybrid" in name.encode() or any(l.startswith(b"identity: AGE-SECRET-KEY-PQ-") for l in lines):
                hybrid.add(name)
            with open(os.path.join(tmp, name), "wb") as f:
                f.write(b"\n".join(lines) + b"\n\n" + body)
        r = subprocess.run([sabf, "test/crypto_age_vectors.sab"], capture_output=True, text=True,
                           env=dict(os.environ, AGE_VECTORS=tmp))
    sys.stderr.write(r.stderr)
    bad = unsupported = 0
    for line in r.stdout.splitlines():
        name = line.split(":", 1)[0]
        if not line.endswith("UNEXPECTED"):
            continue
        if name in hybrid and "post-quantum" in line:
            unsupported += 1
        else:
            bad += 1
            print(line)
    print(r.stdout.splitlines()[-1] if r.stdout else "no output", "- of those, post-quantum (unsupported):",
          unsupported, "- wrong:", bad)
    sys.exit(1 if bad or r.returncode not in (0, 1) else 0)


main()
