#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# Checks that the test suite uses everything SABF defines: each function, method, constant and error kind that
# ./inventory lists (make inventory), and each keyword parameter of a function or method.
#
#   python3 -I tools/inventory.py [--keywords] [--inventory FILE] [TEST_DIR]
#
# A function counts as used when a test calls it (name(...), or ns.member anywhere, or a name brought in with
# `from ns import`). Methods are matched by name only (.name(...)), since the type of the object isn't known here.
# Prints what isn't used and exits 1 if anything is. With --keywords it also lists each parameter that no call
# reaches: passed as kw=..., or (for a function that takes positional arguments) by enough positional ones.

import os
import re
import subprocess
import sys


def call_args(text, start):
    """The text from text[start] (just after an opening parenthesis) to the matching closing one."""
    depth, i, quote = 1, start, None
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif text.startswith(quote, i):
                i += len(quote) - 1
                quote = None
        elif c in "\"'":
            quote = c * 3 if text.startswith(c * 3, i) else c
            i += len(quote) - 1
        elif c == "#":
            i = text.find("\n", i)
            if i < 0:
                break
        elif c in "([{":
            depth += 1
        elif c == "," and depth == 1:
            text = text[:i] + "\0" + text[i + 1:]  # a top-level comma, for positional_count()
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return text[start:i]
        i += 1
    return text[start:]


def positional_count(args):
    """How many positional arguments a call's argument text (from call_args) passes."""
    parts = [a.strip() for a in args.split("\0")]
    return sum(1 for a in parts if a and not re.match(r"\w+\s*=(?!=)", a) and not a.startswith("*"))


def main():
    argv, inventory = sys.argv[1:], None
    keywords = argv[:1] == ["--keywords"]
    if keywords:
        argv = argv[1:]
    if argv[:1] == ["--inventory"]:
        inventory, argv = argv[1], argv[2:]
    test_dir = argv[0] if argv else "test"
    lines = (open(inventory).read() if inventory else
             subprocess.run(["./inventory"], capture_output=True, text=True, check=True).stdout).splitlines()

    texts = []
    for root, _, files in os.walk(test_dir):
        for f in sorted(files):
            if f.endswith(".sab"):
                texts.append(open(os.path.join(root, f), encoding="utf-8").read())

    def refs(name, method=False):
        """Positions just after the '(' of every call of name, and whether name is used at all."""
        if method:
            patterns = [r"\.%s\s*\(" % re.escape(name)]
        elif "." in name:
            ns, member = name.rsplit(".", 1)
            patterns = [r"(?<![\w.])%s\s*\(" % re.escape(name), r"(?<![\w.])%s\b" % re.escape(name)]
            imported = re.compile(r"^from\s+%s\s+import\s+[^\n]*\b%s\b" % (re.escape(ns), re.escape(member)), re.M)
        else:
            patterns = [r"(?<![\w.])%s\s*\(" % re.escape(name), r"(?<![\w.\"'])%s\b(?!\s*[=(])" % re.escape(name)]
        calls, used = [], False
        for t in texts:
            ps = list(patterns)
            if not method and "." in name and imported.search(t):
                ps.insert(1, r"(?<![\w.])%s\s*\(" % re.escape(member))
            for k, p in enumerate(ps):
                for m in re.finditer(p, t):
                    used = True
                    if p.endswith(r"\("):
                        calls.append(call_args(t, m.end()))
        return used, calls

    missing, missing_kw, counts = [], [], {}
    for line in lines:
        kind, name, params = (line.split("\t") + ["", ""])[:3]
        counts[kind] = counts.get(kind, 0) + 1
        if kind == "namespace":
            continue
        if kind in ("value", "kind"):
            if not any(re.search(r"(?<![\w.])%s\b" % re.escape(name), t) for t in texts):
                missing.append("%s %s" % (kind, name))
            continue
        method = kind == "method"
        used, calls = refs(name.split(".", 1)[1] if method else name, method)
        if not used:
            missing.append("%s %s" % (kind, name))
            continue
        names = params.split()
        positional = "*" not in names and not method  # these natives take their parameters by position too
        for k, p in enumerate(names):
            if p in ("*", "-", "?"):
                continue
            if not any(re.search(r"(?<![\w.=!<>])%s\s*=(?!=)" % re.escape(p), c) or
                       (positional and positional_count(c) > k) for c in calls):
                missing_kw.append("%s %s(%s=)" % (kind, name, p))

    for m in missing:
        print("not used:", m)
    for m in missing_kw if keywords else []:
        print("parameter not reached:", m)
    print("%s; %d not used, %d parameters not reached%s" % (
        ", ".join("%d %ss" % (n, k) for k, n in sorted(counts.items())), len(missing), len(missing_kw),
        "" if keywords or not missing_kw else " (--keywords lists them)"))
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
