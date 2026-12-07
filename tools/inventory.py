#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# Checks that the test suite uses everything SABF defines: each function, method, constant and error kind that
# ./inventory lists (make inventory), and each keyword parameter of a function or method.
#
#   python3 -I tools/inventory.py [--keywords] [--inventory FILE] [TEST_DIR]
#   python3 -I tools/inventory.py --docs [--inventory FILE] [DOCS_DIR]
#
# A function counts as used when a test calls it (name(...), or ns.member anywhere, or a name brought in with
# `from ns import`). Methods are matched by name only (.name(...)), since the type of the object isn't known here.
# Prints what isn't used and exits 1 if anything is. With --keywords it also lists each parameter that no call
# reaches: passed as kw=..., or (for a function that takes positional arguments) by enough positional ones.
#
# With --docs it checks docs/ instead: each function, method and value needs a heading of its own ("### fs.write",
# "### str.split", "### sys.args"; "### str.split, bytes.split" is one for both), and each error kind must be named
# somewhere (`KeyError`). The first call of it in backticks under its heading is its signature
# (`fs.write(path, data, atomic=true, mode=nil)`, `s.split(sep=nil)`): it must show every keyword parameter the code
# takes, as name=, and no other. A required one it shows by position (`time.at(year, ...)`) counts if a later call in
# the section names it (`time.at(year=2026, ...)`). Each option in sabf's usage text (src/main.c) must also be in
# docs/cli.md and in the man page man/sabf.1. Each function in include/sabf.h needs a heading in docs/embedding.md,
# and each of its constants must be named there.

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


def check_docs(lines, docs_dir):
    """What docs_dir leaves out or gets wrong; prints it and returns 1 if there is anything."""
    sections, texts = {}, []
    for root, _, files in os.walk(docs_dir):
        for f in sorted(files):
            if not f.endswith(".md"):
                continue
            path = os.path.join(root, f)
            text = open(path, encoding="utf-8").read()
            texts.append(text)
            page_named = set(re.findall(r"`(\w+)=[^`\n]*`", text))  # options shown as `name=...` on the page
            section = r"^### +(`?[\w.]+`?(?:, *`?[\w.]+`?)*)[^\n]*\n(.*?)(?=^#{1,3} |\Z)"
            for m in re.finditer(section, text, re.M | re.S):
                for name in m.group(1).split(","):  # "### str.split, bytes.split": one section for both
                    sections.setdefault(name.strip(" `"), []).append((path, m.group(2), page_named))
    problems, counts = [], {}
    for line in lines:
        kind, name, params = (line.split("\t") + ["", ""])[:3]
        if kind == "namespace":
            continue
        counts[kind] = counts.get(kind, 0) + 1
        if kind == "kind":
            if not any("`%s`" % name in t for t in texts):
                problems.append("not named: kind %s" % name)
            continue
        if name not in sections:
            problems.append("no heading: %s %s" % (kind, name))
            continue
        if len(sections[name]) > 1:
            problems.append("two headings: %s %s (%s)" % (kind, name, ", ".join(s[0] for s in sections[name])))
        if kind == "value":
            continue
        if kind == "method":
            call = r"\.%s\(" % re.escape(name.split(".", 1)[1])
        else:
            call = r"(?<![\w.])%s\(" % re.escape(name)
        sig, named = None, set()
        for code in re.findall(r"`([^`\n]+)`", sections[name][0][1]):
            m = re.search(call, code)
            if m:
                if sig is None:
                    sig = code[m.end():]
                # a later call in the section may show by name what the signature has by position
                named |= set(re.findall(r"(?<![\w.=!<>])(\w+)\s*=(?!=)", code[m.end():]))
        if sig is None:
            problems.append("no signature: %s %s" % (kind, name))
            continue
        if "?" in params.split():  # parameters the inventory can't list (int.to_bytes)
            continue
        want = {p for p in params.split() if p not in ("*", "-", "?")}
        shown = set(re.findall(r"(?<![\w.=!<>])(\w+)\s*=(?!=)", sig))
        if re.search(r"(?:^|,)\s*\.\.\.\)", sig):  # "http.get(url, ...)": the options are in a table on the page
            shown |= sections[name][0][2] & want
        for p in sorted(want - shown - named):
            problems.append("signature lacks %s=: %s %s" % (p, kind, name))
        for p in sorted(shown - want):
            problems.append("signature has %s=, which the code doesn't take: %s %s" % (p, kind, name))
    root = os.path.join(docs_dir, "..")
    usage = open(os.path.join(root, "src", "main.c"), encoding="utf-8").read()
    cli = open(os.path.join(docs_dir, "cli.md"), encoding="utf-8").read()
    man = open(os.path.join(root, "man", "sabf.1"), encoding="utf-8").read().replace("\\-", "-")
    options = sorted(set(re.findall(r'^\s*"\s+(--[a-z-]+)', usage, re.M)))
    for option in options:
        for where, text in (("docs/cli.md", cli), ("man/sabf.1", man)):
            if not re.search(r"(?<![\w-])%s(?![\w-])" % re.escape(option), text):
                problems.append("not in %s: option %s" % (where, option))
    counts["option"] = len(options)
    header = open(os.path.join(root, "include", "sabf.h"), encoding="utf-8").read()
    embedding = open(os.path.join(docs_dir, "embedding.md"), encoding="utf-8").read()
    functions = sorted(set(re.findall(r"^[^/#\s].*?\b(sabf_\w+)\(", header, re.M)))
    for function in functions:  # each function of the embedding API gets a heading of its own
        if not re.search(r"^### +`?%s`?$" % function, embedding, re.M):
            problems.append("no heading in docs/embedding.md: %s" % function)
    for constant in sorted(set(re.findall(r"^#define (SABF_\w+)", header, re.M)) - {"SABF_H"}):
        if "`%s`" % constant not in embedding:
            problems.append("not named in docs/embedding.md: %s" % constant)
    counts["API function"] = len(functions)
    for p in problems:
        print(p)
    print("docs: %s; %d problems" % (", ".join("%d %ss" % (n, k) for k, n in sorted(counts.items())), len(problems)))
    return 1 if problems else 0


def main():
    argv, inventory = sys.argv[1:], None
    docs = argv[:1] == ["--docs"]
    if docs:
        argv = argv[1:]
    keywords = argv[:1] == ["--keywords"]
    if keywords:
        argv = argv[1:]
    if argv[:1] == ["--inventory"]:
        inventory, argv = argv[1], argv[2:]
    test_dir = argv[0] if argv else "docs" if docs else "test"
    lines = (open(inventory).read() if inventory else
             subprocess.run(["./inventory"], capture_output=True, text=True, check=True).stdout).splitlines()
    if docs:
        return check_docs(lines, test_dir)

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
