#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# Runs the examples in docs/ and checks their output, so a change of behaviour that breaks an example fails
# `make test` (run_tests.sh calls this after the tests).
#
#   python3 -I tools/doctest.py [--update] [FILE.md ...]     (default: every docs/**/*.md)
#
# An example is a ```sabf block. It runs as a script of its own, with ./sabf, in a new empty directory (so it may
# write files there), with TZ=Europe/Berlin and the zone files in test/zoneinfo, as the tests do. The ```output
# block right after it holds what it prints, in the format of test/*.expected: stdout, then "[stderr]" and stderr
# if there was any, then "[exit N]" if the exit code wasn't 0. No output block means the example prints nothing.
# In the output block, "..." matches any text within a line, and a line that is only "..." any number of lines:
# for times, pids, sizes and the like. An HTML comment right before the block gives sabf options or what the
# example needs, as the first lines of a test do:
#
#   <!-- flags: --sandbox --allow-read=. -->
#   <!-- args: web1 "two words" -->    (arguments for the script: sys.args)
#   <!-- needs: full, netns -->
#
# A block of any language after <!-- file: NAME --> isn't run: it's written as NAME (a relative path) into the
# directory of the next example, for modules, config files and templates that the example reads.
#
# <!-- before: NAME --> on an example runs the file block NAME with sabf first, in the same network namespace, to set
# the stage: such as a link and routes that a script for a real server expects to find. What it prints shows too.
#
# A ```c block is an example too, for the embedding API (docs/embedding.md): it's compiled into a program, which
# runs as a script would, without flags; its arguments are the program's. It needs the compiler command and
# what to link, which `make test` passes in SABF_EMBED_CC and SABF_EMBED_LIBS (unset: skipped).
#
# needs: full, core, netns, root, systemd, python3, http, proxy; run_tests.sh passes how to run netns and root
# examples in DOCTEST_NETNS / DOCTEST_ROOT (unset: skipped). http runs the example in a network namespace of its own
# with tools/doc_server.py, which serves localhost:8080 (HTTP), localhost:8443 (HTTPS; ./ca.pem) and ./http.sock.
# proxy runs it in a network namespace too, under tools/doc_proxy.py, which asks a serve.auth() or serve.spoe()
# example as a reverse proxy would.
# With --update, the output block of each example that fails is rewritten from what it printed now (added if
# missing), unless it holds "..." (fix those by hand); review the diff.

import glob
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

FENCE = re.compile(r"^(`{3,})([\w-]*)\s*$")   # a block ends at a line of at least as many backticks
DIRECTIVE = re.compile(r"^<!--\s*(flags|args|needs|file|before):\s*(.*?)\s*-->\s*$")
AUDIT_MASKS = [(re.compile(r'"time":"[^"]*"'), '"time":"T"'), (re.compile(r'"pid":[0-9]+'), '"pid":0'),
               (re.compile(r'"uid":[0-9]+'), '"uid":0'), (re.compile(r'"ms":[0-9.]+'), '"ms":0')]
TIMEOUT = 60


class Example:
    def __init__(self, path, line, lang, code, flags, args, needs):
        self.path, self.line, self.lang, self.code, self.flags, self.needs = path, line, lang, code, flags, needs
        self.args = args
        self.output = None          # the expected text, or None without an output block
        self.output_span = None     # (first, last) line index of the output block's fences
        self.code_end = None        # line index of the example block's closing fence
        self.files = []             # [name, text] of the file blocks before it, written next to the script
        self.before = ""            # a file block's name: a script that sets the stage, run first in the same place


def closing(path, lines, i, ticks):
    """The line index of the fence that closes the block opened at lines[i] with ticks."""
    for end in range(i + 1, len(lines)):
        if re.match(r"^%s`*\s*$" % ticks, lines[end]):
            return end
    raise SystemExit("%s:%d: a code block that isn't closed" % (path, i + 1))


def parse(path, lines):
    """The examples in one Markdown file."""
    examples, directives, files, i = [], {}, [], 0
    while i < len(lines):
        m = DIRECTIVE.match(lines[i])
        if m:
            directives[m.group(1)] = m.group(2)
            i += 1
            continue
        m = FENCE.match(lines[i])
        if not m:
            if lines[i].strip():
                directives = {}     # a directive belongs to the block right after it
            i += 1
            continue
        end = closing(path, lines, i, m.group(1))
        if "file" in directives:
            name = directives["file"]
            if (not name or name.startswith("/") or ".." in name.split("/") or
                    os.path.normpath(name) in ("example.sab", "example.c", "example")):
                raise SystemExit("%s:%d: a file name must be a relative path in the example's directory" %
                                 (path, i + 1))
            files.append([name, "".join(lines[i + 1:end])])
        elif m.group(2) in ("sabf", "c"):
            needs = [n.strip() for n in directives.get("needs", "").split(",") if n.strip()]
            if m.group(2) == "c" and "flags" in directives:
                raise SystemExit("%s:%d: a C example takes no sabf flags" % (path, i + 1))
            ex = Example(path, i + 1, m.group(2), "".join(lines[i + 1:end]), directives.get("flags", ""),
                         directives.get("args", ""), needs)
            ex.code_end = end
            ex.files, files = files, []
            ex.before = directives.get("before", "")
            if ex.before and (ex.lang != "sabf" or ex.before not in [name for name, _ in ex.files]):
                raise SystemExit("%s:%d: before: names a file block of this example" % (path, i + 1))
            j = end + 1
            while j < len(lines) and not lines[j].strip():
                j += 1
            o = FENCE.match(lines[j]) if j < len(lines) else None
            if o and o.group(2) == "output":
                k = closing(path, lines, j, o.group(1))
                ex.output, ex.output_span = "".join(lines[j + 1:k]), (j, k)
                end = k
            examples.append(ex)
        elif m.group(2) == "output":
            raise SystemExit("%s:%d: an output block with no sabf or c block before it" % (path, i + 1))
        directives = {}
        i = end + 1
    if files:
        raise SystemExit("%s: a file block with no example after it" % path)
    return examples


def skip_reason(ex, core):
    for need in ex.needs:
        if need not in ("full", "core", "netns", "root", "systemd", "python3", "http", "proxy"):
            raise SystemExit("%s:%d: unknown need %r" % (ex.path, ex.line, need))
    for need in ex.needs:
        if need == "full" and core:
            return "not in a MODULES=core build"
        if need == "core" and not core:
            return "only in a MODULES=core build"
        if need == "netns" and not os.environ.get("DOCTEST_NETNS"):
            return "needs a network namespace and nft"
        if need == "root" and not os.environ.get("DOCTEST_ROOT"):
            return "needs root or sudo -n"
        if need == "systemd" and os.environ.get("SABF_TEST_SYSTEMD") != "1":
            return "needs SABF_TEST_SYSTEMD=1"
        if need == "python3" and not shutil.which("python3"):
            return "needs python3"
        if need == "http" and not (os.environ.get("DOCTEST_NETNS") and shutil.which("python3")):
            return "needs a network namespace and python3 for tools/doc_server.py"
        if need == "proxy" and not (os.environ.get("DOCTEST_NETNS") and shutil.which("python3")):
            return "needs a network namespace and python3 for tools/doc_proxy.py"
    if ex.lang == "c" and not (os.environ.get("SABF_EMBED_CC") and os.environ.get("SABF_EMBED_LIBS")):
        return "needs SABF_EMBED_CC and SABF_EMBED_LIBS, which make test sets"
    return None


def run(ex, sabf, env):
    """What the example printed, in the expected-file format."""
    wrap = []
    if "netns" in ex.needs:
        wrap = shlex.split(os.environ["DOCTEST_NETNS"])
    if "root" in ex.needs:
        wrap = shlex.split(os.environ["DOCTEST_ROOT"])
    if "http" in ex.needs:  # the example's own network namespace, with the docs server in it
        server = os.path.join(os.path.dirname(os.path.abspath(__file__)), "doc_server.py")
        wrap = shlex.split(os.environ["DOCTEST_NETNS"]) + ["python3", "-I", server]
    if "proxy" in ex.needs:  # tools/doc_proxy.py starts the example and asks it
        proxy = os.path.join(os.path.dirname(os.path.abspath(__file__)), "doc_proxy.py")
        wrap = shlex.split(os.environ["DOCTEST_NETNS"]) + ["python3", "-I", proxy]
    with tempfile.TemporaryDirectory(prefix="sabf-doc.", ignore_cleanup_errors=True) as d:
        for name, text in ex.files:
            os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
            with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                f.write(text)
        script = os.path.join(d, "example.c" if ex.lang == "c" else "example.sab")
        with open(script, "w", encoding="utf-8") as f:
            f.write(ex.code)
        if ex.lang == "c":  # compiled in the repository, where the paths in SABF_EMBED_* lead
            program = os.path.join(d, "example")
            cc = subprocess.run(shlex.split(os.environ["SABF_EMBED_CC"]) + ["-o", program, script] +
                                shlex.split(os.environ["SABF_EMBED_LIBS"]), capture_output=True)
            if cc.returncode:
                return "[can't compile]\n" + (cc.stdout + cc.stderr).decode("utf-8", "replace")
        try:
            if ex.lang == "c":
                argv = wrap + [program] + shlex.split(ex.args)
            else:
                argv = wrap + [sabf] + shlex.split(ex.flags) + ["example.sab"] + shlex.split(ex.args)
                if ex.before:  # in the same network namespace, so what it sets up is there for the example
                    argv = wrap + ["sh", "-c", '"$0" "$1" || exit; shift; exec "$0" "$@"', sabf, ex.before] + \
                        argv[len(wrap) + 1:]
            r = subprocess.run(argv, cwd=d, env=env,
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            return "[timed out after %d s]\n" % TIMEOUT
    text = r.stdout.decode("utf-8", "replace")
    if r.stderr:
        err = r.stderr.decode("utf-8", "replace")
        for pattern, replacement in AUDIT_MASKS:
            err = pattern.sub(replacement, err)
        text += "[stderr]\n" + err
    if r.returncode:
        text += "[exit %d]\n" % (r.returncode if r.returncode > 0 else 128 - r.returncode)
    return text


def line_matches(want, got):
    if "..." not in want:
        return want == got
    return re.fullmatch(".*".join(re.escape(part) for part in want.split("...")), got, re.S) is not None


def matches(want, got):
    """Whether the output got fits want, where "..." matches text within a line and a "..." line any lines."""
    w, g = want.splitlines(), got.splitlines()   # a missing last newline can't be shown in a block: not compared
    memo = {}

    def at(i, j):
        if (i, j) not in memo:
            if i == len(w):
                memo[i, j] = j == len(g)
            elif w[i] == "...":
                memo[i, j] = any(at(i + 1, k) for k in range(j, len(g) + 1))
            else:
                memo[i, j] = j < len(g) and line_matches(w[i], g[j]) and at(i + 1, j + 1)
        return memo[i, j]
    return at(0, 0)


def shown(path):
    """path relative to the repository if it's inside it, else absolute."""
    rel = os.path.relpath(path)
    return path if rel.startswith("..") else rel


def main():
    argv = sys.argv[1:]
    update = argv[:1] == ["--update"]
    if update:
        argv = argv[1:]
    argv = [os.path.abspath(a) for a in argv]          # before the chdir, so they stay right
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    files = [shown(a) for a in argv] or sorted(glob.glob("docs/**/*.md", recursive=True))
    sabf = os.path.abspath("sabf")
    core = "(core)" in subprocess.run([sabf, "--version"], capture_output=True, text=True).stdout
    env = dict(os.environ, TZ="Europe/Berlin", TZDIR=os.path.abspath("test/zoneinfo"))
    env.pop("SABF_PATH", None)

    passed = failed = skipped = updated = 0
    for path in files:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
        examples = parse(path, lines)
        rewrites = []
        for ex in examples:
            where = "%s:%d" % (path, ex.line)
            reason = skip_reason(ex, core)
            if reason:
                skipped += 1
                print("skip  %s (%s)" % (where, reason))
                continue
            got = run(ex, sabf, env)
            want = ex.output or ""
            if matches(want, got):
                passed += 1
                continue
            if update and "..." not in want:
                rewrites.append((ex, got))
                updated += 1
                print("updated %s" % where)
                continue
            failed += 1
            print("FAIL  %s" % where)
            for line in want.splitlines():
                print("  - " + line)
            for line in got.splitlines():
                print("  + " + line)
        for ex, got in reversed(rewrites):   # from the end, so earlier line numbers stay valid
            block = ["```output\n"] + got.splitlines(keepends=True) + ["```\n"]
            if ex.output_span:
                first, last = ex.output_span
                lines[first:last + 1] = block if got else []
                if not got and first > 0 and not lines[first - 1].strip():
                    del lines[first - 1]
            elif got:
                lines[ex.code_end + 1:ex.code_end + 1] = ["\n"] + block
        if rewrites:
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(lines)

    summary = "examples: %d passed, %d failed" % (passed, failed)
    if skipped:
        summary += ", %d skipped" % skipped
    if updated:
        summary += ", %d updated" % updated
    print(summary)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
