#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# The effects matrix: for every built-in function and namespace member (and the methods, one row per type), which
# permission checks (guard_*), audit records (audit_begin) and dry-run skips (dry_run_skip) its C code can reach,
# next to the effects it can reach (libc calls that change files, start processes, use the network or the
# environment). A reviewer then confirms each row by hand: is every effect checked, recorded and skipped under
# --dry-run, on every path?
#
#   python3 -I tools/effects.py [--core] [--paths NAME...] [--keep DIR]
#
# It copies the tree to a temporary directory and builds `inventory` there at -O0 -g with GCC's call-graph dumps
# (-fdump-ipa-cgraph); `inventory --natives` and `nm -l` map each function to its C function. The graph follows
# direct calls and functions whose address is taken (callbacks such as nl_with's body), and stops where the
# interpreter runs script code again (the natives that code calls have rows of their own). "Reaches" means some
# path exists, not that every path passes: the order and the paths are what the reviewer checks.
# --paths prints, for each named row, the shortest call chain to every check and effect it reaches.

import collections
import os
import re
import shutil
import subprocess
import sys
import tempfile

# Not followed: where the interpreter runs script code (each native that code may call is a row of its own), and
# iterating a file or stream, which has a row of its own below
STOP = {"sabf_call", "call_value", "call_method", "call_method_at", "call_function", "eval", "exec_block",
        "exec_stmt", "sabf_run", "run_module", "sabf_raise", "sabf_rethrow", "file_readline", "stream_next"}

EFFECTS = {
    "files": "unlink unlinkat rename renameat renameat2 mkdir mkdirat rmdir chmod fchmod fchmodat chown fchown "
             "lchown fchownat symlink symlinkat link linkat truncate ftruncate utimensat futimens mkstemp "
             "mkostemp mkdtemp",
    "open": "open openat open64 fopen creat opendir",
    "meta": "stat lstat fstatat access faccessat readlink readlinkat realpath statx",
    "proc": "fork vfork clone execv execve execvp execvpe fexecve posix_spawn posix_spawnp kill killpg",
    "net": "socket connect bind listen accept accept4 getaddrinfo sendto sendmsg",
    "env": "setenv unsetenv putenv clearenv getenv",
}
EFFECT_OF = {name: kind for kind, names in EFFECTS.items() for name in names.split()}
CHECKS = ("audit_begin", "dry_run_skip")

# Methods are dispatched per type (interp.c call_method); one row per dispatcher
METHODS = {"str/bytes methods": "call_string_method", "list methods": "call_list_method",
           "dict methods": "call_dict_method", "int methods": "call_int_method", "Pattern/Match methods":
           "call_re_method", "network methods": "call_addr_method", "Time methods": "call_time_method",
           "file methods": "call_file_method", "window methods": "call_window_method",
           "stream methods": "call_stream_method", "iterating a file": "file_readline",
           "iterating a stream": "stream_next"}

HEADER = re.compile(r"^([A-Za-z_][\w.]*)/(\d+) \(")


def build(root, core):
    work = tempfile.mkdtemp(prefix="sabf-effects.")
    for item in ("Makefile", "src", "include", "tools", "third_party"):
        src = os.path.join(root, item)
        (shutil.copytree if os.path.isdir(src) else shutil.copy)(src, os.path.join(work, item))
    flags = ["CFLAGS=-std=c99 -O0 -g -fdump-ipa-cgraph", "BUILD_FLAGS=", "COLD_FLAGS=", "LINK_FLAGS="]
    if core:
        flags.append("MODULES=core")
    r = subprocess.run(["make", "-j%d" % (os.cpu_count() or 4), "inventory"] + flags, cwd=work,
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("effects.py: the build failed:\n" + r.stdout[-3000:] + r.stderr[-3000:])
    return work


def parse_dumps(work):
    """Each function or variable defined in a dump, keyed (file, name) when static and ("", name) when public,
    with what it calls and whose address it takes."""
    nodes = {}
    for dirpath, _, files in os.walk(os.path.join(work, "build")):
        for f in files:
            if not f.endswith(".cgraph"):
                continue
            tu = f.split(".")[0]
            local, seen = {}, set()
            with open(os.path.join(dirpath, f), errors="replace") as fh:
                cur = None
                for line in fh:
                    m = HEADER.match(line)
                    if m:
                        if m.group(0) in seen:  # the dump repeats the graph; the first one is enough
                            break
                        seen.add(m.group(0))
                        cur = local.setdefault(m.group(1), {"calls": [], "refs": [], "def": False, "public": False,
                                                   "var": False})
                    elif cur is not None:
                        s = line.strip()
                        if s.startswith("Type:"):
                            cur["def"] = "definition" in s
                            cur["var"] = "variable" in s
                        elif s.startswith("Visibility:"):
                            cur["public"] = " public" in s or "externally_visible" in s
                        elif s.startswith("Calls:"):
                            cur["calls"] = [w.split("/")[0] for w in s[6:].split() if "/" in w]
                        elif s.startswith("References:"):
                            cur["refs"] = [w.split("/")[0] for w in s[11:].split() if "/" in w]
            for name, n in local.items():
                if not n["def"]:
                    continue
                key = ("", name) if n["public"] else (tu, name)
                n["tu"] = tu
                n["local_defs"] = {k for k, v in local.items() if v["def"] and not v["public"]}
                nodes.setdefault(key, n)
    return nodes


def resolve(nodes, tu, name, local_defs):
    if name in local_defs and (tu, name) in nodes:
        return (tu, name)
    if ("", name) in nodes:
        return ("", name)
    return None  # libc or not built


def natives(work):
    out = subprocess.run([os.path.join(work, "inventory"), "--natives"], capture_output=True, text=True,
                         check=True).stdout
    nm = subprocess.run(["nm", "-l", "--defined-only", os.path.join(work, "inventory")], capture_output=True,
                        text=True, check=True).stdout
    where = {}
    for line in nm.splitlines():
        parts = line.split(None, 3)
        if len(parts) >= 3 and parts[1] in "tT":
            loc = parts[3] if len(parts) > 3 else ""
            tu = os.path.basename(loc.split(":")[0]).rsplit(".", 1)[0] if loc else ""
            where[int(parts[0], 16)] = (parts[2], parts[1] == "T", tu)
    rows = []
    for line in out.splitlines():
        name, addr = line.split("\t")
        fn, public, tu = where[int(addr, 16)]
        rows.append((name, ("", fn) if public else (tu, fn)))
    return rows


def walk(nodes, start, tables):
    """Breadth-first from start: what it reaches, with the parent of each step for the paths."""
    parent = {start: None}
    found = {}  # check or effect -> the node that calls it
    queue = collections.deque([start])
    while queue:
        key = queue.popleft()
        n = nodes[key]
        for name in n["calls"] + n["refs"]:
            nxt = resolve(nodes, n["tu"], name, n["local_defs"])
            check = name.startswith(("guard_", "audit_")) or name in CHECKS
            if check or (name in EFFECT_OF and not nxt):  # a function of our own isn't libc's
                found.setdefault(name, key)
            if check or name in STOP:  # what a check does to decide is the check's business
                continue
            if nxt and nxt not in parent and nxt not in tables:
                parent[nxt] = key
                queue.append(nxt)
    return found, parent


def chain(parent, key, last):
    steps = [last]
    while key:
        steps.append(key[1])
        key = parent[key]
    return " <- ".join(steps)


def main():
    args = sys.argv[1:]
    core = "--core" in args
    keep = args[args.index("--keep") + 1] if "--keep" in args else None
    want = args[args.index("--paths") + 1:] if "--paths" in args else []
    want = [w for w in want if not w.startswith("--")]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    work = build(root, core)
    try:
        nodes = parse_dumps(work)
        rows = natives(work) + [(label, ("", fn)) for label, fn in METHODS.items()]
        rows = [(name, key if key in nodes else next((k for k in nodes if k[1] == key[1]), key))
                for name, key in rows]
        # a table of natives (a namespace's member list) leads to all of them: not followed
        roots = {key for _, key in rows}
        tables = {k for k, n in nodes.items() if n["var"] and
                  sum(resolve(nodes, n["tu"], r, n["local_defs"]) in roots for r in n["refs"]) >= 2}
        print("row\tC function\tguards\taudit\tdry run\t" + "\t".join(EFFECTS))
        for name, key in rows:
            if key not in nodes:
                print("%s\t%s\t(not in the call graph)" % (name, key[1]))
                continue
            found, parent = walk(nodes, key, tables)
            guards = sorted(g[6:] for g in found if g.startswith("guard_"))
            found = {k: v for k, v in found.items() if not k.startswith("audit_") or k == "audit_begin"}
            cols = [name, key[1], " ".join(guards) or "-", "yes" if "audit_begin" in found else "-",
                    "yes" if "dry_run_skip" in found else "-"]
            for kind in EFFECTS:
                cols.append(" ".join(sorted(e for e in found if EFFECT_OF.get(e) == kind)) or "-")
            print("\t".join(cols))
            if name in want:
                for what in sorted(found):
                    print("    %s" % chain(parent, found[what], what))
    finally:
        if keep:
            shutil.move(work, keep)
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
