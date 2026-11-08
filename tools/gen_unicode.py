#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# Generates src/unicode_tables.h from the running Python's unicodedata, so SABF's upper(), lower(),
# isalpha() and the other string checks match that Python exactly. Run: python3 tools/gen_unicode.py

import sys
import unicodedata

MAX = 0x110000
chars = [chr(c) for c in range(MAX)]


# Case_Ignorable: these categories plus Word_Break MidLetter, MidNumLet and Single_Quote.
IGNORABLE_EXTRA = {0x27, 0x2E, 0x3A, 0xB7, 0x387, 0x55F, 0x5F4, 0x2018, 0x2019, 0x2024, 0x2027,
                   0xFE13, 0xFE52, 0xFE55, 0xFF07, 0xFF0E, 0xFF1A}


def ignorable(c):
    return c in IGNORABLE_EXTRA or unicodedata.category(chars[c]) in ("Mn", "Me", "Cf", "Lm", "Sk")


def title(c):
    return unicodedata.category(chars[c]) == "Lt"


def case_map(fn):
    """Simple mappings as disjoint runs (start, end, stride, delta), plus multi-character ones."""
    simple, special = {}, []
    for c in range(MAX):
        m = fn(chars[c])
        if m == chars[c]:
            continue
        if len(m) == 1:
            simple[c] = ord(m) - c
        else:
            special.append((c, [ord(x) for x in m]))
    runs, keys, i = [], sorted(simple), 0
    while i < len(keys):
        start, delta = keys[i], simple[keys[i]]
        end, stride = start, 1
        if i + 1 < len(keys) and simple[keys[i + 1]] == delta and keys[i + 1] - start in (1, 2):
            stride = keys[i + 1] - start
        j = i + 1
        # extend while the next mapped code point continues the run with nothing mapped in between
        while j < len(keys) and keys[j] == end + stride and simple[keys[j]] == delta:
            end = keys[j]
            j += 1
        runs.append((start, end, stride, delta))
        i = j
    return runs, special


FLAGS = ["ALPHA", "DIGIT", "ALNUM", "SPACE", "UPPER", "LOWER", "TITLE", "IGNORABLE"]


def flags(c):
    ch = chars[c]
    bits = [ch.isalpha(), ch.isdigit(), ch.isalnum(), ch.isspace(), ch.isupper(), ch.islower(),
            title(c), ignorable(c)]
    return sum(1 << i for i, b in enumerate(bits) if b)


def emit_props():
    """Sorted change points: (code point << 8) | flags, valid until the next entry."""
    points, prev = [], None
    for c in range(MAX):
        f = flags(c)
        if f != prev:
            points.append((c << 8) | f)
            prev = f
    lines = [f"static const uint32_t props[] = {{  // {len(points)} change points"]
    for i in range(0, len(points), 8):
        lines.append("    " + ", ".join(f"0x{p:X}" for p in points[i:i + 8]) + ",")
    lines.append("};")
    return "\n".join(lines)


def emit_case(name, runs, special):
    lines = [f"static const CaseRun {name}_runs[] = {{  // {len(runs)} runs"]
    for a, b, s, d in runs:
        assert (b - a) // s < 65536
        lines.append(f"    {{0x{a:X}, {d}, {(b - a) // s + 1}, {s}}},")
    lines.append("};")
    lines.append(f"static const CaseSpecial {name}_special[] = {{  // {len(special)} mappings")
    for c, m in special:
        assert c < 0x10000 and all(x < 0x10000 for x in m) and len(m) <= 3
        m = m + [0] * (3 - len(m))
        lines.append(f"    {{0x{c:X}, {{0x{m[0]:X}, 0x{m[1]:X}, 0x{m[2]:X}}}}},")
    lines.append("};")
    return "\n".join(lines)


def fold_peers():
    """Code points that are equal ignoring case in a regex (src/regex.c's fold_char(): lower(upper(c)) with
    one-character mappings, and İ to i, its simple lowercase, as Python's re), for the folds whose members
    can't all be reached through upper() / lower() of each other (K, k and the Kelvin sign)."""
    def l1(c):
        m = chars[c].lower()
        return 0x69 if c == 0x130 else ord(m) if len(m) == 1 else c

    def u1(c):
        m = chars[c].upper()
        return ord(m) if len(m) == 1 else c

    groups = {}
    for c in range(MAX):
        if not 0xD800 <= c < 0xE000:
            groups.setdefault(c + 32 if 0x41 <= c <= 0x5A else c if c < 0x80 else l1(u1(c)), []).append(c)
    out = []
    for f, members in sorted(groups.items()):
        reach = lambda c: {c, l1(c), u1(c), l1(u1(c)), u1(l1(u1(c)))}
        if len(members) > 1 and not all(set(members) <= reach(c) for c in members):
            assert len(members) <= 4 and f < 0x10000 and all(c < 0x10000 for c in members)
            out += [(f, c) for c in members]
    lines = [f"static const uint16_t fold_peers[][2] = {{  // {len(out)} [fold, code point], sorted"]
    for i in range(0, len(out), 6):
        lines.append("    " + " ".join(f"{{0x{f:X}, 0x{c:X}}}," for f, c in out[i:i + 6]))
    lines.append("};")
    return "\n".join(lines)


zeros = [c for c in range(MAX) if unicodedata.decimal(chars[c], None) == 0]
for z in zeros:
    assert all(unicodedata.decimal(chr(z + i), None) == i for i in range(10)), hex(z)

parts = [
    "// SPDX-License-Identifier: GPL-3.0-only",
    "// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.",
    "",
    f"// Generated by tools/gen_unicode.py from Python {sys.version.split()[0]} "
    f"(Unicode {unicodedata.unidata_version}). Do not edit.",
    "// Included only by src/unicode.c.",
    "",
    "enum { " + ", ".join(f"U_{n} = {1 << i}" for i, n in enumerate(FLAGS)) + " };",
    "static const uint8_t ascii_props[128] = {  // the same flags, for code points below 0x80",
    "\n".join("    " + ", ".join(str(flags(c)) for c in range(i, i + 16)) + "," for i in range(0, 128, 16)),
    "};",
    emit_props(),
    f"static const uint32_t decimal_zeros[] = {{  // {len(zeros)} blocks of 0-9",
    "    " + ", ".join(f"0x{z:X}" for z in zeros) + ",",
    "};",
    emit_case("upper", *case_map(str.upper)),
    emit_case("lower", *case_map(str.lower)),
    fold_peers(),
    "",
]
with open("src/unicode_tables.h", "w") as f:
    f.write("\n".join(parts))
