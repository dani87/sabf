#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# Writes the SPDX 2.3 SBOM (JSON) of a release binary: sabf, and what is built into it: Mbed TLS (third_party/mbedtls),
# musl and libgcc (static), and the Unicode data in src/unicode_tables.h; gcc is listed as the build tool. Run by
# release.yml inside the Alpine container that built the binary, from the repository's top directory:
#
#   python3 -I tools/sbom.py --binary FILE --version 1.2.3 --arch x86_64 --repo OWNER/sabf \
#       --musl 1.2.6-r3 --gcc 15.2.0-r2 --alpine 3.24.4 --time UNIX_SECONDS > FILE.spdx.json
#
# --time is the release commit's time (git log -1 --format=%ct), so the same release always gives the same file.
# The Mbed TLS version is read from its build_info.h and the Unicode version from the tables' header.
import argparse, hashlib, json, re, sys, time

parser = argparse.ArgumentParser()
for name in ["binary", "version", "arch", "repo", "musl", "gcc", "alpine", "time"]:
    parser.add_argument("--" + name, required=True)
args = parser.parse_args()


def find(path, pattern):
    with open(path, encoding="utf-8") as f:
        match = re.search(pattern, f.read())
    if not match:
        sys.exit("sbom.py: no %r in %s" % (pattern, path))
    return match.group(1)


mbedtls = find("third_party/mbedtls/include/mbedtls/build_info.h", r'#define MBEDTLS_VERSION_STRING\s+"([0-9.]+)"')
unicode = find("src/unicode_tables.h", r"\(Unicode ([0-9.]+)\)")
musl = re.sub(r"-r[0-9]+$", "", args.musl)
gcc = re.sub(r"-r[0-9]+$", "", args.gcc)
with open(args.binary, "rb") as f:
    digest = hashlib.sha256(f.read()).hexdigest()
name = "sabf-linux-" + args.arch
apk = "?arch=%s&distro=alpine-%s" % (args.arch, args.alpine)


def package(ident, pkg_name, version, location, declared, concluded=None, refs=(), **extra):
    item = {
        "SPDXID": "SPDXRef-" + ident,
        "name": pkg_name,
        "versionInfo": version,
        "downloadLocation": location,
        "filesAnalyzed": False,
        "licenseDeclared": declared,
        "licenseConcluded": concluded or declared,
        "copyrightText": "NOASSERTION",
        "externalRefs": [{"referenceCategory": category, "referenceType": kind, "referenceLocator": locator}
                         for category, kind, locator in refs],
    }
    item.update(extra)
    return item


packages = [
    package("sabf", "sabf", args.version, "https://github.com/%s/releases/tag/v%s" % (args.repo, args.version),
            "GPL-3.0-only",
            refs=[("PACKAGE-MANAGER", "purl", "pkg:github/%s@v%s" % (args.repo, args.version))],
            packageFileName=name, primaryPackagePurpose="APPLICATION",
            checksums=[{"algorithm": "SHA256", "checksumValue": digest}],
            copyrightText="Copyright (C) 2025-2026 Daniel Smilevski"),
    package("mbedtls", "Mbed TLS", mbedtls,
            "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-%s/mbedtls-%s.tar.bz2" % (mbedtls, mbedtls),
            "Apache-2.0 OR GPL-2.0-or-later", "Apache-2.0",
            refs=[("PACKAGE-MANAGER", "purl", "pkg:github/Mbed-TLS/mbedtls@mbedtls-" + mbedtls),
                  ("SECURITY", "cpe23Type", "cpe:2.3:a:arm:mbed_tls:%s:*:*:*:*:*:*:*" % mbedtls)],
            primaryPackagePurpose="LIBRARY",
            comment="The parts the HTTPS client and the crypto namespace need (third_party/mbedtls/README.md), "
                    "unchanged."),
    package("musl", "musl", musl, "https://musl.libc.org/releases/musl-%s.tar.gz" % musl, "MIT",
            refs=[("PACKAGE-MANAGER", "purl", "pkg:apk/alpine/musl@%s%s" % (args.musl, apk)),
                  ("SECURITY", "cpe23Type", "cpe:2.3:a:musl-libc:musl:%s:*:*:*:*:*:*:*" % musl)],
            primaryPackagePurpose="LIBRARY", comment="Statically linked, from Alpine Linux %s." % args.alpine),
    package("libgcc", "libgcc", gcc, "https://gcc.gnu.org/", "GPL-3.0-or-later WITH GCC-exception-3.1",
            refs=[("PACKAGE-MANAGER", "purl", "pkg:apk/alpine/gcc@%s%s" % (args.gcc, apk))],
            primaryPackagePurpose="LIBRARY", comment="GCC's runtime support library, statically linked."),
    package("unicode", "Unicode Character Database", unicode, "https://www.unicode.org/Public/%s/ucd/" % unicode,
            "Unicode-3.0", primaryPackagePurpose="SOURCE",
            comment="Character properties and case mappings, as tables in src/unicode_tables.h "
                    "(made by tools/gen_unicode.py)."),
    package("gcc", "gcc", gcc, "https://gcc.gnu.org/", "GPL-3.0-or-later",
            refs=[("PACKAGE-MANAGER", "purl", "pkg:apk/alpine/gcc@%s%s" % (args.gcc, apk))],
            primaryPackagePurpose="APPLICATION", comment="The compiler, from Alpine Linux %s." % args.alpine),
]
relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                  "relatedSpdxElement": "SPDXRef-sabf"}]
for ident in ["mbedtls", "musl", "libgcc"]:
    relationships.append({"spdxElementId": "SPDXRef-sabf", "relationshipType": "STATIC_LINK",
                          "relatedSpdxElement": "SPDXRef-" + ident})
relationships.append({"spdxElementId": "SPDXRef-sabf", "relationshipType": "CONTAINS",
                      "relatedSpdxElement": "SPDXRef-unicode"})
relationships.append({"spdxElementId": "SPDXRef-gcc", "relationshipType": "BUILD_TOOL_OF",
                      "relatedSpdxElement": "SPDXRef-sabf"})

document = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "%s %s" % (name, args.version),
    "documentNamespace": "https://github.com/%s/releases/tag/v%s/%s.spdx.json" % (args.repo, args.version, name),
    "creationInfo": {
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(args.time))),
        "creators": ["Tool: sabf-tools-sbom.py"],
    },
    "packages": packages,
    "relationships": relationships,
}
json.dump(document, sys.stdout, indent=2)
sys.stdout.write("\n")
