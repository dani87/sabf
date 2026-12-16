#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.
#
# Checks that what a release is built from is current. Run weekly by fuzz.yml (and by hand) from the repository's top
# directory:
#
#   python3 -I tools/check_deps.py
#
# Fails (exit 1) when a newer Mbed TLS 3.6.x release than third_party/mbedtls exists (the update policy in
# SECURITY.md: a fix that applies to sabf's configuration means a sabf patch release within 7 days), when Alpine has a
# newer patch release of the branch the workflows build on, or when ci.yml and release.yml pin different Alpine
# images. Only warns (exit 0) when a newer Alpine branch exists. GitHub Actions are kept current by Dependabot.
#
# With GH_TOKEN set (fuzz.yml passes the job's token), the call to GitHub's API is made with it: GitHub takes 60
# calls an hour without one, counted per address, and its hosted runners share addresses.
import json, os, re, sys, urllib.request

failed = False


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "sabf-check-deps"})
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):  # for GitHub's API only, and not sent on to a redirect
        request.add_unredirected_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read().decode("utf-8")


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def version_key(text):
    return tuple(int(part) for part in text.split("."))


def problem(message):
    global failed
    failed = True
    print("::error::" + message)


# Mbed TLS: the newest 3.6.x release on GitHub
ours = re.search(r'#define MBEDTLS_VERSION_STRING\s+"([0-9.]+)"',
                 read("third_party/mbedtls/include/mbedtls/build_info.h")).group(1)
tags = [release["tag_name"] for release in
        json.loads(fetch("https://api.github.com/repos/Mbed-TLS/mbedtls/releases?per_page=100"))
        if not release["draft"] and not release["prerelease"]]
branch = ".".join(ours.split(".")[:2])
newest = max((m.group(1) for m in (re.fullmatch(r"(?:mbedtls-|v)(%s\.[0-9]+)" % re.escape(branch), tag)
                                   for tag in tags) if m), key=version_key, default=ours)
if version_key(newest) > version_key(ours):
    problem("Mbed TLS %s is out; third_party/mbedtls is %s. Check its security advisories against "
            "sabf_mbedtls_config.h and update (third_party/mbedtls/README.md)." % (newest, ours))
else:
    print("Mbed TLS %s is the newest %s.x" % (ours, branch))

# Alpine: the image both workflows pin, against Alpine's own release list
pins = {}
for path in [".github/workflows/ci.yml", ".github/workflows/release.yml"]:
    for match in re.finditer(r"alpine:([0-9.]+)@(sha256:[0-9a-f]{64})", read(path)):
        pins.setdefault(match.group(0), []).append(path)
if len(pins) != 1:
    problem("The workflows should pin one Alpine image, not %s" % (pins or "none"))
if pins:
    pinned = re.match(r"alpine:([0-9.]+)@", sorted(pins)[0]).group(1)
    alpine_branch = ".".join(pinned.split(".")[:2])
    releases = fetch("https://dl-cdn.alpinelinux.org/alpine/v%s/releases/x86_64/latest-releases.yaml" % alpine_branch)
    latest = re.search(r"^\s+version:\s*([0-9.]+)\s*$", releases, re.M).group(1)
    if version_key(latest) > version_key(pinned):
        problem("Alpine %s is out; the workflows build on %s. Pin the new image by its digest in ci.yml and "
                "release.yml." % (latest, pinned))
    else:
        print("Alpine %s is the newest %s.x" % (pinned, alpine_branch))
    stable = fetch("https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml")
    stable_version = re.search(r"^\s+version:\s*([0-9.]+)\s*$", stable, re.M).group(1)
    if version_key(stable_version)[:2] > version_key(alpine_branch):
        print("::warning::Alpine %s is out; the workflows build on %s." % (stable_version, pinned))

sys.exit(1 if failed else 0)
