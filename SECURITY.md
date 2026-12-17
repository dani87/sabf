# Security

## Supported versions

Security fixes go into the latest release. Only the latest 1.x release is supported.

## Reporting a vulnerability

Please report it privately through GitHub's private vulnerability reporting
(Security → Report a vulnerability on this repository), not in a public issue. You'll get an answer within
7 days. Fixes are released as soon as they're ready, with a GitHub security advisory that credits the reporter
unless they ask not to be named.

## What sabf promises

[docs/security.md](docs/security.md) explains these promises and gaps, and how to use the sandbox, `--audit` and
commit-confirmed changes.

- **The sandbox is a security boundary.** With `--sandbox` or any `--allow-*` option, a script can only do and
  read what its allow list grants. Anything else raises `NotAllowedError` before it happens, also inside
  `parallel()` workers, templates and imported modules, and the script can't widen its own list. The same holds
  for scripts run through the embedding API with `sabf_restrict()`.
- **Untrusted data can't corrupt memory.** HTTP responses, JSON, templates, regex patterns, files, netlink and
  D-Bus replies and the other data sabf parses are read safely: bad input is an error, never a crash.
- **Root runs are safe from local users.** The runtime directory and the commit-confirmed watcher accept only
  their owner, and sabf doesn't write through links planted in shared directories without saying so.
- **Changes are recorded.** `--audit` writes a JSON line before each change and one with its outcome after it.
  If the first line can't be written, the change isn't made. With `--allow-write=PATHS`, the log can't be inside
  those paths. `--dry-run` makes no changes.

## What it doesn't promise

- The seccomp filter that keeps a sandboxed script without `--allow-run` and `--allow-sys=journal` from starting
  programs is a second layer, not a promise: a kernel or container can refuse it, and sabf then runs without it.
- A command allowed with `--allow-run` can do anything it can do on its own. It's allowed by its path: whoever can
  write along that path (a parent directory) decides which program runs there. With a list of commands, the script
  can't set the loader's variables (`LD_*`, `GCONV_PATH`) for it, other than the values sabf was started with for
  names `--allow-env` allows.
- sabf limits memory (`sabf_set_memory_limit`), but not CPU time, processes, open files or bytes written; use
  cgroups, ulimit or systemd's resource settings for those.
- `--allow-net` doesn't protect against DNS rebinding.
- In a sandbox, files and unix sockets are used exactly as checked: a symlink swapped in afterwards is refused.
  This needs Linux 5.6 or later (`openat2`); unix sockets also need `/proc`. Hard links and bind mounts aren't
  paths: a hard link inside the allow list to a file outside it is that file. Time zone files and the system's CA
  certificates (the distribution's bundle, or `SSL_CERT_FILE` / `SSL_CERT_DIR` as passed in with `--allow-env`) are
  read without `--allow-read`; a CA file the script names itself, with `ca=` or by setting `env["SSL_CERT_FILE"]`,
  needs it.
- Modules (`import`) are the program's own files and need no `--allow-read`. In a sandbox a module can't lead
  outside the directory it was found in (the importing file's, or a `SABF_PATH` entry): a symlink to a file
  elsewhere is refused, so don't put modules where a sandboxed script can write unless you trust what it writes.

## Dependencies

The release binaries are static: they use no library from the host. Built into them:

- **Mbed TLS** (the TLS client of `http`), vendored in `third_party/mbedtls`, always the latest 3.6.x LTS release.
  When Mbed TLS fixes a vulnerability that applies to the parts and configuration sabf uses, a sabf patch release
  follows within 7 days; other Mbed TLS releases come with the next sabf release. A weekly CI job fails when a newer
  3.6.x release is out.
- **musl** (the C library) and **libgcc**, from the Alpine Linux image the release is built in.
- The **Unicode Character Database**, as tables generated from it.

Each release lists them, with versions, in an SPDX SBOM per binary (`sabf-linux-ARCH.spdx.json`).

## Verifying a release

Each release has SHA-256 checksums (`SHA256SUMS`) and GitHub build attestations for the binaries, the SBOMs and the
man page:

```sh
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify sabf-linux-x86_64 --repo dani87/sabf
```

The build is reproducible. Release 1.2.3 for x86_64, say, can be built again from its tag with:

```sh
git clone --branch v1.2.3 https://github.com/dani87/sabf && cd sabf
docker run --rm -v "$PWD":/src -w /src \
  alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf sh -c \
  'apk add --no-cache build-base && make CFLAGS="-Wall -Werror -std=c99 -O2" LDFLAGS="-static -s" VERSION=1.2.3 sabf'
sha256sum sabf
```

The checksum is that of `sabf-linux-x86_64` as long as Alpine still installs the gcc and musl versions the SBOM
lists (`apk list -I gcc musl` in the container); a later package update in Alpine changes the bytes. Use the image
named in the tag's `.github/workflows/release.yml`.
