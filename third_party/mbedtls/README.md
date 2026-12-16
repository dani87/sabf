# Mbed TLS 3.6.8 (trimmed)

The parts of [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) 3.6.8 that SABF's HTTPS client (`src/http.c`) and
its crypto namespace (`src/crypto.c`) need, unchanged, under the Apache License 2.0 (`LICENSE`; Mbed TLS is also
available as GPL-2.0-or-later).

- `include/sabf_mbedtls_config.h` is SABF's own configuration: a TLS 1.2 and 1.3 client with ECDHE (X25519,
  P-256, P-384), AES-GCM and ChaCha20-Poly1305, and RSA (PKCS#1 v1.5 and PSS) and ECDSA certificates.
  Random numbers come from `getrandom()` through `mbedtls_psa_external_get_random()` in `src/http.c`.
  `MBEDTLS_THREADING_PTHREAD` locks PSA's global key slots, since a program embedding SABF may run scripts
  in several threads (`library/threading.c`).
- `library/` holds only the source files the binary uses under that configuration, and
  `include/` and `library/` only the headers they include, plus `md5.c` and `sha1.c` for `crypto.md5()` and
  `crypto.sha1()`. The configuration leaves MD5 and SHA-1 out, so TLS can't use them; the Makefile builds these two
  files with `MBEDTLS_MD5_C` / `MBEDTLS_SHA1_C` defined for them alone.
- The core build (`make MODULES=core`, no TLS) links only what the crypto namespace uses: the hashes, ChaCha20-Poly1305
  and X25519 (`TLS_CORE` in the Makefile, and the `SABF_CORE` part of the configuration).

The Makefile builds `library/*.c` with SABF's compiler flags minus the warning flags and links the objects
directly. To update: unpack the new release, compile every `library/*.c` with this configuration, keep those whose
object defines a symbol (except `mps_reader.c`, which nothing calls), copy them, `md5.c`, `sha1.c` and the headers
`gcc -MM` lists for them, and run `make test`. Do this on x86_64 and aarch64 alike: `aesni.c` (x86) and `aesce.c`
(Arm) are empty on the other architecture, yet the AES and GCM code calls them on their own one. CI builds both.
