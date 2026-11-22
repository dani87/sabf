# Mbed TLS 3.6.4 (trimmed)

The parts of [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) 3.6.4 that SABF's HTTPS client (`src/http.c`)
needs, unchanged, under the Apache License 2.0 (`LICENSE`; Mbed TLS is also available as GPL-2.0-or-later).

- `include/sabf_mbedtls_config.h` is SABF's own configuration: a TLS 1.2 and 1.3 client with ECDHE (X25519,
  P-256, P-384), AES-GCM and ChaCha20-Poly1305, and RSA (PKCS#1 v1.5 and PSS) and ECDSA certificates.
  Random numbers come from `getrandom()` through `mbedtls_psa_external_get_random()` in `src/http.c`.
  `MBEDTLS_THREADING_PTHREAD` locks PSA's global key slots, since a program embedding SABF may run scripts
  in several threads (`library/threading.c`).
- `library/` holds only the source files the binary uses under that configuration, and
  `include/` and `library/` only the headers they include.

The Makefile builds `library/*.c` into `build/libmbedtls.a` with SABF's compiler flags minus the warning
flags. To update: unpack the new release, compile every `library/*.c` with this configuration, keep those
whose object defines a symbol (except `mps_reader.c`, which nothing calls), copy them and the headers `gcc -MM` lists for them, and run `make test`.
