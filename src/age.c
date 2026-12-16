// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The age format (age-encryption.org/v1, specified at c2sp.org/age) for crypto.encrypt, decrypt, encrypt_file,
// decrypt_file and age_keygen: X25519 recipients, scrypt passphrases and the ASCII armor, so files move both ways
// between SABF and the age tools. X25519 and ChaCha20-Poly1305 are Mbed TLS's; SHA-256 too, with HMAC, HKDF,
// PBKDF2, scrypt and bech32 our own over it.
//
// The work is done by functions that never raise: they report through an AgeErr, so whoever holds the buffers
// (keys, plaintext), the file descriptors and the temporary file of an atomic write lets go of them first and
// raises after. Key material and plaintext in C buffers are wiped before they're freed; nothing partial is returned
// or left in place when a file turns out to be changed or cut short.

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mbedtls/chachapoly.h"
#include "mbedtls/ecp.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "lang.h"

#define CHUNK         65536             // plaintext bytes in each payload chunk but the last
#define TAG           16                // Poly1305
#define CCHUNK        (CHUNK + TAG)
#define FILE_KEY      16
#define HEADER_MAX    (2 << 20)         // age's limits on what a header may hold
#define STANZAS_MAX   1024
#define SCRYPT_LOGN   18                // the work factor encrypt uses: 2^18, 256 MiB, as age's
#define SCRYPT_MAX    22                // the most decrypt accepts: 2^22, 4 GiB, as age's
#define COLUMNS       64                // base64 characters in a full line, in a stanza body and in the armor
#define LINE_BYTES    48                // what they hold
#define WHITESPACE    1024              // the most whitespace the armor may have before or after it

static const char INTRO[] = "age-encryption.org/v1\n";
static const char BEGIN[] = "-----BEGIN AGE ENCRYPTED FILE-----";
static const char END[] = "-----END AGE ENCRYPTED FILE-----";
static const char X25519_LABEL[] = "age-encryption.org/v1/X25519";
static const char SCRYPT_LABEL[] = "age-encryption.org/v1/scrypt";

// ---- errors ----

enum { AGE_OK, AGE_VALUE, AGE_OS, AGE_MEMORY, AGE_DEADLINE };

typedef struct {
    int         kind;
    int         err;        // AGE_OS: the errno
    const char *what;       // AGE_OS: what failed (a path, which outlives the error, or a name)
    char        msg[200];   // AGE_VALUE: the message
} AgeErr;

static int SABF_PRINTF(2, 3) fail(AgeErr *e, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e->msg, sizeof(e->msg), fmt, ap);
    va_end(ap);
    e->kind = AGE_VALUE;
    return -1;
}

static int fail_os(AgeErr *e, int err, const char *what) {
    e->kind = AGE_OS;
    e->err = err;
    e->what = what;
    return -1;
}

static int fail_memory(AgeErr *e) {
    e->kind = AGE_MEMORY;
    e->msg[0] = 0;
    return -1;
}

// Out of memory because what's needed doesn't fit in the memory limit, with a message that says what it was for
static int SABF_PRINTF(2, 3) fail_limit(AgeErr *e, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e->msg, sizeof(e->msg), fmt, ap);
    va_end(ap);
    e->kind = AGE_MEMORY;
    return -1;
}

static void SABF_NORETURN age_raise(SabfState *S, const char *fname, const AgeErr *e, int line) {
    if (e->kind == AGE_OS) os_error(S, line, e->err, "%s", e->what);
    if (e->kind == AGE_MEMORY && e->msg[0]) sabf_raise(S, ERR_MEMORY, line, "Out of memory: %s(): %s", fname, e->msg);
    if (e->kind == AGE_MEMORY) sabf_raise(S, ERR_MEMORY, line, "Out of memory: %s", fname);
    if (e->kind == AGE_DEADLINE) deadline_stop(S, line);
    sabf_raise(S, ERR_VALUE, line, "%s() %s", fname, e->msg);
}

static void *alloc(size_t n, AgeErr *e) {
    void *p = malloc(n ? n : 1);
    if (!p) fail_memory(e);
    return p;
}

static void wipe_free(void *p, size_t n) {
    if (!p) return;
    mbedtls_platform_zeroize(p, n);
    free(p);
}

static bool same(const uint8_t *a, const uint8_t *b, size_t n) {  // in constant time
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static int random_fill(uint8_t *out, size_t n, AgeErr *e) {
    int err = crypto_random(out, n);
    return err ? fail_os(e, err, "getrandom") : 0;
}

// ---- HMAC-SHA-256, HKDF, PBKDF2, scrypt ----

typedef struct {
    mbedtls_sha256_context in, out;
} Hmac;

static void hmac_start(Hmac *h, const uint8_t *key, size_t klen) {
    uint8_t k[64] = {0}, pad[64];
    if (klen > 64) (void)mbedtls_sha256(key, klen, k, 0);
    else if (klen) memcpy(k, key, klen);
    mbedtls_sha256_init(&h->in);
    mbedtls_sha256_init(&h->out);
    (void)mbedtls_sha256_starts(&h->in, 0);
    (void)mbedtls_sha256_starts(&h->out, 0);
    for (int i = 0; i < 64; ++i) pad[i] = k[i] ^ 0x36;
    (void)mbedtls_sha256_update(&h->in, pad, 64);
    for (int i = 0; i < 64; ++i) pad[i] = k[i] ^ 0x5c;
    (void)mbedtls_sha256_update(&h->out, pad, 64);
    mbedtls_platform_zeroize(k, sizeof(k));
    mbedtls_platform_zeroize(pad, sizeof(pad));
}

static void hmac_update(Hmac *h, const void *data, size_t len) {
    (void)mbedtls_sha256_update(&h->in, data, len);
}

static void hmac_finish(Hmac *h, uint8_t out[32]) {
    uint8_t inner[32];
    (void)mbedtls_sha256_finish(&h->in, inner);
    (void)mbedtls_sha256_update(&h->out, inner, 32);
    (void)mbedtls_sha256_finish(&h->out, out);
    mbedtls_sha256_free(&h->in);
    mbedtls_sha256_free(&h->out);
    mbedtls_platform_zeroize(inner, sizeof(inner));
}

// HKDF-SHA-256 (RFC 5869) with 32 bytes out, all age takes
static void hkdf(const uint8_t *ikm, size_t ilen, const uint8_t *salt, size_t slen, const char *info,
                 uint8_t out[32]) {
    uint8_t prk[32];
    Hmac h;
    hmac_start(&h, salt, slen);
    hmac_update(&h, ikm, ilen);
    hmac_finish(&h, prk);
    hmac_start(&h, prk, 32);
    hmac_update(&h, info, strlen(info));
    hmac_update(&h, "\x01", 1);
    hmac_finish(&h, out);
    mbedtls_platform_zeroize(prk, sizeof(prk));
}

// PBKDF2-HMAC-SHA-256 with one iteration, as scrypt uses it
static void pbkdf2_1(const uint8_t *pw, size_t plen, const uint8_t *salt, size_t slen, uint8_t *out, size_t olen) {
    Hmac base, h;
    hmac_start(&base, pw, plen);
    for (uint32_t i = 1; olen > 0; ++i) {
        uint8_t ctr[4] = {(uint8_t)(i >> 24), (uint8_t)(i >> 16), (uint8_t)(i >> 8), (uint8_t)i}, block[32];
        h = base;
        hmac_update(&h, salt, slen);
        hmac_update(&h, ctr, 4);
        hmac_finish(&h, block);
        size_t n = olen < 32 ? olen : 32;
        memcpy(out, block, n);
        mbedtls_platform_zeroize(block, sizeof(block));
        out += n;
        olen -= n;
    }
    mbedtls_sha256_free(&base.in);
    mbedtls_sha256_free(&base.out);
}

#define ROTL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))

static void salsa20_8(uint32_t b[16]) {
    uint32_t x[16];
    memcpy(x, b, sizeof(x));
    for (int i = 0; i < 8; i += 2) {
        x[4] ^= ROTL(x[0] + x[12], 7), x[8] ^= ROTL(x[4] + x[0], 9);
        x[12] ^= ROTL(x[8] + x[4], 13), x[0] ^= ROTL(x[12] + x[8], 18);
        x[9] ^= ROTL(x[5] + x[1], 7), x[13] ^= ROTL(x[9] + x[5], 9);
        x[1] ^= ROTL(x[13] + x[9], 13), x[5] ^= ROTL(x[1] + x[13], 18);
        x[14] ^= ROTL(x[10] + x[6], 7), x[2] ^= ROTL(x[14] + x[10], 9);
        x[6] ^= ROTL(x[2] + x[14], 13), x[10] ^= ROTL(x[6] + x[2], 18);
        x[3] ^= ROTL(x[15] + x[11], 7), x[7] ^= ROTL(x[3] + x[15], 9);
        x[11] ^= ROTL(x[7] + x[3], 13), x[15] ^= ROTL(x[11] + x[7], 18);
        x[1] ^= ROTL(x[0] + x[3], 7), x[2] ^= ROTL(x[1] + x[0], 9);
        x[3] ^= ROTL(x[2] + x[1], 13), x[0] ^= ROTL(x[3] + x[2], 18);
        x[6] ^= ROTL(x[5] + x[4], 7), x[7] ^= ROTL(x[6] + x[5], 9);
        x[4] ^= ROTL(x[7] + x[6], 13), x[5] ^= ROTL(x[4] + x[7], 18);
        x[11] ^= ROTL(x[10] + x[9], 7), x[8] ^= ROTL(x[11] + x[10], 9);
        x[9] ^= ROTL(x[8] + x[11], 13), x[10] ^= ROTL(x[9] + x[8], 18);
        x[12] ^= ROTL(x[15] + x[14], 7), x[13] ^= ROTL(x[12] + x[15], 9);
        x[14] ^= ROTL(x[13] + x[12], 13), x[15] ^= ROTL(x[14] + x[13], 18);
    }
    for (int i = 0; i < 16; ++i) b[i] += x[i];
}

// scrypt's BlockMix with r = 8: in and out are 2r 64-byte blocks, as 32-bit words
#define SCRYPT_R      8
#define SCRYPT_WORDS  (32 * SCRYPT_R)

static void block_mix(const uint32_t *in, uint32_t *out) {
    uint32_t x[16];
    memcpy(x, in + (2 * SCRYPT_R - 1) * 16, 64);
    for (int i = 0; i < 2 * SCRYPT_R; ++i) {
        for (int k = 0; k < 16; ++k) x[k] ^= in[i * 16 + k];
        salsa20_8(x);
        memcpy(out + ((i & 1) * SCRYPT_R + i / 2) * 16, x, 64);
    }
}

// scrypt (RFC 7914) with r = 8, p = 1 and 32 bytes out, as age uses it. Needs 2^logn KiB.
static int scrypt(SabfState *S, const uint8_t *pw, size_t plen, const uint8_t *salt, size_t slen, int logn,
                  uint8_t out[32], AgeErr *e) {
    uint64_t n = (uint64_t)1 << logn;
    if (n > SIZE_MAX / (SCRYPT_WORDS * 4)) return fail_memory(e);
    size_t vsize = (size_t)n * SCRYPT_WORDS * 4;
    if (!memory_try_charge(S, vsize))  // the table counts against the memory limit
        return fail_limit(e, "the passphrase's scrypt needs %zu MiB, more than the %zu byte memory limit leaves",
                          vsize >> 20, S->memory_limit);
    uint32_t *v = malloc(vsize);
    if (!v) {
        memory_release(S, vsize);
        return fail_memory(e);
    }
    uint8_t b[SCRYPT_WORDS * 4];
    uint32_t x[SCRYPT_WORDS], y[SCRYPT_WORDS];
    pbkdf2_1(pw, plen, salt, slen, b, sizeof(b));
    for (int k = 0; k < SCRYPT_WORDS; ++k)
        x[k] = (uint32_t)b[4 * k] | (uint32_t)b[4 * k + 1] << 8 | (uint32_t)b[4 * k + 2] << 16 |
               (uint32_t)b[4 * k + 3] << 24;
    int ret = 0;
    for (uint64_t i = 0; i < n && !ret; i += 2) {
        memcpy(v + i * SCRYPT_WORDS, x, sizeof(x));
        block_mix(x, y);
        memcpy(v + (i + 1) * SCRYPT_WORDS, y, sizeof(y));
        block_mix(y, x);
        if ((i & 1023) == 0 && past_deadline(S)) ret = -1;
    }
    for (uint64_t i = 0; i < n && !ret; i += 2) {
        uint64_t j = x[(2 * SCRYPT_R - 1) * 16] & (n - 1);
        for (int k = 0; k < SCRYPT_WORDS; ++k) x[k] ^= v[j * SCRYPT_WORDS + k];
        block_mix(x, y);
        j = y[(2 * SCRYPT_R - 1) * 16] & (n - 1);
        for (int k = 0; k < SCRYPT_WORDS; ++k) y[k] ^= v[j * SCRYPT_WORDS + k];
        block_mix(y, x);
        if ((i & 1023) == 0 && past_deadline(S)) ret = -1;
    }
    if (!ret) {
        for (int k = 0; k < SCRYPT_WORDS; ++k) {
            b[4 * k] = (uint8_t)x[k], b[4 * k + 1] = (uint8_t)(x[k] >> 8);
            b[4 * k + 2] = (uint8_t)(x[k] >> 16), b[4 * k + 3] = (uint8_t)(x[k] >> 24);
        }
        pbkdf2_1(pw, plen, b, sizeof(b), out, 32);
    }
    wipe_free(v, vsize);
    memory_release(S, vsize);
    mbedtls_platform_zeroize(b, sizeof(b));
    mbedtls_platform_zeroize(x, sizeof(x));
    mbedtls_platform_zeroize(y, sizeof(y));
    if (ret) e->kind = AGE_DEADLINE;
    return ret;
}

// ---- X25519 and ChaCha20-Poly1305 ----

static int ecp_random(void *ctx, unsigned char *out, size_t n) {
    int err = crypto_random(out, n);
    if (err) *(int *)ctx = err;
    return err ? -1 : 0;
}

// out = X25519(scalar, point) (RFC 7748; point NULL: the base point). Fails for a point that gives no shared
// secret (Mbed TLS refuses the low-order ones; all zeros out is refused here too).
static int x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t *point, AgeErr *e) {
    uint8_t s[32];
    memcpy(s, scalar, 32);
    s[0] &= 248, s[31] &= 127, s[31] |= 64;
    mbedtls_ecp_group grp;
    mbedtls_ecp_point p, r;
    mbedtls_mpi d;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&p);
    mbedtls_ecp_point_init(&r);
    mbedtls_mpi_init(&d);
    int rng_err = 0;
    size_t olen = 0;
    int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    if (!ret) ret = mbedtls_mpi_read_binary_le(&d, s, 32);
    if (!ret) ret = point ? mbedtls_ecp_point_read_binary(&grp, &p, point, 32) : mbedtls_ecp_copy(&p, &grp.G);
    if (!ret) ret = mbedtls_ecp_mul(&grp, &r, &d, &p, ecp_random, &rng_err);
    if (!ret) ret = mbedtls_ecp_point_write_binary(&grp, &r, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, out, 32);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&p);
    mbedtls_ecp_point_free(&r);
    mbedtls_ecp_group_free(&grp);
    mbedtls_platform_zeroize(s, sizeof(s));
    if (rng_err) return fail_os(e, rng_err, "getrandom");
    if (ret == MBEDTLS_ERR_MPI_ALLOC_FAILED) return fail_memory(e);
    uint8_t zero[32] = {0};
    if (ret || olen != 32 || same(out, zero, 32)) {
        mbedtls_platform_zeroize(out, 32);
        return fail(e, "the X25519 share is a low-order point");
    }
    return 0;
}

static const uint8_t ZERO_NONCE[12];

static void seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *in, size_t len, uint8_t *out) {
    mbedtls_chachapoly_context c;
    mbedtls_chachapoly_init(&c);
    (void)mbedtls_chachapoly_setkey(&c, key);
    (void)mbedtls_chachapoly_encrypt_and_tag(&c, len, nonce, NULL, 0, in, out, out + len);
    mbedtls_chachapoly_free(&c);
}

// Decrypts len bytes of in (the tag after them) into out; false if the tag doesn't match
static bool open_sealed(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *in, size_t len,
                        uint8_t *out) {
    mbedtls_chachapoly_context c;
    mbedtls_chachapoly_init(&c);
    (void)mbedtls_chachapoly_setkey(&c, key);
    int ret = mbedtls_chachapoly_auth_decrypt(&c, len, nonce, NULL, 0, in + len, in, out);
    mbedtls_chachapoly_free(&c);
    if (ret) mbedtls_platform_zeroize(out, len);
    return ret == 0;
}

// ---- base64 and bech32 ----

static int b64_value(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

// Canonical standard base64 without padding (RFC 4648 3.5) into out; the length, or -1 if it isn't that
static long b64_decode(const char *in, size_t len, uint8_t *out) {
    if (len % 4 == 1) return -1;
    size_t o = 0;
    uint32_t acc = 0;
    int bits = 0;
    for (size_t i = 0; i < len; ++i) {
        int v = b64_value((uint8_t)in[i]);
        if (v < 0) return -1;
        acc = acc << 6 | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (uint8_t)(acc >> bits);
        }
        acc &= (1u << bits) - 1;
    }
    if (acc != 0) return -1;  // the bits left over must be zero
    return (long)o;
}

// The same with = padding, as in the armor
static long b64_decode_padded(const char *in, size_t len, uint8_t *out) {
    if (len % 4 != 0) return -1;
    size_t pad = len >= 1 && in[len - 1] == '=' ? (len >= 2 && in[len - 2] == '=' ? 2 : 1) : 0;
    long n = b64_decode(in, len - pad, out);
    if (n < 0 || (pad && (len - pad) % 4 != 4 - pad)) return -1;
    return n;
}

static const char B32[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static uint32_t polymod_step(uint32_t chk, uint8_t v) {
    static const uint32_t gen[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    uint8_t top = (uint8_t)(chk >> 25);
    chk = (chk & 0x1ffffff) << 5 ^ v;
    for (int i = 0; i < 5; ++i)
        if ((top >> i) & 1) chk ^= gen[i];
    return chk;
}

static uint32_t hrp_polymod(const char *hrp, size_t len) {  // hrp in lower case
    uint32_t chk = 1;
    for (size_t i = 0; i < len; ++i) chk = polymod_step(chk, (uint8_t)hrp[i] >> 5);
    chk = polymod_step(chk, 0);
    for (size_t i = 0; i < len; ++i) chk = polymod_step(chk, (uint8_t)hrp[i] & 31);
    return chk;
}

static uint8_t lower(uint8_t c) {
    return c >= 'A' && c <= 'Z' ? (uint8_t)(c + 32) : c;
}

// Bech32 (BIP 173, no length limit) of 32 bytes, in upper case if hrp is; out needs strlen(hrp) + 59 + 1
static void bech32_encode(const char *hrp, const uint8_t data[32], char *out) {
    size_t hlen = strlen(hrp), o = 0;
    bool upper = hrp[0] >= 'A' && hrp[0] <= 'Z';
    char lhrp[32] = {0};  // the hrps: "age", "AGE-SECRET-KEY-"
    for (size_t i = 0; i < hlen && i < sizeof(lhrp); ++i) lhrp[i] = (char)lower((uint8_t)hrp[i]);
    uint32_t chk = hrp_polymod(lhrp, hlen);
    memcpy(out, lhrp, hlen);
    o = hlen;
    out[o++] = '1';
    uint8_t vals[52 + 6];
    int nv = 0, bits = 0;
    uint32_t acc = 0;
    for (int i = 0; i < 32; ++i) {
        acc = acc << 8 | data[i];
        bits += 8;
        while (bits >= 5) bits -= 5, vals[nv++] = (acc >> bits) & 31;
    }
    if (bits) vals[nv++] = (acc << (5 - bits)) & 31;
    for (int i = 0; i < nv; ++i) chk = polymod_step(chk, vals[i]);
    for (int i = 0; i < 6; ++i) chk = polymod_step(chk, 0);
    chk ^= 1;
    for (int i = 0; i < 6; ++i) vals[nv++] = (chk >> (5 * (5 - i))) & 31;
    for (int i = 0; i < nv; ++i) out[o++] = B32[vals[i]];
    out[o] = 0;
    if (upper)
        for (size_t i = 0; i < o; ++i)
            if (out[i] >= 'a' && out[i] <= 'z') out[i] = (char)(out[i] - 32);
}

// Decodes a bech32 string whose human-readable part is exactly hrp (case and all) and whose data is 32 bytes.
// 0, or -1 with why in e.
static int bech32_decode32(const char *s, size_t len, const char *hrp, uint8_t out[32], const char *what,
                           AgeErr *e) {
    bool has_upper = false, has_lower = false;
    size_t sep = 0;
    for (size_t i = 0; i < len; ++i) {
        if (s[i] >= 'a' && s[i] <= 'z') has_lower = true;
        if (s[i] >= 'A' && s[i] <= 'Z') has_upper = true;
        if (s[i] == '1') sep = i;
    }
    if (has_upper && has_lower) return fail(e, "%s mixes upper and lower case", what);
    size_t hlen = strlen(hrp);
    if (sep != hlen || memcmp(s, hrp, hlen) != 0) return fail(e, "%s doesn't start with %s1", what, hrp);
    if (len < sep + 7) return fail(e, "%s is too short", what);
    char lhrp[32] = {0};  // the hrps: "age", "AGE-SECRET-KEY-"
    for (size_t i = 0; i < hlen && i < sizeof(lhrp); ++i) lhrp[i] = (char)lower((uint8_t)hrp[i]);
    uint32_t chk = hrp_polymod(lhrp, hlen), acc = 0;
    int bits = 0;
    size_t n = 0;
    for (size_t i = sep + 1; i < len; ++i) {
        const char *at = s[i] ? strchr(B32, lower((uint8_t)s[i])) : NULL;
        if (!at) return fail(e, "%s has a character bech32 doesn't use", what);
        uint8_t v = (uint8_t)(at - B32);
        chk = polymod_step(chk, v);
        if (i >= len - 6) continue;
        acc = (acc << 5 | v) & 0xfff;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (n == 32) return fail(e, "%s is too long", what);
            out[n++] = (uint8_t)(acc >> bits);
        }
    }
    if (chk != 1) return fail(e, "%s has a bad checksum (a typo?)", what);
    if (bits >= 5 || (acc & ((1u << bits) - 1)) != 0 || n != 32) return fail(e, "%s isn't 32 bytes", what);
    return 0;
}

// ---- output: a growing buffer or an atomic file, optionally armored ----

typedef struct {
    FsAtomic *file;          // NULL: the buffer
    uint8_t  *mem;           // malloc'd; wiped when it moves and when it's freed
    size_t    len, cap;
    bool      armor;
    uint8_t   carry[LINE_BYTES];
    size_t    ncarry;
} Sink;

static int sink_raw(Sink *k, const void *data, size_t n, AgeErr *e) {
    if (n == 0) return 0;  // an empty payload: k->mem may still be NULL, and NULL + 0 is undefined
    if (k->file) {
        int err = fs_atomic_write(k->file, data, n);
        return err ? fail_os(e, err, k->file->target) : 0;
    }
    if (n > k->cap - k->len) {
        size_t cap = k->cap ? k->cap : 256;
        while (cap - k->len < n) {
            if (cap > SIZE_MAX / 2) return fail_memory(e);
            cap *= 2;
        }
        uint8_t *mem = malloc(cap);
        if (!mem) return fail_memory(e);
        if (k->len) memcpy(mem, k->mem, k->len);
        wipe_free(k->mem, k->cap);
        k->mem = mem;
        k->cap = cap;
    }
    memcpy(k->mem + k->len, data, n);
    k->len += n;
    return 0;
}

static int armor_line(Sink *k, const uint8_t *data, size_t n, AgeErr *e) {
    char line[COLUMNS + 1];
    size_t len = base64_encode(data, n, line, false, true);
    line[len++] = '\n';
    return sink_raw(k, line, len, e);
}

static int sink_write(Sink *k, const void *data, size_t n, AgeErr *e) {
    if (!k->armor) return sink_raw(k, data, n, e);
    const uint8_t *p = data;
    while (n > 0) {
        size_t take = LINE_BYTES - k->ncarry < n ? LINE_BYTES - k->ncarry : n;
        memcpy(k->carry + k->ncarry, p, take);
        k->ncarry += take, p += take, n -= take;
        if (k->ncarry == LINE_BYTES) {
            if (armor_line(k, k->carry, LINE_BYTES, e)) return -1;
            k->ncarry = 0;
        }
    }
    return 0;
}

static int sink_start(Sink *k, AgeErr *e) {
    if (!k->armor) return 0;
    char begin[sizeof(BEGIN)];
    memcpy(begin, BEGIN, sizeof(BEGIN) - 1);
    begin[sizeof(BEGIN) - 1] = '\n';
    return sink_raw(k, begin, sizeof(begin), e);
}

static int sink_end(Sink *k, AgeErr *e) {
    if (!k->armor) return 0;
    if (k->ncarry && armor_line(k, k->carry, k->ncarry, e)) return -1;
    char end[sizeof(END)];
    memcpy(end, END, sizeof(END) - 1);
    end[sizeof(END) - 1] = '\n';
    return sink_raw(k, end, sizeof(end), e);
}

// ---- input: a buffer, then a file ----

typedef struct {
    const uint8_t *mem;   // read first
    size_t         len, pos;
    int            fd;    // then this, unless -1
    const char    *path;  // what errors name
} Src;

// Reads n bytes, fewer only at the end; the count, or -1
static long src_read(Src *s, uint8_t *out, size_t n, AgeErr *e) {
    size_t got = 0;
    if (s->pos < s->len) {
        got = s->len - s->pos < n ? s->len - s->pos : n;
        memcpy(out, s->mem + s->pos, got);
        s->pos += got;
    }
    while (got < n && s->fd >= 0) {
        ssize_t r = read(s->fd, out + got, n - got);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return fail_os(e, errno, s->path);
        if (r == 0) break;
        got += (size_t)r;
    }
    return (long)got;
}

// ---- the header ----

typedef struct {
    const char *arg[3];   // the type and the first two arguments
    size_t      alen[3];
    int         nargs;    // all of them, the type included
    size_t      body_at, body_len;  // in Header.bodies
} Stanza;

typedef struct {
    Stanza  *st;
    int      n;
    uint8_t *bodies;
    size_t   bodies_cap;
    uint8_t  mac[32];
    size_t   mac_at;      // the MAC covers the header up to here: through "---"
    size_t   len;         // the whole header, the MAC line's LF included
} Header;

static void header_free(Header *h) {
    free(h->st);
    free(h->bodies);
    h->st = NULL;
    h->bodies = NULL;
}

static bool vchar_run(const char *s, size_t len) {  // 1*VCHAR
    if (len == 0) return false;
    for (size_t i = 0; i < len; ++i)
        if ((uint8_t)s[i] < 33 || (uint8_t)s[i] > 126) return false;
    return true;
}

static bool is(const Stanza *s, int i, const char *text) {
    return s->alen[i] == strlen(text) && memcmp(s->arg[i], text, s->alen[i]) == 0;
}

// Reads the header at the start of buf. Every check age makes is made here, for any recipient type: a header this
// accepts is one age would.
static int header_parse(const uint8_t *buf, size_t len, Header *h, AgeErr *e) {
    memset(h, 0, sizeof(*h));
    const char *b = (const char *)buf;
    size_t limit = len < HEADER_MAX ? len : HEADER_MAX;
    if (len == 0) return fail(e, "the data is empty: no age header");
    const char *nl = memchr(b, '\n', limit);
    size_t first = nl ? (size_t)(nl - b) + 1 : limit;
    if (first != sizeof(INTRO) - 1 || memcmp(b, INTRO, first) != 0) {
        if (first == sizeof(INTRO) && memcmp(b, INTRO, sizeof(INTRO) - 2) == 0 && b[first - 2] == '\r')
            return fail(e, "the age header has CRLF line ends; age's are LF only");
        if (first >= 19 && memcmp(b, "age-encryption.org/", 19) == 0 && nl)
            return fail(e, "the age format version isn't one it reads (v1)");
        if (first >= 15 && memcmp(b, "AGE-SECRET-KEY-", 15) == 0)
            return fail(e, "the data is an age identity (a secret key), not an encrypted file");
        if (len < sizeof(INTRO) - 1 && memcmp(b, INTRO, len) == 0) return fail(e, "the age header is cut short");
        size_t i = 0;
        while (i < limit && i < WHITESPACE && strchr(" \t\n\r\v\f", b[i]) && b[i]) ++i;
        if (limit - i >= 5 && memcmp(b + i, "-----", 5) == 0)
            return fail(e, "the data isn't an age file: it's PEM, but not %s", BEGIN);
        return fail(e, "the data isn't an age file (no age-encryption.org/v1 line)");
    }
    h->bodies_cap = limit;  // the bodies decode to less than their base64
    h->bodies = malloc(limit);
    h->st = malloc(STANZAS_MAX * sizeof(Stanza));
    if (!h->bodies || !h->st) {
        header_free(h);
        return fail_memory(e);
    }
    size_t p = first, used = 0;
    for (;;) {
        if (limit - p < 3) goto short_header;
        if (memcmp(b + p, "---", 3) == 0) {
            nl = memchr(b + p, '\n', limit - p);
            if (!nl) goto short_header;
            size_t end = (size_t)(nl - b);
            // "--- " and 43 characters of base64: one argument, nothing around it
            const char *mac = b + p + 4;
            size_t mlen = end - p >= 4 ? end - p - 4 : 0;
            if (end - p < 4 || b[p + 3] != ' ' || !vchar_run(mac, mlen) || memchr(mac, ' ', mlen) ||
                mlen != 43 || b64_decode(mac, mlen, h->mac) != 32) {
                header_free(h);
                return fail(e, "the age header's MAC line is malformed");
            }
            h->mac_at = p + 3;
            h->len = end + 1;
            break;
        }
        if (h->n == STANZAS_MAX) {
            header_free(h);
            return fail(e, "the age header has more than %d recipient stanzas", STANZAS_MAX);
        }
        Stanza *s = &h->st[h->n];
        memset(s, 0, sizeof(*s));
        nl = memchr(b + p, '\n', limit - p);
        if (!nl) goto short_header;
        size_t end = (size_t)(nl - b);
        if (end - p < 3 || b[p] != '-' || b[p + 1] != '>' || b[p + 2] != ' ') {
            header_free(h);
            return fail(e, "the age header has a malformed line where a stanza should start");
        }
        for (size_t a = p + 3;;) {  // the arguments, split at single spaces
            const char *sp = memchr(b + a, ' ', end - a);
            size_t stop = sp ? (size_t)(sp - b) : end;
            if (!vchar_run(b + a, stop - a)) {
                header_free(h);
                return fail(e, "the age header has a stanza with a malformed argument");
            }
            if (s->nargs < 3) s->arg[s->nargs] = b + a, s->alen[s->nargs] = stop - a;
            ++s->nargs;
            if (!sp) break;
            a = stop + 1;
        }
        p = end + 1;
        s->body_at = used;
        for (;;) {  // the body: lines of 64 characters, then a shorter one (maybe empty)
            nl = memchr(b + p, '\n', limit - p);
            if (!nl) goto short_header;
            size_t llen = (size_t)(nl - b) - p;
            long n = llen <= COLUMNS ? b64_decode(b + p, llen, h->bodies + used) : -1;
            if (n < 0) {
                header_free(h);
                return fail(e, "the age header has a malformed stanza body line");
            }
            used += (size_t)n;
            p += llen + 1;
            if (n < LINE_BYTES) break;
        }
        s->body_len = used - s->body_at;
        ++h->n;
    }
    if (h->n == 0) {
        header_free(h);
        return fail(e, "the age header has no recipient stanzas");
    }
    for (int i = 0; i < h->n; ++i)
        if (is(&h->st[i], 0, "scrypt") && h->n != 1) {
            header_free(h);
            return fail(e, "the age header has a passphrase stanza next to others (age refuses that)");
        }
    return 0;
short_header:
    header_free(h);
    if (len >= HEADER_MAX) return fail(e, "the age header is over 2 MiB");
    return fail(e, "the age header is cut short");
}

// The MAC of the header's text up to "---"
static void header_mac(const uint8_t file_key[FILE_KEY], const uint8_t *text, size_t len, uint8_t mac[32]) {
    uint8_t key[32];
    hkdf(file_key, FILE_KEY, NULL, 0, "header", key);
    Hmac h;
    hmac_start(&h, key, 32);
    hmac_update(&h, text, len);
    hmac_finish(&h, mac);
    mbedtls_platform_zeroize(key, sizeof(key));
}

// ---- keys ----

typedef struct {
    uint8_t secret[32], public[32];
} Identity;

#define IDENTITY_HRP  "AGE-SECRET-KEY-"
#define RECIPIENT_HRP "age"

static int identity_parse(const char *s, size_t len, Identity *id, AgeErr *e) {
    if (len >= 18 && memcmp(s, "AGE-SECRET-KEY-PQ-", 18) == 0)
        return fail(e, "identity is a post-quantum one (AGE-SECRET-KEY-PQ-1...), which it can't use yet");
    if (len >= 11 && memcmp(s, "AGE-PLUGIN-", 11) == 0)
        return fail(e, "identity is an age plugin's (AGE-PLUGIN-...), which it can't use");
    if (bech32_decode32(s, len, IDENTITY_HRP, id->secret, "identity", e)) return -1;
    return x25519(id->public, id->secret, NULL, e);
}

static int recipient_parse(const char *s, size_t len, uint8_t out[32], AgeErr *e) {
    if (len >= 7 && memcmp(s, "age1pq1", 7) == 0)
        return fail(e, "recipient is a post-quantum one (age1pq1...), which it can't encrypt to yet");
    if (len >= 4 && memcmp(s, "ssh-", 4) == 0)
        return fail(e, "recipient is an SSH key, which it can't encrypt to; use an age1... key");
    if (len >= 4 && memcmp(s, "age1", 4) == 0 && len > 4 && memchr(s + 4, '1', len - 4))
        return fail(e, "recipient is a plugin or hardware key (age1...1...), which it can't encrypt to");
    return bech32_decode32(s, len, RECIPIENT_HRP, out, "recipient", e);
}

// identities=: a string or a list of them, each an identity or an identities file's text (one per line; blank
// lines and lines starting with # skipped, as age -i reads it). Raises; ids is malloc'd, wiped by the caller.
static Identity *identities_arg(SabfState *S, const char *fname, Value v, int *count, int line) {
    int nvals = 1;
    Value *vals = &v;
    if (v.type == VAL_LIST) nvals = AS_LIST(v)->count, vals = AS_LIST(v)->items;
    else if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s() identities must be a string or a list of strings, not %s", fname,
                   value_type_to_string(v.type));
    size_t lines = 0;
    for (int i = 0; i < nvals; ++i) {
        if (vals[i].type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "%s() identities must be strings, not %s", fname,
                       value_type_to_string(vals[i].type));
        ObjString *t = AS_STRING(vals[i]);
        for (size_t k = 0; k < t->len; ++k) lines += t->chars[k] == '\n';
        ++lines;
    }
    if (lines > 100000) sabf_raise(S, ERR_VALUE, line, "%s() identities has over 100000 lines", fname);
    Identity *ids = malloc((lines ? lines : 1) * sizeof(Identity));
    if (!ids) sabf_raise(S, ERR_MEMORY, line, "Out of memory: %s", fname);
    size_t size = (lines ? lines : 1) * sizeof(Identity);
    int n = 0;
    AgeErr e = {0};
    for (int i = 0; i < nvals; ++i) {
        ObjString *t = AS_STRING(vals[i]);
        const char *p = t->chars, *end = p + t->len;
        for (int lineno = 1; p <= end; ++lineno) {
            const char *nl = memchr(p, '\n', (size_t)(end - p));
            const char *stop = nl ? nl : end;
            size_t len = (size_t)(stop - p);
            if (len && p[len - 1] == '\r') --len;
            if (len && p[0] != '#' && identity_parse(p, len, &ids[n++], &e)) {
                wipe_free(ids, size);
                if (e.kind != AGE_VALUE) age_raise(S, fname, &e, line);
                if (lines > 1)
                    sabf_raise(S, ERR_VALUE, line, "%s() %s (identities line %d)", fname, e.msg, lineno);
                sabf_raise(S, ERR_VALUE, line, "%s() %s", fname, e.msg);
            }
            if (past_deadline(S)) {  // each identity costs an X25519 for its public key
                wipe_free(ids, size);
                deadline_stop(S, line);
            }
            if (!nl) break;
            p = nl + 1;
        }
    }
    if (n == 0) {
        wipe_free(ids, size);
        sabf_raise(S, ERR_VALUE, line, "%s() identities holds no identity (AGE-SECRET-KEY-1...)", fname);
    }
    *count = n;
    return ids;
}

// recipients=: a string or a list of them. Raises; out is malloc'd.
static uint8_t (*recipients_arg(SabfState *S, const char *fname, Value v, int *count, int line))[32] {
    int nvals = 1;
    Value *vals = &v;
    if (v.type == VAL_LIST) nvals = AS_LIST(v)->count, vals = AS_LIST(v)->items;
    else if (v.type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s() recipients must be a string or a list of strings, not %s", fname,
                   value_type_to_string(v.type));
    if (nvals <= 0) sabf_raise(S, ERR_VALUE, line, "%s() recipients is an empty list", fname);
    if (nvals > STANZAS_MAX) sabf_raise(S, ERR_VALUE, line, "%s() takes at most %d recipients", fname, STANZAS_MAX);
    for (int i = 0; i < nvals; ++i)
        if (vals[i].type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "%s() recipients must be strings, not %s", fname,
                       value_type_to_string(vals[i].type));
    uint8_t (*out)[32] = malloc((size_t)nvals * 32);
    if (!out) sabf_raise(S, ERR_MEMORY, line, "Out of memory: %s", fname);
    AgeErr e = {0};
    for (int i = 0; i < nvals; ++i) {
        ObjString *t = AS_STRING(vals[i]);
        if (recipient_parse(t->chars, t->len, out[i], &e)) {
            free(out);
            if (nvals > 1) sabf_raise(S, ERR_VALUE, line, "%s() %s (recipients[%d])", fname, e.msg, i);
            sabf_raise(S, ERR_VALUE, line, "%s() %s", fname, e.msg);
        }
    }
    *count = nvals;
    return out;
}

// ---- encrypting ----

typedef struct {
    uint8_t (*recipients)[32];  // NULL: a passphrase
    int            nrecipients;
    const uint8_t *pass;
    size_t         plen;
    bool           armor;
} Seal;

// Writes the header for a new file key, then the payload, from src to out
static int age_encrypt(SabfState *S, const Seal *how, Src *src, Sink *out, AgeErr *e) {
    uint8_t file_key[FILE_KEY], wrap[32], body[FILE_KEY + TAG], nonce[16], pkey[32];
    uint8_t *head = NULL, *buf = NULL, *cbuf = NULL;
    size_t hcap = 0;
    int ret = -1;
    if (random_fill(file_key, FILE_KEY, e)) goto done;
    // the header: at most 1024 X25519 stanzas of 10 + 43 + 1 + 43 + 1 characters
    hcap = sizeof(INTRO) + (size_t)(how->recipients ? how->nrecipients : 1) * 100 + 64;
    if (!(head = alloc(hcap, e))) goto done;
    size_t h = sizeof(INTRO) - 1;
    memcpy(head, INTRO, h);
    if (how->recipients) {
        for (int i = 0; i < how->nrecipients; ++i) {
            uint8_t eph[32], share[32], shared[32], salt[64];
            if (past_deadline(S)) {
                e->kind = AGE_DEADLINE;
                goto done;
            }
            if (random_fill(eph, 32, e) || x25519(share, eph, NULL, e) || x25519(shared, eph, how->recipients[i], e)) {
                mbedtls_platform_zeroize(eph, sizeof(eph));
                if (e->kind == AGE_VALUE) fail(e, "recipient %d isn't a usable X25519 key (a low-order point)", i);
                goto done;
            }
            memcpy(salt, share, 32);
            memcpy(salt + 32, how->recipients[i], 32);
            hkdf(shared, 32, salt, 64, X25519_LABEL, wrap);
            seal(wrap, ZERO_NONCE, file_key, FILE_KEY, body);
            mbedtls_platform_zeroize(eph, sizeof(eph));
            mbedtls_platform_zeroize(shared, sizeof(shared));
            memcpy(head + h, "-> X25519 ", 10), h += 10;
            h += base64_encode(share, 32, (char *)head + h, false, false);
            head[h++] = '\n';
            h += base64_encode(body, sizeof(body), (char *)head + h, false, false);
            head[h++] = '\n';
        }
    } else {
        uint8_t salt[sizeof(SCRYPT_LABEL) - 1 + 16];
        memcpy(salt, SCRYPT_LABEL, sizeof(SCRYPT_LABEL) - 1);
        if (random_fill(salt + sizeof(SCRYPT_LABEL) - 1, 16, e)) goto done;
        if (scrypt(S, how->pass, how->plen, salt, sizeof(salt), SCRYPT_LOGN, wrap, e)) goto done;
        seal(wrap, ZERO_NONCE, file_key, FILE_KEY, body);
        memcpy(head + h, "-> scrypt ", 10), h += 10;
        h += base64_encode(salt + sizeof(SCRYPT_LABEL) - 1, 16, (char *)head + h, false, false);
        h += (size_t)snprintf((char *)head + h, hcap - h, " %d\n", SCRYPT_LOGN);
        h += base64_encode(body, sizeof(body), (char *)head + h, false, false);
        head[h++] = '\n';
    }
    memcpy(head + h, "---", 3), h += 3;
    uint8_t mac[32];
    header_mac(file_key, head, h, mac);
    head[h++] = ' ';
    h += base64_encode(mac, 32, (char *)head + h, false, false);
    head[h++] = '\n';
    if (sink_start(out, e) || sink_write(out, head, h, e)) goto done;

    // the payload: a nonce, then chunks of 64 KiB, the last one flagged (and empty only if all of it is)
    if (random_fill(nonce, 16, e) || sink_write(out, nonce, 16, e)) goto done;
    hkdf(file_key, FILE_KEY, nonce, 16, "payload", pkey);
    if (!(buf = alloc(CHUNK + 1, e)) || !(cbuf = alloc(CCHUNK, e))) goto done;
    uint8_t cn[12] = {0};
    uint64_t counter = 0;
    long have = src_read(src, buf, CHUNK + 1, e);
    for (;;) {
        if (have < 0) goto done;
        bool last = have <= CHUNK;
        size_t plen = last ? (size_t)have : CHUNK;
        for (int i = 0; i < 8; ++i) cn[10 - i] = (uint8_t)(counter >> (8 * i));
        cn[11] = last;
        seal(pkey, cn, buf, plen, cbuf);
        if (sink_write(out, cbuf, plen + TAG, e)) goto done;
        if (last) break;
        buf[0] = buf[CHUNK];
        long more = src_read(src, buf + 1, CHUNK, e);
        have = more < 0 ? -1 : more + 1;
        ++counter;
        if (past_deadline(S)) {
            e->kind = AGE_DEADLINE;
            goto done;
        }
    }
    ret = sink_end(out, e);
done:
    mbedtls_platform_zeroize(file_key, sizeof(file_key));
    mbedtls_platform_zeroize(wrap, sizeof(wrap));
    mbedtls_platform_zeroize(pkey, sizeof(pkey));
    wipe_free(head, hcap);
    wipe_free(buf, CHUNK + 1);
    wipe_free(cbuf, CCHUNK);
    return ret;
}

// ---- decrypting ----

typedef struct {
    Identity      *ids;   // NULL: a passphrase
    int            nids;
    const uint8_t *pass;
    size_t         plen;
} Unseal;

static void list_types(const Header *h, char *out, size_t size) {
    size_t o = 0;
    out[0] = 0;
    for (int i = 0; i < h->n && o + 4 < size; ++i) {
        const Stanza *s = &h->st[i];
        bool seen = false;
        for (int j = 0; j < i && !seen; ++j)
            seen = h->st[j].alen[0] == s->alen[0] && !memcmp(h->st[j].arg[0], s->arg[0], s->alen[0]);
        if (seen) continue;
        int len = s->alen[0] > 40 ? 40 : (int)s->alen[0];
        o += (size_t)snprintf(out + o, size - o, "%s%.*s", o ? ", " : "", len, s->arg[0]);
    }
}

// The file key from the header's stanzas: 1, 0 if none is for these identities or this passphrase, -1
static int unwrap(SabfState *S, const Header *h, const Unseal *how, uint8_t file_key[FILE_KEY], AgeErr *e) {
    uint8_t wrap[32];
    for (int i = 0; i < h->n; ++i) {
        const Stanza *s = &h->st[i];
        const uint8_t *body = h->bodies + s->body_at;
        if (past_deadline(S)) {
            e->kind = AGE_DEADLINE;
            return -1;
        }
        if (how->ids && is(s, 0, "X25519")) {
            uint8_t share[32 + 2], shared[32], salt[64];
            if (s->nargs != 2)
                return fail(e, "the age header has an X25519 stanza with %d argument%s, not 1", s->nargs - 1,
                            s->nargs == 2 ? "" : "s");
            if (s->alen[1] != 43 || b64_decode(s->arg[1], s->alen[1], share) != 32)
                return fail(e, "the age header has an X25519 stanza whose share isn't 32 bytes of base64");
            if (s->body_len != FILE_KEY + TAG)
                return fail(e, "the age header has an X25519 stanza whose body isn't 32 bytes");
            for (int k = 0; k < how->nids; ++k) {
                if (k && past_deadline(S)) {  // up to 100000 identities, each an X25519
                    e->kind = AGE_DEADLINE;
                    return -1;
                }
                if (x25519(shared, how->ids[k].secret, share, e)) return -1;
                memcpy(salt, share, 32);
                memcpy(salt + 32, how->ids[k].public, 32);
                hkdf(shared, 32, salt, 64, X25519_LABEL, wrap);
                mbedtls_platform_zeroize(shared, sizeof(shared));
                bool ok = open_sealed(wrap, ZERO_NONCE, body, FILE_KEY, file_key);
                mbedtls_platform_zeroize(wrap, sizeof(wrap));
                if (ok) return 1;
            }
        } else if (!how->ids && is(s, 0, "scrypt")) {
            uint8_t salt[sizeof(SCRYPT_LABEL) - 1 + 16 + 2];
            if (s->nargs != 3)
                return fail(e, "the age header has a passphrase stanza with %d argument%s, not 2", s->nargs - 1,
                            s->nargs == 2 ? "" : "s");
            memcpy(salt, SCRYPT_LABEL, sizeof(SCRYPT_LABEL) - 1);
            if (s->alen[1] != 22 || b64_decode(s->arg[1], s->alen[1], salt + sizeof(SCRYPT_LABEL) - 1) != 16)
                return fail(e, "the age header has a passphrase stanza whose salt isn't 16 bytes of base64");
            int logn = 0;
            const char *w = s->arg[2];
            bool digits = w[0] >= '1' && w[0] <= '9' && s->alen[2] <= 9;
            for (size_t k = 0; k < s->alen[2] && digits; ++k) {
                digits = w[k] >= '0' && w[k] <= '9';
                logn = logn * 10 + (w[k] - '0');
            }
            if (!digits) return fail(e, "the age header has a passphrase stanza with a malformed work factor");
            if (logn > SCRYPT_MAX)
                return fail(e, "the passphrase's work factor is 2^%d; the most it takes is 2^%d", logn, SCRYPT_MAX);
            if (s->body_len != FILE_KEY + TAG)
                return fail(e, "the age header has a passphrase stanza whose body isn't 32 bytes");
            if (scrypt(S, how->pass, how->plen, salt, sizeof(salt) - 2, logn, wrap, e)) return -1;
            bool ok = open_sealed(wrap, ZERO_NONCE, body, FILE_KEY, file_key);
            mbedtls_platform_zeroize(wrap, sizeof(wrap));
            if (ok) return 1;
        }
    }
    return 0;
}

// Reads the header from src (the first bytes already in src->mem when it's a file: at most HEADER_MAX), checks
// it, finds the file key, then decrypts the payload into out.
static int age_decrypt(SabfState *S, const Unseal *how, Src *src, Sink *out, AgeErr *e) {
    Header h = {0};
    uint8_t file_key[FILE_KEY], mac[32], pkey[32], nonce[16];
    uint8_t *buf = NULL, *plain = NULL;
    int ret = -1;
    if (header_parse(src->mem, src->len, &h, e)) return -1;
    src->pos = h.len;
    int found = unwrap(S, &h, how, file_key, e);
    if (found <= 0) {
        if (found == 0) {
            char types[120];
            list_types(&h, types, sizeof(types));
            bool scrypt_file = h.n == 1 && is(&h.st[0], 0, "scrypt");
            if (how->ids && scrypt_file) fail(e, "the data is encrypted with a passphrase: use passphrase=");
            else if (how->ids) fail(e, "none of the identities can decrypt it (its recipient stanzas: %s)", types);
            else if (scrypt_file) fail(e, "wrong passphrase");
            else fail(e, "the data isn't encrypted with a passphrase (its recipient stanzas: %s)", types);
        }
        header_free(&h);
        return -1;
    }
    header_mac(file_key, src->mem, h.mac_at, mac);
    bool mac_ok = same(mac, h.mac, 32);
    header_free(&h);
    if (!mac_ok) {
        fail(e, "the age header was changed: its MAC doesn't match");
        goto done;
    }
    long got = src_read(src, nonce, 16, e);
    if (got < 0) goto done;
    if (got < 16) {
        fail(e, "the data ends before the payload's nonce");
        goto done;
    }
    hkdf(file_key, FILE_KEY, nonce, 16, "payload", pkey);
    if (!(buf = alloc(CCHUNK + 1, e)) || !(plain = alloc(CHUNK, e))) goto done;
    uint8_t cn[12] = {0};
    uint64_t counter = 0;
    long have = src_read(src, buf, CCHUNK + 1, e);
    for (;;) {
        if (have < 0) goto done;
        bool last = have <= CCHUNK;
        size_t clen = last ? (size_t)have : CCHUNK;
        if (clen < TAG || (last && clen == TAG && counter > 0)) {
            fail(e, clen < TAG ? "the payload is cut short" : "the payload's last chunk is empty (age refuses that)");
            goto done;
        }
        for (int i = 0; i < 8; ++i) cn[10 - i] = (uint8_t)(counter >> (8 * i));
        cn[11] = last;
        if (!open_sealed(pkey, cn, buf, clen - TAG, plain)) {
            fail(e, "the payload was changed or cut short (chunk %llu doesn't authenticate)",
                 (unsigned long long)counter);
            goto done;
        }
        if (sink_write(out, plain, clen - TAG, e)) goto done;
        if (last) break;
        buf[0] = buf[CCHUNK];
        long more = src_read(src, buf + 1, CCHUNK, e);
        have = more < 0 ? -1 : more + 1;
        ++counter;
        if (past_deadline(S)) {
            e->kind = AGE_DEADLINE;
            goto done;
        }
    }
    ret = 0;
done:
    mbedtls_platform_zeroize(file_key, sizeof(file_key));
    mbedtls_platform_zeroize(pkey, sizeof(pkey));
    wipe_free(buf, CCHUNK + 1);
    wipe_free(plain, CHUNK);
    return ret;
}

// ---- the armor ----

static bool space(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

// Whether the data starts (after whitespace) with the armor's BEGIN line
static bool armored(const uint8_t *data, size_t len) {
    size_t i = 0;
    while (i < len && i < WHITESPACE && space(data[i])) ++i;
    return len - i >= sizeof(BEGIN) - 1 && memcmp(data + i, BEGIN, sizeof(BEGIN) - 1) == 0;
}

// The next line without its LF (and one CR before it); false at the end of the data
static bool next_line(const uint8_t *in, size_t len, size_t *pos, const char **line, size_t *llen) {
    if (*pos >= len) return false;
    const uint8_t *nl = memchr(in + *pos, '\n', len - *pos);
    size_t stop = nl ? (size_t)(nl - in) : len;
    *line = (const char *)in + *pos;
    *llen = stop - *pos;
    if (*llen && (*line)[*llen - 1] == '\r') --*llen;
    *pos = nl ? stop + 1 : len;
    return true;
}

static bool line_is(const char *line, size_t llen, const char *text) {
    return llen == strlen(text) && memcmp(line, text, llen) == 0;
}

// Strict PEM, as age reads it: whitespace only before and after, lines of 64 characters but the last, canonical
// base64 with padding, LF or CRLF. Into a malloc'd buffer the caller frees.
static int dearmor(const uint8_t *in, size_t len, uint8_t **out, size_t *olen, AgeErr *e) {
    size_t pos = 0, skipped = 0, n = 0;
    const char *line;
    size_t llen;
    for (;;) {
        if (!next_line(in, len, &pos, &line, &llen)) return fail(e, "the armor has no BEGIN line");
        bool blank = true;
        for (size_t i = 0; i < llen && blank; ++i) blank = space((uint8_t)line[i]);
        if (!blank) break;
        skipped += llen + 1;
        if (skipped > WHITESPACE) return fail(e, "the armor has too much whitespace before it");
    }
    if (!line_is(line, llen, BEGIN)) return fail(e, "the armor's first line isn't %s", BEGIN);
    uint8_t *buf = malloc(len / 4 * 3 + 3);
    if (!buf) return fail_memory(e);
    for (;;) {
        if (!next_line(in, len, &pos, &line, &llen)) {
            free(buf);
            return fail(e, "the armor has no END line");
        }
        if (line_is(line, llen, END)) break;
        long got = llen == 0 || llen > COLUMNS ? -1 : b64_decode_padded(line, llen, buf + n);
        if (got < 0) {
            free(buf);
            return fail(e, llen == 0 ? "the armor has an empty line"
                           : llen > COLUMNS ? "the armor has a line over 64 characters"
                                            : "the armor has a line that isn't canonical base64");
        }
        n += (size_t)got;
        if (got < LINE_BYTES) {
            if (!next_line(in, len, &pos, &line, &llen) || !line_is(line, llen, END)) {
                free(buf);
                return fail(e, "the armor has a short line before its end, or no END line");
            }
            break;
        }
    }
    size_t rest = len - pos;
    bool blank = true;
    for (size_t i = pos; i < len && i < pos + WHITESPACE && blank; ++i) blank = space(in[i]);
    if (!blank || rest >= WHITESPACE) {
        free(buf);
        return fail(e, blank ? "the armor has too much whitespace after it" : "the armor has data after its END line");
    }
    *out = buf;
    *olen = n;
    return 0;
}

// ---- the natives ----

static const char *type_name(Value v) {
    return value_type_to_string(v.type);
}

static ObjString *data_arg(SabfState *S, const char *fname, const char *what, Value v, int line) {
    if (v.type != VAL_STRING && v.type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "%s() %s must be a string or bytes, not %s", fname, what, type_name(v));
    return AS_STRING(v);
}

// recipients= or identities= (named `keys`), or passphrase=: exactly one of them
static bool which_key(SabfState *S, const char *fname, const char *keys, Value k, Value pass, int line) {
    if (k.type != VAL_NIL && pass.type != VAL_NIL)
        sabf_raise(S, ERR_TYPE, line, "%s() takes %s or passphrase, not both", fname, keys);
    if (k.type == VAL_NIL && pass.type == VAL_NIL)
        sabf_raise(S, ERR_TYPE, line, "%s() needs %s= or passphrase=", fname, keys);
    if (pass.type != VAL_NIL) {
        ObjString *p = data_arg(S, fname, "passphrase", pass, line);
        if (p->len == 0) sabf_raise(S, ERR_VALUE, line, "%s() passphrase is empty", fname);
    }
    return k.type != VAL_NIL;
}

// crypto.age_keygen(): a new X25519 identity and its recipient, as age-keygen makes them
static Value native_age_keygen(SabfState *S, int argc, Value *args, int line) {
    (void)args;
    expect_argc(S, "crypto.age_keygen", argc, 0, 0, line);
    Identity id;
    AgeErr e = {0};
    if (random_fill(id.secret, 32, &e) || x25519(id.public, id.secret, NULL, &e)) {
        mbedtls_platform_zeroize(&id, sizeof(id));
        age_raise(S, "crypto.age_keygen", &e, line);
    }
    char identity[sizeof(IDENTITY_HRP) + 60], recipient[sizeof(RECIPIENT_HRP) + 60];
    bech32_encode(IDENTITY_HRP, id.secret, identity);
    bech32_encode(RECIPIENT_HRP, id.public, recipient);
    mbedtls_platform_zeroize(&id, sizeof(id));
    push(S, new_dict(S));
    ObjDict *d = AS_DICT(S->stack[S->sp - 1]);
    static const char *const keys[] = {"identity", "recipient"};
    const char *vals[] = {identity, recipient};
    for (int i = 0; i < 2; ++i) {
        push(S, make_text(S, vals[i], strlen(vals[i]), strlen(vals[i])));
        push(S, make_text(S, keys[i], strlen(keys[i]), strlen(keys[i])));
        dict_set(S, d, S->stack[S->sp - 1], S->stack[S->sp - 2], line);
        S->sp -= 2;
    }
    mbedtls_platform_zeroize(identity, sizeof(identity));
    Value result = S->stack[S->sp - 1];
    pop(S, 1);
    return result;
}

// The arguments of encrypt and encrypt_file into a Seal; the recipients are malloc'd
static void seal_args(SabfState *S, const char *fname, Value rec, Value pass, Value armor, Seal *how, int line) {
    memset(how, 0, sizeof(*how));
    how->armor = is_truthy(armor);
    if (which_key(S, fname, "recipients", rec, pass, line)) {
        how->recipients = recipients_arg(S, fname, rec, &how->nrecipients, line);
    } else {
        ObjString *p = AS_STRING(pass);
        how->pass = (const uint8_t *)p->chars;
        how->plen = p->len;
    }
}

static void unseal_args(SabfState *S, const char *fname, Value ids, Value pass, Unseal *how, int line) {
    memset(how, 0, sizeof(*how));
    if (which_key(S, fname, "identities", ids, pass, line)) {
        how->ids = identities_arg(S, fname, ids, &how->nids, line);
    } else {
        ObjString *p = AS_STRING(pass);
        how->pass = (const uint8_t *)p->chars;
        how->plen = p->len;
    }
}

// The output as a value; the buffer is wiped and freed, also when making the value raises (the memory limit)
static Value sink_value(SabfState *S, Sink *out, bool text) {
    jmp_buf on_error, *outer = S->error_jmp;
    int sp = S->sp, depth = S->depth;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        S->sp = sp;
        S->depth = depth;
        wipe_free(out->mem, out->cap);
        out->mem = NULL;
        sabf_rethrow(S);
    }
    Value v = text ? make_text(S, (const char *)out->mem, out->len, out->len)
                   : make_bytes(S, out->mem, out->len);
    S->error_jmp = outer;
    wipe_free(out->mem, out->cap);
    out->mem = NULL;
    return v;
}

// crypto.encrypt(data, recipients=nil, passphrase=nil, armor=false): an age file, as bytes (armor: as text)
static Value native_encrypt(SabfState *S, int argc, Value *args, int line) {
    const char *fname = "crypto.encrypt";
    expect_argc(S, fname, argc, 1, 4, line);
    ObjString *data = data_arg(S, fname, "data", args[0], line);
    Seal how;
    seal_args(S, fname, argc > 1 ? args[1] : make_nil(), argc > 2 ? args[2] : make_nil(),
              argc > 3 ? args[3] : make_nil(), &how, line);
    Src src = {(const uint8_t *)data->chars, data->len, 0, -1, NULL};
    Sink out = {0};
    out.armor = how.armor;
    AgeErr e = {0};
    int ret = age_encrypt(S, &how, &src, &out, &e);
    free(how.recipients);
    if (ret) {
        wipe_free(out.mem, out.cap);
        age_raise(S, fname, &e, line);
    }
    return sink_value(S, &out, how.armor);
}

// crypto.decrypt(data, identities=nil, passphrase=nil): the plaintext, as bytes. Armored data is taken as well.
static Value native_decrypt(SabfState *S, int argc, Value *args, int line) {
    const char *fname = "crypto.decrypt";
    expect_argc(S, fname, argc, 1, 3, line);
    ObjString *data = data_arg(S, fname, "data", args[0], line);
    Unseal how;
    unseal_args(S, fname, argc > 1 ? args[1] : make_nil(), argc > 2 ? args[2] : make_nil(), &how, line);
    AgeErr e = {0};
    uint8_t *raw = NULL;
    size_t rlen = 0;
    Src src = {(const uint8_t *)data->chars, data->len, 0, -1, NULL};
    Sink out = {0};
    int ret = 0;
    if (armored(src.mem, src.len)) {
        ret = dearmor(src.mem, src.len, &raw, &rlen, &e);
        src.mem = raw, src.len = rlen;
    }
    if (!ret) ret = age_decrypt(S, &how, &src, &out, &e);
    wipe_free(how.ids, (size_t)how.nids * sizeof(Identity));
    free(raw);
    if (ret) {
        wipe_free(out.mem, out.cap);
        age_raise(S, fname, &e, line);
    }
    return sink_value(S, &out, false);
}

// What encrypt_file and decrypt_file hold while they work: on the heap, so their error handler sees it as it is
typedef struct {
    bool     decrypting;
    Seal     seal;
    Unseal   unseal;
    Src      src;
    uint8_t *buf;    // the start of the file (decrypting), or all of it without the armor
    size_t   cap;
    size_t   charged;  // how much of buf counts against the memory limit (an armored file's)
    bool     opened;
    FsAtomic file;
} Job;

static void job_free(SabfState *S, Job *j) {
    if (j->src.fd >= 0) close(j->src.fd);
    wipe_free(j->buf, j->cap);
    memory_release(S, j->charged);
    wipe_free(j->unseal.ids, (size_t)j->unseal.nids * sizeof(Identity));
    free(j->seal.recipients);
    if (j->opened) fs_atomic_abort(&j->file);
    free(j);
}

static int fail_armor_limit(const SabfState *S, AgeErr *e) {
    return fail_limit(e, "an armored file is read whole, and this one doesn't fit in the %zu byte memory limit",
                      S->memory_limit);
}

// Reads the start of the source (up to the header's limit) into j->buf for the header; an armored file is read
// whole and its armor taken off. That file and its decoded copy count against the memory limit, as fs.read's do.
static int read_start(SabfState *S, Job *j, AgeErr *e) {
    Src *s = &j->src;
    j->cap = HEADER_MAX;
    if (!(j->buf = alloc(j->cap, e))) return -1;
    long got = src_read(s, j->buf, j->cap, e);
    if (got < 0) return -1;
    s->mem = j->buf, s->len = (size_t)got, s->pos = 0;
    if (!armored(s->mem, s->len)) return 0;
    size_t len = s->len;
    for (;;) {
        if (len == j->cap) {
            if (j->cap > SIZE_MAX / 2) return fail_memory(e);
            size_t cap = j->cap * 2;
            if (!memory_try_charge(S, cap)) return fail_armor_limit(S, e);
            uint8_t *bigger = malloc(cap);
            if (!bigger) {
                memory_release(S, cap);
                return fail_memory(e);
            }
            memcpy(bigger, j->buf, len);
            wipe_free(j->buf, j->cap);
            memory_release(S, j->charged);
            j->buf = bigger, j->cap = cap, j->charged = cap;
        }
        if (past_deadline(S)) {
            e->kind = AGE_DEADLINE;
            return -1;
        }
        ssize_t r = read(s->fd, j->buf + len, j->cap - len);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return fail_os(e, errno, s->path);
        if (r == 0) break;
        len += (size_t)r;
    }
    close(s->fd);
    s->fd = -1;
    uint8_t *raw;
    size_t rlen, need = len / 4 * 3 + 3;  // what dearmor allocates
    if (!memory_try_charge(S, need)) return fail_armor_limit(S, e);
    if (dearmor(j->buf, len, &raw, &rlen, e)) {
        memory_release(S, need);
        return -1;
    }
    wipe_free(j->buf, j->cap);
    memory_release(S, j->charged);
    j->buf = raw, j->cap = rlen, j->charged = need;
    s->mem = raw, s->len = rlen, s->pos = 0;
    return 0;
}

// encrypt_file(src, dst, recipients, passphrase, armor, mode) and decrypt_file(src, dst, identities, passphrase,
// mode): dst is written as fs.write writes it (a temporary file renamed into place), so it appears only once all
// of it is there, and a source that's changed or cut short leaves nothing behind.
static Value file_op(SabfState *S, const char *fname, bool decrypting, int argc, Value *args, int line) {
    const char *src_path = fs_path_arg(S, fname, args[0], line), *dst_path = fs_path_arg(S, fname, args[1], line);
    int mi = decrypting ? 4 : 5;
    int mode = fs_mode_arg(S, fname, argc > mi ? args[mi] : make_nil(), -1, line);
    Job *job = calloc(1, sizeof(Job));
    if (!job) sabf_raise(S, ERR_MEMORY, line, "Out of memory: %s", fname);
    job->decrypting = decrypting;
    job->src.fd = -1;
    job->src.path = src_path;
    // From here, errors must let go of the job: a protected block of our own
    jmp_buf on_error, *outer = S->error_jmp;
    int sp = S->sp, depth = S->depth;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {
        S->error_jmp = outer;
        S->sp = sp;
        S->depth = depth;
        job_free(S, job);
        sabf_rethrow(S);
    }
    // (args read in place: Value locals set after the setjmp make gcc -O3 warn they may be clobbered)
    if (decrypting)
        unseal_args(S, fname, argc > 2 ? args[2] : make_nil(), argc > 3 ? args[3] : make_nil(), &job->unseal, line);
    else
        seal_args(S, fname, argc > 2 ? args[2] : make_nil(), argc > 3 ? args[3] : make_nil(),
                  argc > 4 ? args[4] : make_nil(), &job->seal, line);
    audit_begin(S, fname, line);
    audit_arg_value(S, args[0]);
    audit_arg_value(S, args[1]);
    guard_read(S, src_path, true, line);
    guard_write(S, dst_path, true, line);
    if (dry_run_skip(S)) {
        S->error_jmp = outer;
        job_free(S, job);
        return make_nil();
    }
    job->src.fd = fs_open_read(S, src_path, line);
    AgeErr e = {0};
    if (decrypting && read_start(S, job, &e)) age_raise(S, fname, &e, line);
    fs_atomic_open(S, dst_path, mode, &job->file, line);
    job->opened = true;
    if (decrypting && mode < 0 && !job->file.exists) job->file.mode = 0600;  // new plaintext: the owner's only
    Sink out = {0};
    out.file = &job->file;
    out.armor = !decrypting && job->seal.armor;
    int ret = decrypting ? age_decrypt(S, &job->unseal, &job->src, &out, &e)
                         : age_encrypt(S, &job->seal, &job->src, &out, &e);
    if (ret) age_raise(S, fname, &e, line);
    job->opened = false;  // the commit lets go of the file, also when it fails
    fs_atomic_commit(S, &job->file, dst_path, line);
    S->error_jmp = outer;
    job_free(S, job);
    audit_end(S, AUDIT_NO_CODE);
    return make_nil();
}

// crypto.encrypt_file(src, dst, recipients=nil, passphrase=nil, armor=false, mode=nil): streamed, 64 KiB at a time
static Value native_encrypt_file(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "crypto.encrypt_file", argc, 2, 6, line);
    return file_op(S, "crypto.encrypt_file", false, argc, args, line);
}

// crypto.decrypt_file(src, dst, identities=nil, passphrase=nil, mode=nil): streamed (armored files are read whole)
static Value native_decrypt_file(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "crypto.decrypt_file", argc, 2, 5, line);
    return file_op(S, "crypto.decrypt_file", true, argc, args, line);
}

static const char *const encrypt_params[] = {NULL, "recipients", "passphrase", "armor"};
static const char *const decrypt_params[] = {NULL, "identities", "passphrase"};
static const char *const encrypt_file_params[] = {NULL, NULL, "recipients", "passphrase", "armor", "mode"};
static const char *const decrypt_file_params[] = {NULL, NULL, "identities", "passphrase", "mode"};

const BuiltinSpec age_specs[AGE_SPECS] = {
    {"age_keygen", native_age_keygen, NULL, 0, false},
    {"encrypt", native_encrypt, encrypt_params, 4, false},
    {"decrypt", native_decrypt, decrypt_params, 3, false},
    {"encrypt_file", native_encrypt_file, encrypt_file_params, 6, false},
    {"decrypt_file", native_decrypt_file, decrypt_file_params, 5, false},
};
