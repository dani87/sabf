// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The crypto namespace: hashes (MD5, SHA-1, SHA-2) of data and of files, HMAC, a constant-time compare, random
// bytes, tokens and UUIDs from getrandom(), and password hashes (bcrypt, SHA-crypt). Encryption (the age format) is
// in age.c, whose functions define_crypto() adds. The hashes are Mbed TLS's (third_party/mbedtls), which the core
// build links for them and for age.c alone; the password schemes are our own code. Digests are lower-case hex by
// default, bytes with binary=true. Key material held in C buffers here is wiped before returning; nothing in between
// can raise.

#define _GNU_SOURCE  // getrandom

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

#include "mbedtls/md5.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"
#include "mbedtls/sha512.h"
#include "lang.h"
#include "blowfish_tables.h"

#define RANDOM_MAX  (1 << 20)  // the most random_bytes() and token() give at once
#define FILE_CHUNK  (64 * 1024)
#define DIGEST_MAX  64
#define BLOCK_MAX   128

static const char *type_name(Value v) {
    return value_type_to_string(v.type);
}

// Whether a serve hook's time limit has passed: a long loop here checks it, lets go of what it holds, then calls
// deadline_check() to raise
static bool past_deadline(SabfState *S) {
    return S->deadline != 0 && (S->deadline < 0 || monotonic_seconds() >= S->deadline);
}

// ---- hashes ----

enum { MD5, SHA1, SHA224, SHA256, SHA384, SHA512, ALGO_COUNT };

static const struct {
    const char *name, *fname;
    uint8_t     size, block;  // digest and block size in bytes
} algos[ALGO_COUNT] = {
    {"md5", "crypto.md5", 16, 64},          {"sha1", "crypto.sha1", 20, 64},
    {"sha224", "crypto.sha224", 28, 64},    {"sha256", "crypto.sha256", 32, 64},
    {"sha384", "crypto.sha384", 48, 128},   {"sha512", "crypto.sha512", 64, 128},
};

typedef struct {
    int algo;
    union {
        mbedtls_md5_context    md5;
        mbedtls_sha1_context   sha1;
        mbedtls_sha256_context sha256;
        mbedtls_sha512_context sha512;
    } u;
} Hash;

// The software implementations can't fail, so their return values are ignored.
static void hash_start(Hash *h, int algo) {
    h->algo = algo;
    switch (algo) {
    case MD5: mbedtls_md5_init(&h->u.md5), (void)mbedtls_md5_starts(&h->u.md5); break;
    case SHA1: mbedtls_sha1_init(&h->u.sha1), (void)mbedtls_sha1_starts(&h->u.sha1); break;
    case SHA224:
    case SHA256: mbedtls_sha256_init(&h->u.sha256), (void)mbedtls_sha256_starts(&h->u.sha256, algo == SHA224); break;
    default: mbedtls_sha512_init(&h->u.sha512), (void)mbedtls_sha512_starts(&h->u.sha512, algo == SHA384); break;
    }
}

static void hash_update(Hash *h, const void *data, size_t len) {
    const unsigned char *p = data;
    switch (h->algo) {
    case MD5: (void)mbedtls_md5_update(&h->u.md5, p, len); break;
    case SHA1: (void)mbedtls_sha1_update(&h->u.sha1, p, len); break;
    case SHA224:
    case SHA256: (void)mbedtls_sha256_update(&h->u.sha256, p, len); break;
    default: (void)mbedtls_sha512_update(&h->u.sha512, p, len); break;
    }
}

// Writes the digest (algos[algo].size bytes) and wipes the state.
static void hash_finish(Hash *h, unsigned char *out) {
    switch (h->algo) {
    case MD5: (void)mbedtls_md5_finish(&h->u.md5, out), mbedtls_md5_free(&h->u.md5); break;
    case SHA1: (void)mbedtls_sha1_finish(&h->u.sha1, out), mbedtls_sha1_free(&h->u.sha1); break;
    case SHA224:
    case SHA256: (void)mbedtls_sha256_finish(&h->u.sha256, out), mbedtls_sha256_free(&h->u.sha256); break;
    default: (void)mbedtls_sha512_finish(&h->u.sha512, out), mbedtls_sha512_free(&h->u.sha512); break;
    }
}

// algo="..." (nil: sha256)
static int algo_arg(SabfState *S, const char *fname, Value v, int line) {
    if (v.type == VAL_NIL) return SHA256;
    if (v.type != VAL_STRING) sabf_raise(S, ERR_TYPE, line, "%s() algo must be a string, not %s", fname, type_name(v));
    for (int i = 0; i < ALGO_COUNT; ++i)
        if (strcmp(AS_STRING(v)->chars, algos[i].name) == 0) return i;
    sabf_raise(S, ERR_VALUE, line, "%s() algo must be md5, sha1, sha224, sha256, sha384 or sha512, not '%s'", fname,
               AS_STRING(v)->chars);
}

// data, key: a string (its UTF-8 bytes) or bytes
static ObjString *data_arg(SabfState *S, const char *fname, const char *what, Value v, int line) {
    if (v.type != VAL_STRING && v.type != VAL_BYTES)
        sabf_raise(S, ERR_TYPE, line, "%s() %s must be a string or bytes, not %s", fname, what, type_name(v));
    return AS_STRING(v);
}

// A digest as lower-case hex, or as bytes
static Value digest_value(SabfState *S, const unsigned char *digest, int size, bool binary) {
    if (binary) return make_bytes(S, digest, (size_t)size);
    static const char digits[] = "0123456789abcdef";
    char hex[DIGEST_MAX * 2];
    for (int i = 0; i < size; ++i) {
        hex[2 * i] = digits[digest[i] >> 4];
        hex[2 * i + 1] = digits[digest[i] & 15];
    }
    return make_text(S, hex, (size_t)size * 2, (size_t)size * 2);
}

static Value hash_data(SabfState *S, int algo, int argc, Value *args, int line) {
    const char *fname = algos[algo].fname;
    expect_argc(S, fname, argc, 1, 2, line);
    ObjString *data = data_arg(S, fname, "data", args[0], line);
    Hash h;
    unsigned char digest[DIGEST_MAX];
    hash_start(&h, algo);
    hash_update(&h, data->chars, data->len);
    hash_finish(&h, digest);
    return digest_value(S, digest, algos[algo].size, argc > 1 && is_truthy(args[1]));
}

static Value native_md5(SabfState *S, int argc, Value *args, int line) {
    return hash_data(S, MD5, argc, args, line);
}
static Value native_sha1(SabfState *S, int argc, Value *args, int line) {
    return hash_data(S, SHA1, argc, args, line);
}
static Value native_sha224(SabfState *S, int argc, Value *args, int line) {
    return hash_data(S, SHA224, argc, args, line);
}
static Value native_sha256(SabfState *S, int argc, Value *args, int line) {
    return hash_data(S, SHA256, argc, args, line);
}
static Value native_sha384(SabfState *S, int argc, Value *args, int line) {
    return hash_data(S, SHA384, argc, args, line);
}
static Value native_sha512(SabfState *S, int argc, Value *args, int line) {
    return hash_data(S, SHA512, argc, args, line);
}

// crypto.hash_file(path, algo="sha256", binary=false): read in 64 KB pieces, so the file's size doesn't matter
static Value native_hash_file(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "crypto.hash_file", argc, 1, 3, line);
    const char *path = fs_path_arg(S, "crypto.hash_file", args[0], line);
    int algo = algo_arg(S, "crypto.hash_file", argc > 1 ? args[1] : make_nil(), line);
    bool binary = argc > 2 && is_truthy(args[2]);
    int fd = fs_open_read(S, path, line);
    unsigned char *buf = malloc(FILE_CHUNK);
    if (!buf) {
        close(fd);
        sabf_raise(S, ERR_MEMORY, line, "Out of memory: crypto.hash_file");
    }
    Hash h;
    hash_start(&h, algo);
    for (;;) {
        ssize_t n = read(fd, buf, FILE_CHUNK);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            int err = n < 0 ? errno : 0;
            close(fd);
            free(buf);
            if (err) {
                unsigned char wipe[DIGEST_MAX];
                hash_finish(&h, wipe);
                os_error(S, line, err, "%s", path);
            }
            break;
        }
        hash_update(&h, buf, (size_t)n);
        if (past_deadline(S)) {
            close(fd);
            free(buf);
            unsigned char wipe[DIGEST_MAX];
            hash_finish(&h, wipe);
            deadline_check(S, line);
        }
    }
    unsigned char digest[DIGEST_MAX];
    hash_finish(&h, digest);
    return digest_value(S, digest, algos[algo].size, binary);
}

// crypto.hmac(key, data, algo="sha256", binary=false): RFC 2104
static Value native_hmac(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "crypto.hmac", argc, 2, 4, line);
    ObjString *key = data_arg(S, "crypto.hmac", "key", args[0], line);
    ObjString *data = data_arg(S, "crypto.hmac", "data", args[1], line);
    int algo = algo_arg(S, "crypto.hmac", argc > 2 ? args[2] : make_nil(), line);
    bool binary = argc > 3 && is_truthy(args[3]);
    size_t block = algos[algo].block, size = algos[algo].size;
    unsigned char k[BLOCK_MAX] = {0}, pad[BLOCK_MAX], digest[DIGEST_MAX];
    Hash h;
    if (key->len > block) {  // a long key is hashed first
        hash_start(&h, algo);
        hash_update(&h, key->chars, key->len);
        hash_finish(&h, k);
    } else {
        memcpy(k, key->chars, key->len);
    }
    for (size_t i = 0; i < block; ++i) pad[i] = k[i] ^ 0x36;
    hash_start(&h, algo);
    hash_update(&h, pad, block);
    hash_update(&h, data->chars, data->len);
    hash_finish(&h, digest);
    for (size_t i = 0; i < block; ++i) pad[i] = k[i] ^ 0x5c;
    hash_start(&h, algo);
    hash_update(&h, pad, block);
    hash_update(&h, digest, size);
    hash_finish(&h, digest);
    mbedtls_platform_zeroize(k, sizeof(k));
    mbedtls_platform_zeroize(pad, sizeof(pad));
    Value out = digest_value(S, digest, (int)size, binary);
    mbedtls_platform_zeroize(digest, sizeof(digest));
    return out;
}

// crypto.equal(a, b): whether two strings, or two bytes, are the same, in a time that doesn't depend on where they
// differ (only on their length). For comparing a secret, a MAC or a token with what a client sent.
static Value native_equal(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "crypto.equal", argc, 2, 2, line);
    Value a = args[0], b = args[1];
    if ((a.type != VAL_STRING && a.type != VAL_BYTES) || (b.type != VAL_STRING && b.type != VAL_BYTES))
        sabf_raise(S, ERR_TYPE, line, "crypto.equal() compares strings or bytes, not %s and %s", type_name(a),
                   type_name(b));
    if (a.type != b.type)
        sabf_raise(S, ERR_TYPE, line, "crypto.equal() compares two strings or two bytes, not %s and %s", type_name(a),
                   type_name(b));
    ObjString *x = AS_STRING(a), *y = AS_STRING(b);
    if (x->len != y->len) return make_bool(false);
    volatile unsigned char diff = 0;
    for (size_t i = 0; i < x->len; ++i) diff |= (unsigned char)(x->chars[i] ^ y->chars[i]);
    return make_bool(diff == 0);
}

// ---- random ----

int crypto_random(unsigned char *out, size_t size) {
    while (size > 0) {
        ssize_t n = getrandom(out, size, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return errno;
        }
        out += n;
        size -= (size_t)n;
    }
    return 0;
}

static size_t count_arg(SabfState *S, const char *fname, Value v, int64_t fallback, int line) {
    if (v.type != VAL_NIL && !int_like(v))
        sabf_raise(S, ERR_TYPE, line, "%s() n must be an int, not %s", fname, type_name(v));
    int64_t n = v.type == VAL_NIL ? fallback : v.as.i;
    if (n < 0 || n > RANDOM_MAX)
        sabf_raise(S, ERR_VALUE, line, "%s() takes 0 to %d bytes, not %lld", fname, RANDOM_MAX, (long long)n);
    return (size_t)n;
}

// crypto.random_bytes(n): n bytes from the kernel's generator, which blocks only until it's seeded after boot
static Value native_random_bytes(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "crypto.random_bytes", argc, 1, 1, line);
    size_t n = count_arg(S, "crypto.random_bytes", args[0], 0, line);
    ObjString *out = new_string(S, VAL_BYTES, n, n);
    int err = crypto_random((unsigned char *)out->chars, n);
    if (err) os_error(S, line, err, "crypto.random_bytes: getrandom");
    return string_value(out);
}

// crypto.token(n=32): n random bytes as URL-safe base64 without padding, as Python's secrets.token_urlsafe(n)
static Value native_token(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "crypto.token", argc, 0, 1, line);
    size_t n = count_arg(S, "crypto.token", argc > 0 ? args[0] : make_nil(), 32, line);
    size_t len = base64_length(n, false);
    ObjString *out = new_string(S, VAL_STRING, len, len);
    unsigned char *raw = malloc(n ? n : 1);
    if (!raw) sabf_raise(S, ERR_MEMORY, line, "Out of memory: crypto.token");
    int err = crypto_random(raw, n);
    if (!err) base64_encode(raw, n, out->chars, true, false);
    mbedtls_platform_zeroize(raw, n);
    free(raw);
    if (err) os_error(S, line, err, "crypto.token: getrandom");
    return string_value(out);
}

// crypto.uuid4(): a random UUID (RFC 9562 version 4), as Python's str(uuid.uuid4())
static Value native_uuid4(SabfState *S, int argc, Value *args, int line) {
    (void)args;
    expect_argc(S, "crypto.uuid4", argc, 0, 0, line);
    unsigned char b[16];
    int err = crypto_random(b, sizeof(b));
    if (err) os_error(S, line, err, "crypto.uuid4: getrandom");
    b[6] = (unsigned char)((b[6] & 0x0f) | 0x40);  // version 4
    b[8] = (unsigned char)((b[8] & 0x3f) | 0x80);  // variant 10
    static const char digits[] = "0123456789abcdef";
    char text[36];
    for (int i = 0, j = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) text[j++] = '-';
        text[j++] = digits[b[i] >> 4];
        text[j++] = digits[b[i] & 15];
    }
    return make_text(S, text, sizeof(text), sizeof(text));
}

// ---- passwords ----
//
// crypt(3) hash strings, as /etc/shadow, htpasswd files and most applications keep them: bcrypt ($2b$, OpenBSD's;
// $2a$ and $2y$ hash the same) and SHA-crypt (Ulrich Drepper's specification: $6$ with SHA-512, $5$ with SHA-256).
// Both loops check a serve hook's time limit, as a high cost can take minutes.

#define BCRYPT_COST     12
#define BCRYPT_KEY_MAX  72         // bcrypt reads no more of a password, its NUL included
#define SHA_ROUNDS      656000     // password_hash's default for sha512crypt
#define SHA_ROUNDS_STD  5000       // the rounds of a hash without rounds=
#define SHA_ROUNDS_MIN  1000
#define SHA_ROUNDS_MAX  999999999
#define SHA_SALT_MAX    16
#define PASSWORD_MAX    511        // libxcrypt's limit: the work SHA-crypt does grows with a password's length
#define CRYPT_MAX       128        // the longest hash string: $6$rounds=999999999$, 16 of salt, $, 86

typedef struct {
    uint32_t P[18], S[4 * 256];
} Blowfish;

static uint32_t bf_f(const Blowfish *c, uint32_t x) {
    return ((c->S[x >> 24] + c->S[256 + ((x >> 16) & 0xff)]) ^ c->S[512 + ((x >> 8) & 0xff)]) + c->S[768 + (x & 0xff)];
}

static void bf_encrypt(const Blowfish *c, uint32_t *l, uint32_t *r) {
    uint32_t xl = *l ^ c->P[0], xr = *r;
    for (int i = 1; i < 17; i += 2) {
        xr ^= bf_f(c, xl) ^ c->P[i];
        xl ^= bf_f(c, xr) ^ c->P[i + 1];
    }
    *l = xr ^ c->P[17];
    *r = xl;
}

// The next four bytes of data as a big-endian word, going round to the start at its end
static uint32_t bf_word(const unsigned char *data, size_t len, size_t *j) {
    uint32_t w = 0;
    for (int i = 0; i < 4; ++i) {
        w = w << 8 | data[*j];
        *j = *j + 1 < len ? *j + 1 : 0;
    }
    return w;
}

// EksBlowfish's ExpandKey: the key into the P-array, then every P and S word replaced by encrypting a running block,
// which takes in the salt first if there is one
static void bf_expand(Blowfish *c, const unsigned char *key, size_t klen, const unsigned char *salt, size_t slen) {
    size_t j = 0;
    for (int i = 0; i < 18; ++i) c->P[i] ^= bf_word(key, klen, &j);
    uint32_t l = 0, r = 0;
    j = 0;
    for (int i = 0; i < 18 + 4 * 256; i += 2) {
        if (salt) {
            l ^= bf_word(salt, slen, &j);
            r ^= bf_word(salt, slen, &j);
        }
        bf_encrypt(c, &l, &r);
        uint32_t *w = i < 18 ? &c->P[i] : &c->S[i - 18];
        w[0] = l, w[1] = r;
    }
}

static const char bcrypt_digits[] = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

// bcrypt's base64: its own alphabet, no padding
static char *bcrypt_encode(const unsigned char *in, size_t len, char *out) {
    for (size_t i = 0; i < len; i += 3) {
        uint32_t w = (uint32_t)in[i] << 16;
        if (i + 1 < len) w |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < len) w |= in[i + 2];
        size_t chars = len - i >= 3 ? 4 : len - i + 1;
        for (size_t k = 0; k < chars; ++k) *out++ = bcrypt_digits[(w >> (18 - 6 * k)) & 63];
    }
    return out;
}

static int digit_of(const char *digits, char ch) {
    const char *p = ch ? strchr(digits, ch) : NULL;
    return p ? (int)(p - digits) : -1;
}

// The 22 characters of a bcrypt salt as its 16 bytes (the last character's low 4 bits are unused); false if one
// isn't a bcrypt base64 digit
static bool bcrypt_salt(const char *in, unsigned char out[16]) {
    uint32_t acc = 0;
    int bits = 0, n = 0;
    for (int i = 0; i < 22; ++i) {
        int d = digit_of(bcrypt_digits, in[i]);
        if (d < 0) return false;
        acc = acc << 6 | (uint32_t)d;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[n++] = (unsigned char)(acc >> bits);
        }
    }
    return true;
}

// The "$2b$NN$" + salt + hash string (60 characters and a NUL) of a password, the variant letter kept as given.
// false if a serve hook's time ran out first.
static bool bcrypt_hash(SabfState *S, const ObjString *pw, char variant, int cost, const unsigned char salt[16],
                        char *out) {
    unsigned char key[BCRYPT_KEY_MAX];
    size_t klen = pw->len < BCRYPT_KEY_MAX ? pw->len + 1 : BCRYPT_KEY_MAX;  // with its NUL, if that fits
    memcpy(key, pw->chars, klen < pw->len ? klen : pw->len);
    if (pw->len < BCRYPT_KEY_MAX) key[pw->len] = 0;
    Blowfish c;
    memcpy(c.P, blowfish_init, sizeof(c.P));
    memcpy(c.S, blowfish_init + 18, sizeof(c.S));
    bf_expand(&c, key, klen, salt, 16);
    bool done = true;
    for (uint64_t i = 0, rounds = (uint64_t)1 << cost; i < rounds; ++i) {
        bf_expand(&c, key, klen, NULL, 0);
        bf_expand(&c, salt, 16, NULL, 0);
        if ((i & 15) == 15 && past_deadline(S)) {
            done = false;
            break;
        }
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    if (done) {
        static const unsigned char magic[] = "OrpheanBeholderScryDoubt";
        uint32_t block[6];
        unsigned char raw[24];
        size_t j = 0;
        for (int i = 0; i < 6; ++i) block[i] = bf_word(magic, 24, &j);
        for (int i = 0; i < 64; ++i)
            for (int k = 0; k < 6; k += 2) bf_encrypt(&c, &block[k], &block[k + 1]);
        for (int i = 0; i < 24; ++i) raw[i] = (unsigned char)(block[i / 4] >> (24 - 8 * (i % 4)));
        char *p = out;
        *p++ = '$', *p++ = '2', *p++ = variant, *p++ = '$';
        *p++ = (char)('0' + cost / 10), *p++ = (char)('0' + cost % 10), *p++ = '$';
        p = bcrypt_encode(salt, 16, p);
        p = bcrypt_encode(raw, 23, p);  // bcrypt drops the last byte
        *p = 0;
        mbedtls_platform_zeroize(block, sizeof(block));
        mbedtls_platform_zeroize(raw, sizeof(raw));
    }
    mbedtls_platform_zeroize(&c, sizeof(c));
    return done;
}

static const char crypt_digits[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

// SHA-crypt's base64: three bytes as n characters, least significant first
static char *crypt_encode(unsigned b2, unsigned b1, unsigned b0, int n, char *out) {
    uint32_t w = b2 << 16 | b1 << 8 | b0;
    while (n-- > 0) {
        *out++ = crypt_digits[w & 63];
        w >>= 6;
    }
    return out;
}

// SHA-crypt with algo SHA256 ($5$) or SHA512 ($6$): the whole hash string of a password (at most PASSWORD_MAX bytes)
// into out; rounds= is written when show_rounds. false if a serve hook's time ran out first.
static bool sha_crypt(SabfState *S, int algo, const ObjString *pw, const char *salt, size_t slen, long rounds,
                      bool show_rounds, char *out) {
    const unsigned char *key = (const unsigned char *)pw->chars;
    size_t len = pw->len, size = algos[algo].size, n;
    unsigned char a[DIGEST_MAX], b[DIGEST_MAX], dp[DIGEST_MAX], ds[DIGEST_MAX], pbytes[PASSWORD_MAX];
    Hash h;
    hash_start(&h, algo);  // B = H(password salt password)
    hash_update(&h, key, len);
    hash_update(&h, salt, slen);
    hash_update(&h, key, len);
    hash_finish(&h, b);
    hash_start(&h, algo);  // A = H(password salt, B for the password's length, B or password for each of its bits)
    hash_update(&h, key, len);
    hash_update(&h, salt, slen);
    for (n = len; n > size; n -= size) hash_update(&h, b, size);
    hash_update(&h, b, n);
    for (n = len; n > 0; n >>= 1) {
        if (n & 1)
            hash_update(&h, b, size);
        else
            hash_update(&h, key, len);
    }
    hash_finish(&h, a);
    hash_start(&h, algo);  // P: H(the password, once for each of its bytes), repeated to the password's length
    for (n = 0; n < len; ++n) hash_update(&h, key, len);
    hash_finish(&h, dp);
    for (n = 0; n < len; ++n) pbytes[n] = dp[n % size];
    hash_start(&h, algo);  // S: H(the salt, 16 + A[0] times), cut to the salt's length
    for (n = 0; n < 16u + a[0]; ++n) hash_update(&h, salt, slen);
    hash_finish(&h, ds);
    bool done = true;
    for (long r = 0; r < rounds; ++r) {
        hash_start(&h, algo);
        if (r & 1)
            hash_update(&h, pbytes, len);
        else
            hash_update(&h, a, size);
        if (r % 3) hash_update(&h, ds, slen);
        if (r % 7) hash_update(&h, pbytes, len);
        if (r & 1)
            hash_update(&h, a, size);
        else
            hash_update(&h, pbytes, len);
        hash_finish(&h, a);
        if ((r & 1023) == 1023 && past_deadline(S)) {
            done = false;
            break;
        }
    }
    if (done) {
        char *p = out + snprintf(out, CRYPT_MAX, "$%c$", algo == SHA512 ? '6' : '5');
        if (show_rounds) p += snprintf(p, (size_t)(CRYPT_MAX - (p - out)), "rounds=%ld$", rounds);
        memcpy(p, salt, slen);
        p += slen;
        *p++ = '$';
        // the digest's bytes in threes, in the specification's order
        if (algo == SHA512) {
            for (int k = 0; k < 21; ++k) {
                int i = k, j = k + 21, m = k + 42;
                if (k % 3 == 0) p = crypt_encode(a[i], a[j], a[m], 4, p);
                else if (k % 3 == 1) p = crypt_encode(a[j], a[m], a[i], 4, p);
                else p = crypt_encode(a[m], a[i], a[j], 4, p);
            }
            p = crypt_encode(0, 0, a[63], 2, p);
        } else {
            for (int k = 0; k < 10; ++k) {
                int i = k, j = k + 10, m = k + 20;
                if (k % 3 == 0) p = crypt_encode(a[i], a[j], a[m], 4, p);
                else if (k % 3 == 1) p = crypt_encode(a[m], a[i], a[j], 4, p);
                else p = crypt_encode(a[j], a[m], a[i], 4, p);
            }
            p = crypt_encode(0, a[31], a[30], 3, p);
        }
        *p = 0;
    }
    mbedtls_platform_zeroize(a, sizeof(a));
    mbedtls_platform_zeroize(b, sizeof(b));
    mbedtls_platform_zeroize(dp, sizeof(dp));
    mbedtls_platform_zeroize(ds, sizeof(ds));
    mbedtls_platform_zeroize(pbytes, sizeof(pbytes));
    return done;
}

// crypto.password_hash(password, scheme="bcrypt", cost=nil): a crypt(3) hash string with a new random salt. cost
// is bcrypt's (4 to 31, default 12: 2^cost rounds) or sha512crypt's rounds (1000 to 999,999,999, default 656,000).
static Value native_password_hash(SabfState *S, int argc, Value *args, int line) {
    const char *fname = "crypto.password_hash";
    expect_argc(S, fname, argc, 1, 3, line);
    ObjString *pw = data_arg(S, fname, "password", args[0], line);
    Value scheme = argc > 1 ? args[1] : make_nil(), cost_v = argc > 2 ? args[2] : make_nil();
    bool bcrypt = true;
    if (scheme.type != VAL_NIL) {
        if (scheme.type != VAL_STRING)
            sabf_raise(S, ERR_TYPE, line, "%s() scheme must be a string, not %s", fname, type_name(scheme));
        const char *name = AS_STRING(scheme)->chars;
        if (strcmp(name, "sha512crypt") == 0)
            bcrypt = false;
        else if (strcmp(name, "bcrypt") != 0)
            sabf_raise(S, ERR_VALUE, line, "%s() scheme must be bcrypt or sha512crypt, not '%s'", fname, name);
    }
    int64_t cost = bcrypt ? BCRYPT_COST : SHA_ROUNDS;
    if (cost_v.type != VAL_NIL) {
        if (!int_like(cost_v))
            sabf_raise(S, ERR_TYPE, line, "%s() cost must be an int, not %s", fname, type_name(cost_v));
        cost = cost_v.as.i;
        if (bcrypt && (cost < 4 || cost > 31))
            sabf_raise(S, ERR_VALUE, line, "%s() cost must be 4 to 31 for bcrypt, not %lld", fname, (long long)cost);
        if (!bcrypt && (cost < SHA_ROUNDS_MIN || cost > SHA_ROUNDS_MAX))
            sabf_raise(S, ERR_VALUE, line, "%s() cost must be %d to %d rounds for sha512crypt, not %lld", fname,
                       SHA_ROUNDS_MIN, SHA_ROUNDS_MAX, (long long)cost);
    }
    if (memchr(pw->chars, 0, pw->len)) sabf_raise(S, ERR_VALUE, line, "%s() password contains a NUL byte", fname);
    if (bcrypt && pw->len > BCRYPT_KEY_MAX)
        sabf_raise(S, ERR_VALUE, line, "%s() password is %zu bytes; bcrypt uses at most %d", fname, pw->len,
                   BCRYPT_KEY_MAX);
    if (pw->len > PASSWORD_MAX)
        sabf_raise(S, ERR_VALUE, line, "%s() password is %zu bytes; the most it takes is %d", fname, pw->len,
                   PASSWORD_MAX);
    unsigned char salt[16];
    int err = crypto_random(salt, sizeof(salt));
    if (err) os_error(S, line, err, "%s: getrandom", fname);
    char out[CRYPT_MAX];
    bool done;
    if (bcrypt) {
        done = bcrypt_hash(S, pw, 'b', (int)cost, salt, out);
    } else {
        char text[SHA_SALT_MAX];
        for (int i = 0; i < SHA_SALT_MAX; ++i) text[i] = crypt_digits[salt[i] & 63];
        done = sha_crypt(S, SHA512, pw, text, SHA_SALT_MAX, (long)cost, cost != SHA_ROUNDS_STD, out);
    }
    if (!done) deadline_check(S, line);
    size_t len = strlen(out);
    return make_text(S, out, len, len);
}

// What password_verify needs from a hash string
typedef struct {
    bool          bcrypt;
    char          variant;         // bcrypt: a, b or y
    int           cost;            // bcrypt
    unsigned char bsalt[16];       // bcrypt
    int           algo;            // SHA-crypt: SHA256 or SHA512
    long          rounds;          // SHA-crypt
    bool          show_rounds;     // SHA-crypt: rounds= was there
    const char   *salt;            // SHA-crypt
    size_t        slen;
} Setting;

static const char SCHEMES[] = "it checks bcrypt ($2a$, $2b$, $2y$), sha512crypt ($6$) and sha256crypt ($5$)";

static bool all_digits(const char *s, size_t len, const char *digits) {
    for (size_t i = 0; i < len; ++i)
        if (digit_of(digits, s[i]) < 0) return false;
    return true;
}

// Reads a hash string into set; raises ValueError if it isn't one password_verify checks. The message never shows
// the hash, which is as good as a password to whoever can run a cracker on it.
static void parse_hash(SabfState *S, const ObjString *hash, Setting *set, int line) {
    const char *fname = "crypto.password_verify", *h = hash->chars;
    size_t len = hash->len;
    memset(set, 0, sizeof(*set));
    if (len >= 4 && h[0] == '$' && h[1] == '2' && h[2] && strchr("aby", h[2]) && h[3] == '$') {
        set->bcrypt = true;
        set->variant = h[2];
        if (len != 60)
            sabf_raise(S, ERR_VALUE, line, "%s() a bcrypt hash has 60 characters, not %zu", fname, len);
        if (h[4] < '0' || h[4] > '9' || h[5] < '0' || h[5] > '9' || h[6] != '$')
            sabf_raise(S, ERR_VALUE, line, "%s() a bcrypt hash has a two-digit cost after $2%c$", fname, h[2]);
        set->cost = (h[4] - '0') * 10 + (h[5] - '0');
        if (set->cost < 4 || set->cost > 31)
            sabf_raise(S, ERR_VALUE, line, "%s() a bcrypt cost is 04 to 31, not %02d", fname, set->cost);
        if (!bcrypt_salt(h + 7, set->bsalt) || !all_digits(h + 29, 31, bcrypt_digits))
            sabf_raise(S, ERR_VALUE, line, "%s() a bcrypt hash has a character outside bcrypt's base64", fname);
        return;
    }
    if (len >= 3 && h[0] == '$' && (h[1] == '5' || h[1] == '6') && h[2] == '$') {
        const char *name = h[1] == '6' ? "sha512crypt" : "sha256crypt", *p = h + 3, *end = h + len;
        set->algo = h[1] == '6' ? SHA512 : SHA256;
        set->rounds = SHA_ROUNDS_STD;
        if (end - p >= 7 && memcmp(p, "rounds=", 7) == 0) {
            p += 7;
            long r = 0;
            const char *start = p;
            while (p < end && *p >= '0' && *p <= '9' && p - start < 10) r = r * 10 + (*p++ - '0');
            if (p == start || p == end || *p != '$' || (*start == '0' && p - start > 1) || r < SHA_ROUNDS_MIN ||
                r > SHA_ROUNDS_MAX)
                sabf_raise(S, ERR_VALUE, line, "%s() a %s hash has rounds=%d to %d, then $", fname, name,
                           SHA_ROUNDS_MIN, SHA_ROUNDS_MAX);
            set->rounds = r;
            set->show_rounds = true;
            ++p;
        }
        const char *dollar = memchr(p, '$', (size_t)(end - p));
        if (!dollar) sabf_raise(S, ERR_VALUE, line, "%s() a %s hash has a $ after its salt", fname, name);
        if (dollar - p > SHA_SALT_MAX)
            sabf_raise(S, ERR_VALUE, line, "%s() a %s salt has at most %d characters, not %zu", fname, name,
                       SHA_SALT_MAX, (size_t)(dollar - p));
        set->salt = p;
        set->slen = (size_t)(dollar - p);
        size_t want = set->algo == SHA512 ? 86 : 43, got = (size_t)(end - dollar - 1);
        if (got != want)
            sabf_raise(S, ERR_VALUE, line, "%s() a %s hash ends in %zu characters, not %zu", fname, name, want, got);
        if (!all_digits(dollar + 1, got, crypt_digits) || memchr(p, 0, set->slen))
            sabf_raise(S, ERR_VALUE, line, "%s() a %s hash has a character outside its base64", fname, name);
        return;
    }
    if (len >= 3 && memcmp(h, "$y$", 3) == 0)
        sabf_raise(S, ERR_VALUE, line, "%s() can't check yescrypt hashes ($y$); %s", fname, SCHEMES);
    sabf_raise(S, ERR_VALUE, line, "%s() hash isn't one it knows; %s", fname, SCHEMES);
}

// crypto.password_verify(password, hash): whether the password gives the hash. A hash it can't read is a
// ValueError; a password no hash can come from (a NUL byte, more than 511 bytes) is false.
static Value native_password_verify(SabfState *S, int argc, Value *args, int line) {
    const char *fname = "crypto.password_verify";
    expect_argc(S, fname, argc, 2, 2, line);
    ObjString *pw = data_arg(S, fname, "password", args[0], line);
    if (args[1].type != VAL_STRING)
        sabf_raise(S, ERR_TYPE, line, "%s() hash must be a string, not %s", fname, type_name(args[1]));
    ObjString *hash = AS_STRING(args[1]);
    Setting set;
    parse_hash(S, hash, &set, line);
    if (memchr(pw->chars, 0, pw->len) || pw->len > PASSWORD_MAX) return make_bool(false);
    char want[CRYPT_MAX];
    bool done = set.bcrypt ? bcrypt_hash(S, pw, set.variant, set.cost, set.bsalt, want)
                           : sha_crypt(S, set.algo, pw, set.salt, set.slen, set.rounds, set.show_rounds, want);
    if (!done) deadline_check(S, line);
    size_t len = strlen(want);
    volatile unsigned char diff = len != hash->len;
    for (size_t i = 0; i < len && i < hash->len; ++i) diff |= (unsigned char)(want[i] ^ hash->chars[i]);
    mbedtls_platform_zeroize(want, sizeof(want));
    return make_bool(diff == 0);
}

void define_crypto(SabfState *S) {
    static const char *const hash_params[] = {NULL, "binary"};
    static const char *const hash_file_params[] = {NULL, "algo", "binary"};
    static const char *const hmac_params[] = {NULL, NULL, "algo", "binary"};
    static const char *const token_params[] = {"n"};
    static const char *const password_hash_params[] = {NULL, "scheme", "cost"};
    static const BuiltinSpec specs[] = {
        {"md5", native_md5, hash_params, 2, false},
        {"sha1", native_sha1, hash_params, 2, false},
        {"sha224", native_sha224, hash_params, 2, false},
        {"sha256", native_sha256, hash_params, 2, false},
        {"sha384", native_sha384, hash_params, 2, false},
        {"sha512", native_sha512, hash_params, 2, false},
        {"hash_file", native_hash_file, hash_file_params, 3, false},
        {"hmac", native_hmac, hmac_params, 4, false},
        {"equal", native_equal, NULL, 0, false},
        {"random_bytes", native_random_bytes, NULL, 0, false},
        {"token", native_token, token_params, 1, false},
        {"uuid4", native_uuid4, NULL, 0, false},
        {"password_hash", native_password_hash, password_hash_params, 3, false},
        {"password_verify", native_password_verify, NULL, 0, false},
    };
    enum { OWN = sizeof(specs) / sizeof(specs[0]) };
    BuiltinSpec all[OWN + AGE_SPECS];
    memcpy(all, specs, sizeof(specs));
    memcpy(all + OWN, age_specs, sizeof(age_specs));
    define_namespace(S, "crypto", all, OWN + AGE_SPECS, NULL, 0);
}
