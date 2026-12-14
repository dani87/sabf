// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// The crypto namespace: hashes (MD5, SHA-1, SHA-2) of data and of files, HMAC, a constant-time compare, and
// random bytes, tokens and UUIDs from getrandom(). The hashes are Mbed TLS's (third_party/mbedtls), which the core
// build links for them alone. Digests are lower-case hex by default, bytes with binary=true. Key material held in C
// buffers here is wiped before returning; nothing in between can raise.

#define _GNU_SOURCE  // getrandom

#include <errno.h>
#include <stdint.h>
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

#define RANDOM_MAX  (1 << 20)  // the most random_bytes() and token() give at once
#define FILE_CHUNK  (64 * 1024)
#define DIGEST_MAX  64
#define BLOCK_MAX   128

static const char *type_name(Value v) {
    return value_type_to_string(v.type);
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
        // a serve hook's time limit: deadline_check raises, so let go of the file first
        if (S->deadline != 0 && (S->deadline < 0 || monotonic_seconds() >= S->deadline)) {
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

void define_crypto(SabfState *S) {
    static const char *const hash_params[] = {NULL, "binary"};
    static const char *const hash_file_params[] = {NULL, "algo", "binary"};
    static const char *const hmac_params[] = {NULL, NULL, "algo", "binary"};
    static const char *const token_params[] = {"n"};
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
    };
    define_namespace(S, "crypto", specs, (int)(sizeof(specs) / sizeof(specs[0])), NULL, 0);
}
