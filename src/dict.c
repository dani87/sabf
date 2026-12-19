// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Dicts: insertion-ordered hash tables with Python's key semantics (1, 1.0 and true are the same
// key), except that float keys match exactly rather than within the == tolerance, since hashing
// needs exact equality.
//
// Keys are hashed with a per-state random key (SipHash-1-3 for strings), so a script that fills a
// dict from untrusted input (logs, JSON, headers) can't be fed keys that all collide.

#define _GNU_SOURCE  // getrandom, O_CLOEXEC
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>
#include "lang.h"
#include "utils.h"

#define MIN_CAPACITY 4

static uint64_t mix64(uint64_t x) {  // splitmix64 finalizer
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

// Fills key from /dev/urandom; false if it can't
static bool read_urandom(void *key, size_t size) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n;
    do n = read(fd, key, size);
    while (n < 0 && errno == EINTR);
    close(fd);
    return n == (ssize_t)size;
}

void seed_hash(SabfState *S) {
    // From the kernel, as Python does: getrandom() without waiting (early in boot its pool may not be ready yet),
    // else /dev/urandom.
    uint64_t key[2];
    if (getrandom(key, sizeof(key), GRND_NONBLOCK) == (ssize_t)sizeof(key) || read_urandom(key, sizeof(key))) {
        S->hash_seed[0] = key[0];
        S->hash_seed[1] = key[1];
        return;
    }
    // Neither (no /dev in a chroot): not cryptographic, but unknown to a remote sender: address-space layout,
    // time, CPU clock.
    uint64_t a = (uint64_t)(uintptr_t)S ^ ((uint64_t)(uintptr_t)&a << 17);
    uint64_t b = (uint64_t)time(NULL) ^ ((uint64_t)clock() << 32);
    S->hash_seed[0] = mix64(a ^ mix64(b));
    S->hash_seed[1] = mix64(b ^ mix64(a + 0x9e3779b97f4a7c15ULL));
}

#define ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND do { \
        v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32); \
        v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2; \
        v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0; \
        v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32); \
    } while (0)

static uint64_t siphash13(const uint64_t key[2], const unsigned char *in, size_t len) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ key[0], v1 = 0x646f72616e646f6dULL ^ key[1];
    uint64_t v2 = 0x6c7967656e657261ULL ^ key[0], v3 = 0x7465646279746573ULL ^ key[1];
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t m = 0;
        for (int j = 0; j < 8; ++j) m |= (uint64_t)in[i + j] << (8 * j);
        v3 ^= m;
        SIPROUND;
        v0 ^= m;
    }
    uint64_t last = (uint64_t)len << 56;
    for (int j = 0; i + j < len; ++j) last |= (uint64_t)in[i + j] << (8 * j);
    v3 ^= last;
    SIPROUND;
    v0 ^= last;
    v2 ^= 0xff;
    SIPROUND;
    SIPROUND;
    SIPROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}

// A float with an exact int value hashes (and matches) like that int.
static bool float_as_int(double f, int64_t *out) {
    if (!(f >= -0x1p63 && f < 0x1p63) || f != floor(f)) return false;
    *out = (int64_t)f;
    return true;
}

static uint32_t key_hash(SabfState *S, Value key);

// A tuple's items' hashes folded together in order, kept in its header as a string's is: a tuple that can be a key
// holds only values that never change. Nesting counts towards EVAL_DEPTH_MAX, which also bounds keys_equal.
static uint32_t tuple_hash(SabfState *S, ObjList *t) {
    if (t->obj.hash) return t->obj.hash;
    if (++S->depth > EVAL_DEPTH_MAX) sabf_raise(S, ERR_RECURSION, S->line, "Maximum recursion depth exceeded");
    uint64_t h = S->hash_seed[1] ^ (uint64_t)t->count;
    for (int i = 0; i < t->count; ++i) h = mix64(h ^ key_hash(S, t->items[i])) + 0x9e3779b97f4a7c15ULL;
    S->depth--;
    uint32_t r = (uint32_t)mix64(h);
    return t->obj.hash = r ? r : 1;
}

static uint32_t key_hash(SabfState *S, Value key) {
    int64_t i;
    switch (key.type) {
        case VAL_INT:
        case VAL_BOOL:
            return (uint32_t)mix64((uint64_t)key.as.i ^ S->hash_seed[0]);
        case VAL_FLOAT:
            if (float_as_int(key.as.f, &i)) return (uint32_t)mix64((uint64_t)i ^ S->hash_seed[0]);
            if (isnan(key.as.f)) return (uint32_t)mix64(0x7ff8000000000000u ^ S->hash_seed[1]);  // every nan alike
            {
                uint64_t bits;
                memcpy(&bits, &key.as.f, sizeof(bits));
                return (uint32_t)mix64(bits ^ S->hash_seed[1]);
            }
        case VAL_STRING:
        case VAL_BYTES: {  // kept in the header: strings never change after they're made
            ObjString *str = AS_STRING(key);
            if (str->obj.hash) return str->obj.hash;
            uint32_t h = (uint32_t)siphash13(S->hash_seed, (const unsigned char *)str->chars, str->len);
            return str->obj.hash = h ? h : 1;
        }
        case VAL_IP:
        case VAL_NET:
            return (uint32_t)mix64(addr_hash_bits(key) ^ S->hash_seed[1]);
        case VAL_TUPLE:
            return tuple_hash(S, AS_LIST(key));
        default:  // VAL_NIL, or a value check_key refuses
            return 0x6e696c;
    }
}

static bool keys_equal(Value a, Value b) {
    bool a_num = a.type == VAL_INT || a.type == VAL_BOOL || a.type == VAL_FLOAT;
    bool b_num = b.type == VAL_INT || b.type == VAL_BOOL || b.type == VAL_FLOAT;
    if (a_num && b_num) {
        if (a.type != VAL_FLOAT && b.type != VAL_FLOAT) return a.as.i == b.as.i;
        // every nan is one key (Python finds a nan by identity, which floats here don't have)
        if (a.type == VAL_FLOAT && b.type == VAL_FLOAT) return a.as.f == b.as.f || (isnan(a.as.f) && isnan(b.as.f));
        int64_t i;
        double f = a.type == VAL_FLOAT ? a.as.f : b.as.f;
        int64_t other = a.type == VAL_FLOAT ? b.as.i : a.as.i;
        return float_as_int(f, &i) && i == other;
    }
    if (a.type != b.type) return false;  // also rejects removed entries (VAL_UNDEF)
    if (a.type == VAL_NIL) return true;
    if (a.type == VAL_IP || a.type == VAL_NET) return addr_equal(a, b);
    if (a.type == VAL_TUPLE) {  // as deep as key_hash went for both, so the recursion is bounded
        ObjList *x = AS_LIST(a), *y = AS_LIST(b);
        if (x == y) return true;
        if (x->count != y->count || (x->obj.hash && y->obj.hash && x->obj.hash != y->obj.hash)) return false;
        for (int i = 0; i < x->count; ++i)
            if (!keys_equal(x->items[i], y->items[i])) return false;
        return true;
    }
    if (a.type != VAL_STRING && a.type != VAL_BYTES) return a.as.obj == b.as.obj;  // never stored: check_key refuses it
    ObjString *x = AS_STRING(a), *y = AS_STRING(b);
    return x == y || (x->len == y->len && bytes_equal(x->chars, y->chars, x->len));
}

static bool simple_key(Value key) {
    switch (key.type) {
        case VAL_INT: case VAL_FLOAT: case VAL_BOOL: case VAL_NIL: case VAL_STRING: case VAL_BYTES:
        case VAL_IP: case VAL_NET:
            return true;
        default:
            return false;
    }
}

// A tuple is a key when all its items are: (ip, port) is, ([1], 2) isn't, as in Python
static void check_tuple_key(SabfState *S, ObjList *t, int line) {
    if (++S->depth > EVAL_DEPTH_MAX) sabf_raise(S, ERR_RECURSION, line, "Maximum recursion depth exceeded");
    for (int i = 0; i < t->count; ++i) {
        Value item = t->items[i];
        if (item.type == VAL_TUPLE) check_tuple_key(S, AS_LIST(item), line);
        else if (!simple_key(item))
            sabf_raise(S, ERR_TYPE, line, "A tuple holding a %s can't be a dict key", value_type_to_string(item.type));
    }
    S->depth--;
}

void check_key(SabfState *S, Value key, int line) {
    if (simple_key(key)) return;
    if (key.type == VAL_TUPLE) {
        check_tuple_key(S, AS_LIST(key), line);
        return;
    }
    sabf_raise(S, ERR_TYPE, line,
               "A %s can't be a dict key (use a string, number, bool, nil, IP address or tuple of those)",
               value_type_to_string(key.type));
}

size_t dict_alloc_size(int capacity) {
    return (size_t)capacity * sizeof(DictEntry) + (size_t)capacity * 2 * sizeof(int32_t);
}

Value new_dict(SabfState *S) {
    ObjDict *d = (ObjDict *)alloc_obj(S, sizeof(ObjDict), VAL_DICT);
    d->entries = NULL;
    d->slots = NULL;
    d->count = d->used = d->capacity = 0;
    d->version = 0;
    Value v;
    v.type = VAL_DICT;
    v.as.obj = &d->obj;
    return v;
}

// The slot holding key's entry (*entry set to its position), or the empty slot where it would go
// (*entry = -1). The table always has empty slots: at most `capacity` of its 2 * capacity are used.
static int find_slot(ObjDict *d, Value key, uint32_t hash, int *entry) {
    uint32_t mask = (uint32_t)d->capacity * 2 - 1;
    for (uint32_t i = hash & mask;; i = (i + 1) & mask) {
        int32_t e = d->slots[i];
        if (e < 0 || (d->entries[e].hash == hash && keys_equal(d->entries[e].key, key))) {
            *entry = e;
            return (int)i;
        }
    }
}

static void rebuild_slots(ObjDict *d) {
    uint32_t mask = (uint32_t)d->capacity * 2 - 1;
    for (int i = 0; i < d->capacity * 2; ++i) d->slots[i] = -1;
    for (int e = 0; e < d->used; ++e) {
        uint32_t i = d->entries[e].hash & mask;
        while (d->slots[i] >= 0) i = (i + 1) & mask;
        d->slots[i] = e;
    }
}

// Makes room for one more entry, dropping removed ones. Entries and slots share one allocation,
// so a failed allocation leaves the dict untouched.
static void make_room(SabfState *S, ObjDict *d) {
    if (d->used < d->capacity) return;
    int needed = d->count + 1, capacity = MIN_CAPACITY;
    while (capacity < needed + needed / 2) {
        if (capacity > (1 << 26)) sabf_raise(S, ERR_MEMORY, S->line, "Out of memory: dict too large");
        capacity *= 2;
    }

    char *block = sabf_realloc(S, NULL, 0, dict_alloc_size(capacity));  // may collect; d is rooted
    DictEntry *entries = (DictEntry *)block;
    int used = 0;
    for (int e = 0; e < d->used; ++e)
        if (d->entries[e].key.type != VAL_UNDEF) entries[used++] = d->entries[e];

    sabf_realloc(S, d->entries, dict_alloc_size(d->capacity), 0);
    d->entries = entries;
    d->slots = (int32_t *)(block + (size_t)capacity * sizeof(DictEntry));
    d->capacity = capacity;
    d->used = used;
    rebuild_slots(d);
}

static bool lookup(ObjDict *d, Value key, uint32_t hash, int *entry) {
    if (d->count == 0) return false;
    find_slot(d, key, hash, entry);
    return *entry >= 0;
}

bool dict_get(SabfState *S, ObjDict *d, Value key, Value *out) {
    int e;
    if (!lookup(d, key, key_hash(S, key), &e)) return false;
    *out = d->entries[e].value;
    return true;
}

void dict_set(SabfState *S, ObjDict *d, Value key, Value value, int line) {
    check_key(S, key, line);
    uint32_t hash = key_hash(S, key);
    int e;
    if (lookup(d, key, hash, &e)) {
        d->entries[e].value = value;  // replacing a value isn't a change to the keys
        return;
    }
    make_room(S, d);
    int slot = find_slot(d, key, hash, &e);
    d->slots[slot] = d->used;
    d->entries[d->used].key = key;
    d->entries[d->used].value = value;
    d->entries[d->used].hash = hash;
    d->used++;
    d->count++;
    d->version++;
}

bool dict_remove(SabfState *S, ObjDict *d, Value key, Value *out) {
    int e;
    if (!lookup(d, key, key_hash(S, key), &e)) return false;
    if (out) *out = d->entries[e].value;
    // The slot keeps pointing at the removed entry, so probes for other keys continue past it.
    d->entries[e].key.type = VAL_UNDEF;
    d->entries[e].value.type = VAL_NIL;
    d->count--;
    d->version++;
    return true;
}

void dict_clear(SabfState *S, ObjDict *d) {
    sabf_realloc(S, d->entries, dict_alloc_size(d->capacity), 0);
    d->entries = NULL;
    d->slots = NULL;
    d->count = d->used = d->capacity = 0;
    d->version++;
}

// d must be rooted.
Value dict_copy(SabfState *S, ObjDict *d) {
    Value v = new_dict(S);
    ObjDict *copy = AS_DICT(v);
    if (d->count == 0) return v;
    push(S, v);
    int capacity = MIN_CAPACITY;
    while (capacity < d->count + d->count / 2) capacity *= 2;
    char *block = sabf_realloc(S, NULL, 0, dict_alloc_size(capacity));
    copy->entries = (DictEntry *)block;
    copy->slots = (int32_t *)(block + (size_t)capacity * sizeof(DictEntry));
    copy->capacity = capacity;
    for (int e = 0; e < d->used; ++e)
        if (d->entries[e].key.type != VAL_UNDEF) copy->entries[copy->used++] = d->entries[e];
    copy->count = copy->used;
    rebuild_slots(copy);
    pop(S, 1);
    return v;
}

// Same keys with equal values, in any order, as in Python. Both dicts belong to one state, so
// a's stored hashes are valid for looking up in b.
bool dicts_equal(SabfState *S, ObjDict *a, ObjDict *b) {
    if (a->count != b->count) return false;
    for (int i = 0; i < a->used; ++i) {
        DictEntry *entry = &a->entries[i];
        if (entry->key.type == VAL_UNDEF) continue;
        int e;
        if (!lookup(b, entry->key, entry->hash, &e)) return false;
        if (!values_equal(S, entry->value, b->entries[e].value)) return false;
    }
    return true;
}
