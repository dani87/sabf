// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Shared tables: t = shared(capacity) makes a table of up to `capacity` keys whose values are ints or floats, in
// memory the script shares with every process it forks afterwards (workers() and parallel() workers), so they can
// all count into one place: t.add(key) is atomic across them.
//
// The memory is one mmap(MAP_SHARED | MAP_ANONYMOUS): a header (a robust, process-shared mutex, the counts, a hash
// seed) and two arrays of fixed 96-byte slots, of which one is live. Keys are encoded into at most 64 bytes, equal
// keys into equal bytes (1, 1.0 and true alike, as in a dict), and found by linear probing from their SipHash.
//
// A process can be killed at any point, lock held (a worker's timeout). So every change commits with one write: an
// insert fills the slot and then sets its state; a value change writes the slot's spare value field and then
// switches to it with one byte; a delete sets the state to GONE. The counts in the header are recounted by the next
// process that gets the lock back with EOWNERDEAD. Nothing ever moves keys around in the live array: GONE slots are
// cleared by rebuilding the live keys into the other array, which nothing reads until one write of h->live switches
// every process over to it. A holder killed during a rebuild leaves the live array as it was, and the next rebuild
// starts by emptying the other array. clear() switches to an emptied array the same way. Every array that stops
// being live has its memory given back (MADV_REMOVE), so the table holds about one array's worth.
//
// Nothing that can raise runs with the lock held: keys are encoded before locking, errors raised after unlocking.

#define _GNU_SOURCE  // MADV_REMOVE, getrandom
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <unistd.h>

#include "lang.h"

#define SHARED_MAX 10000000
#define KEY_MAX    64

enum { EMPTY, USED, GONE };  // a slot's state

typedef union {
    int64_t i;
    double  f;
} Num;

typedef struct {
    unsigned char key[KEY_MAX];  // encode_key()'s bytes
    uint64_t      hash;
    Num           value[2];      // value[cur] is the value; the other is written first when it changes
    uint8_t       len, state, tag[2], cur, pad[3];  // tag: 'i' or 'f'
} Slot;
_Static_assert(sizeof(Slot) == 96, "a slot is 96 bytes");

struct SharedMap {
    pthread_mutex_t lock;
    uint64_t        seed[2];
    int64_t         capacity, slots;  // slots: a power of two, at least capacity / 0.75
    size_t          head, stride;     // where the arrays start, and each one's size (page multiples)
    int64_t         count, gone;      // USED and GONE slots in the live array
    int32_t         live;             // the live array: 0 or 1
};

static Value shared_value(ObjShared *t) {
    Value v;
    v.type = VAL_SHARED;
    v.as.obj = &t->obj;
    return v;
}

static Slot *array(SharedMap *h, int k) { return (Slot *)((char *)h + h->head + (size_t)k * h->stride); }

// ---- keys ----

// A float with an exact int value is that int, as for dict keys
static bool float_as_int(double f, int64_t *out) {
    if (!(f >= -0x1p63 && f < 0x1p63) || f != floor(f)) return false;
    *out = (int64_t)f;
    return true;
}

// Appends n bytes at *pos while they fit; *pos counts them all, so a key that's too long can say how long it is
static void put(unsigned char *out, size_t *pos, const void *p, size_t n) {
    if (*pos + n <= KEY_MAX) memcpy(out + *pos, p, n);
    *pos += n;
}

static void put_u8(unsigned char *out, size_t *pos, int c) {
    unsigned char b = (unsigned char)c;
    put(out, pos, &b, 1);
}

static void key_part(SabfState *S, Value k, unsigned char *out, size_t *pos, int line) {
    int64_t i;
    switch (k.type) {
    case VAL_NIL: put_u8(out, pos, 'n'); return;
    case VAL_INT:
    case VAL_BOOL:
        i = k.as.i;
        break;
    case VAL_FLOAT:
        if (float_as_int(k.as.f, &i)) break;
        {
            uint64_t bits = 0x7ff8000000000000u;  // every nan is one key
            if (!isnan(k.as.f)) memcpy(&bits, &k.as.f, sizeof(bits));
            put_u8(out, pos, 'f');
            put(out, pos, &bits, sizeof(bits));
        }
        return;
    case VAL_STRING:
    case VAL_BYTES: {
        ObjString *s = AS_STRING(k);
        put_u8(out, pos, k.type == VAL_STRING ? 's' : 'b');
        put_u8(out, pos, (int)(s->len < 255 ? s->len : 255));  // anything near 255 is too long anyway
        put(out, pos, s->chars, s->len);
        return;
    }
    case VAL_IP:
    case VAL_NET: {
        ObjAddr *a = AS_ADDR(k);
        unsigned char b[16];
        for (int j = 0; j < 8; ++j) {
            b[j] = (unsigned char)(a->hi >> (56 - 8 * j));
            b[8 + j] = (unsigned char)(a->lo >> (56 - 8 * j));
        }
        put_u8(out, pos, k.type == VAL_IP ? 'I' : 'C');
        put_u8(out, pos, a->version);
        put_u8(out, pos, a->prefix);
        if (a->version == 4) put(out, pos, b + 12, 4);
        else put(out, pos, b, 16);
        return;
    }
    case VAL_TUPLE: {
        ObjList *t = AS_LIST(k);
        if (++S->depth > EVAL_DEPTH_MAX) sabf_raise(S, ERR_RECURSION, line, "Maximum recursion depth exceeded");
        put_u8(out, pos, 't');
        put_u8(out, pos, t->count < 255 ? t->count : 255);
        for (int j = 0; j < t->count; ++j) key_part(S, t->items[j], out, pos, line);
        S->depth--;
        return;
    }
    default:
        sabf_raise(S, ERR_TYPE, line,
                   "A %s can't be a shared table key (use a string, number, bool, nil, IP address or tuple of those)",
                   value_type_to_string(k.type));
    }
    put_u8(out, pos, 'i');
    put(out, pos, &i, sizeof(i));
}

typedef struct {
    unsigned char bytes[KEY_MAX];
    size_t        len;
    uint64_t      hash;
} Key;

static void encode_key(SabfState *S, SharedMap *h, Value k, Key *out, int line) {
    out->len = 0;
    key_part(S, k, out->bytes, &out->len, line);
    if (out->len > KEY_MAX)
        sabf_raise(S, ERR_VALUE, line, "A shared table key is at most %d bytes encoded; this one is %zu", KEY_MAX,
                   out->len);
    out->hash = siphash13(h->seed, out->bytes, out->len);
}

// The key encoded at *p, which moves past it. Rooted by the caller once returned.
static Value decode_key(SabfState *S, const unsigned char **p) {
    const unsigned char *q = *p;
    int tag = *q++;
    Value v = make_nil();
    switch (tag) {
    case 'i': {
        int64_t i;
        memcpy(&i, q, sizeof(i));
        q += sizeof(i);
        v = make_int(i);
        break;
    }
    case 'f': {
        double f;
        memcpy(&f, q, sizeof(f));
        q += sizeof(f);
        v = make_float(f);
        break;
    }
    case 's':
    case 'b': {
        size_t n = *q++;
        v = tag == 's' ? make_string(S, (const char *)q, n) : make_bytes(S, q, n);
        q += n;
        break;
    }
    case 'I':
    case 'C': {
        int version = q[0], prefix = q[1];
        q += 2;
        v = addr_from_bytes(S, tag == 'C', version, prefix, q);
        q += version == 4 ? 4 : 16;
        break;
    }
    case 't': {
        int n = *q++;
        int base = S->sp;
        push(S, new_list(S, n));
        *p = q;
        for (int j = 0; j < n; ++j) {
            Value item = decode_key(S, p);
            push(S, item);
            list_append(S, AS_LIST(S->stack[base]), item);
            pop(S, 1);
        }
        v = make_tuple(S->stack[base]);
        S->sp = base;
        return v;
    }
    default:  // 'n'
        break;
    }
    *p = q;
    return v;
}

static Value slot_value(const Slot *s) {
    Num n = s->value[s->cur];
    return s->tag[s->cur] == 'f' ? make_float(n.f) : make_int(n.i);
}

// ---- the lock ----

// USED and GONE counted again: a process that held the lock may have died between a slot's write and the counts'
static void recount(SharedMap *h) {
    Slot *a = array(h, h->live);
    int64_t used = 0, gone = 0;
    for (int64_t i = 0; i < h->slots; ++i) {
        used += a[i].state == USED;
        gone += a[i].state == GONE;
    }
    h->count = used;
    h->gone = gone;
}

static SharedMap *lock_table(SabfState *S, Value t, int line) {
    SharedMap *h = AS_SHARED(t)->map;
    int r = pthread_mutex_lock(&h->lock);
    if (r == EOWNERDEAD) {  // its holder died: every slot is as it was or as it was meant to be, but not the counts
        recount(h);
        pthread_mutex_consistent(&h->lock);
    } else if (r != 0) {
        sabf_raise(S, ERR_RUNTIME, line, "shared table: can't lock it: %s", strerror(r));
    }
    return h;
}

static void unlock_table(SharedMap *h) { pthread_mutex_unlock(&h->lock); }

// ---- the table ----

// Index of the slot holding key, or -1 with *free at the first GONE slot on its way, else the EMPTY one it stopped at.
// Ends: the live array always has an EMPTY slot (make_room()).
static int64_t find(SharedMap *h, const Key *k, int64_t *free) {
    Slot *a = array(h, h->live);
    uint64_t mask = (uint64_t)h->slots - 1;
    int64_t first_gone = -1;
    for (uint64_t i = k->hash & mask;; i = (i + 1) & mask) {
        Slot *s = &a[i];
        if (s->state == EMPTY) {
            if (free) *free = first_gone >= 0 ? first_gone : (int64_t)i;
            return -1;
        }
        if (s->state == USED && s->hash == k->hash && s->len == k->len && memcmp(s->key, k->bytes, k->len) == 0)
            return (int64_t)i;
        if (s->state == GONE && first_gone < 0) first_gone = (int64_t)i;
    }
}

// Array k's memory given back: it reads as zeros, and nothing is held for it until it's written again
static bool release(SharedMap *h, int k) { return madvise(array(h, k), h->stride, MADV_REMOVE) == 0; }

// Makes the other array live, holding the live keys (keep) or none (clear()). The live array isn't written: until
// the one write to h->live, the table is the old one, whatever happens to this process.
static void switch_array(SharedMap *h, bool keep) {
    int from = h->live, to = 1 - from;
    Slot *a = array(h, from), *b = array(h, to);
    if (!release(h, to)) memset(b, 0, h->stride);  // left over from a rebuild a killed process didn't finish
    if (keep) {
        uint64_t mask = (uint64_t)h->slots - 1;
        for (int64_t i = 0; i < h->slots; ++i) {
            if (a[i].state != USED) continue;
            uint64_t j = a[i].hash & mask;
            while (b[j].state != EMPTY) j = (j + 1) & mask;
            b[j] = a[i];
        }
    }
    __atomic_store_n(&h->live, to, __ATOMIC_SEQ_CST);
    h->gone = 0;
    if (!keep) h->count = 0;
    release(h, from);
}

// Before an insert takes an EMPTY slot: rebuilt first if USED + GONE would leave less than an eighth of the slots
// EMPTY, so probes stay short and find() always ends
static bool make_room(SharedMap *h) {
    int64_t reserve = h->slots / 8 ? h->slots / 8 : 1;
    if (h->count + h->gone + 1 <= h->slots - reserve) return false;
    switch_array(h, true);
    return true;
}

// The value of a number Value: false if it isn't one
static bool to_num(Value v, Num *n, uint8_t *tag) {
    if (v.type == VAL_FLOAT) {
        n->f = v.as.f;
        *tag = 'f';
        return true;
    }
    if (!int_like(v)) return false;
    n->i = v.as.i;
    *tag = 'i';
    return true;
}

static void check_value(SabfState *S, Value v, Num *n, uint8_t *tag, int line) {
    if (!to_num(v, n, tag))
        sabf_raise(S, ERR_TYPE, line, "A shared table holds ints and floats, not %s", value_type_to_string(v.type));
}

// Slot i's value becomes n: the spare field, then the one-byte switch to it
static void write_value(Slot *s, Num n, uint8_t tag) {
    int spare = 1 - s->cur;
    s->value[spare] = n;
    s->tag[spare] = tag;
    __atomic_store_n(&s->cur, (uint8_t)spare, __ATOMIC_SEQ_CST);
}

// A new key in the free slot find() gave (lock held; the table has room for one more key)
static void insert(SharedMap *h, const Key *k, int64_t free, Num n, uint8_t tag) {
    if (array(h, h->live)[free].state == EMPTY && make_room(h)) find(h, k, &free);
    Slot *s = &array(h, h->live)[free];
    bool was_gone = s->state == GONE;
    memcpy(s->key, k->bytes, k->len);
    s->len = (uint8_t)k->len;
    s->hash = k->hash;
    s->value[0] = n;
    s->tag[0] = tag;
    s->cur = 0;
    __atomic_store_n(&s->state, (uint8_t)USED, __ATOMIC_SEQ_CST);
    if (was_gone) h->gone--;
    h->count++;
}

static void SABF_NORETURN key_error(SabfState *S, Value key, int line) {
    scratch_reset(S);
    format_value(S, key, true);
    sabf_raise(S, ERR_KEY, line, "%s", S->scratch);
}

static void SABF_NORETURN table_full(SabfState *S, SharedMap *h, int line) {
    sabf_raise(S, ERR_VALUE, line, "The shared table is full: %lld keys", (long long)h->capacity);
}

// The value for key: true, or false if it has none
static bool lookup(SabfState *S, Value t, Value key, Value *out, int line) {
    Key k;
    encode_key(S, AS_SHARED(t)->map, key, &k, line);
    SharedMap *h = lock_table(S, t, line);
    int64_t i = find(h, &k, NULL);
    if (i >= 0) *out = slot_value(&array(h, h->live)[i]);
    unlock_table(h);
    return i >= 0;
}

Value shared_get(SabfState *S, Value t, Value key, int line) {
    Value v;
    if (!lookup(S, t, key, &v, line)) key_error(S, key, line);
    return v;
}

bool shared_contains(SabfState *S, Value t, Value key, int line) {
    Value v;
    return lookup(S, t, key, &v, line);
}

void shared_set(SabfState *S, Value t, Value key, Value value, int line) {
    Num n;
    uint8_t tag;
    check_value(S, value, &n, &tag, line);
    Key k;
    encode_key(S, AS_SHARED(t)->map, key, &k, line);
    SharedMap *h = lock_table(S, t, line);
    int64_t free, i = find(h, &k, &free);
    if (i >= 0) {
        write_value(&array(h, h->live)[i], n, tag);
    } else if (h->count >= h->capacity) {
        unlock_table(h);
        table_full(S, h, line);
    } else {
        insert(h, &k, free, n, tag);
    }
    unlock_table(h);
}

// t.add(key, n): the key's value plus n (from 0 for a new key), stored and returned; atomic across processes
static Value shared_add(SabfState *S, Value t, Value key, Value by, int line) {
    Num n;
    uint8_t tag;
    if (!to_num(by, &n, &tag))
        sabf_raise(S, ERR_TYPE, line, "add() n must be an int or a float, not %s", value_type_to_string(by.type));
    Key k;
    encode_key(S, AS_SHARED(t)->map, key, &k, line);
    SharedMap *h = lock_table(S, t, line);
    int64_t free, i = find(h, &k, &free);
    Num r = n;
    uint8_t rtag = tag;
    if (i >= 0) {
        Slot *s = &array(h, h->live)[i];
        Num old = s->value[s->cur];
        uint8_t otag = s->tag[s->cur];
        if (otag == 'i' && tag == 'i') {
            if (__builtin_add_overflow(old.i, n.i, &r.i)) {
                unlock_table(h);
                sabf_raise(S, ERR_OVERFLOW, line, "Integer overflow");
            }
        } else {
            r.f = (otag == 'f' ? old.f : (double)old.i) + (tag == 'f' ? n.f : (double)n.i);
            rtag = 'f';
        }
        write_value(s, r, rtag);
    } else if (h->count >= h->capacity) {
        unlock_table(h);
        table_full(S, h, line);
    } else {
        insert(h, &k, free, r, rtag);
    }
    unlock_table(h);
    return rtag == 'f' ? make_float(r.f) : make_int(r.i);
}

void shared_delete(SabfState *S, Value t, Value key, int line) {
    Key k;
    encode_key(S, AS_SHARED(t)->map, key, &k, line);
    SharedMap *h = lock_table(S, t, line);
    int64_t i = find(h, &k, NULL);
    if (i < 0) {
        unlock_table(h);
        key_error(S, key, line);
    }
    __atomic_store_n(&array(h, h->live)[i].state, (uint8_t)GONE, __ATOMIC_SEQ_CST);
    h->count--;
    h->gone++;
    if (h->gone * 4 >= h->slots) switch_array(h, true);  // a quarter of the slots GONE: rebuilt without them
    unlock_table(h);
}

int64_t shared_length(SabfState *S, Value t, int line) {
    SharedMap *h = lock_table(S, t, line);
    int64_t n = h->count;
    unlock_table(h);
    return n;
}

int64_t shared_count(Value t) {
    SharedMap *h = AS_SHARED(t)->map;
    return h ? __atomic_load_n(&h->count, __ATOMIC_RELAXED) : 0;
}

int64_t shared_capacity(Value t) { return AS_SHARED(t)->map->capacity; }

// A snapshot of the live slots, copied under the lock into a malloc'd block (*n of them)
static Slot *snapshot(SabfState *S, Value t, int64_t *n, int line) {
    SharedMap *h = lock_table(S, t, line);
    Slot *copy = h->count ? malloc((size_t)h->count * sizeof(Slot)) : NULL;
    if (h->count && !copy) {
        unlock_table(h);
        sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    }
    Slot *a = array(h, h->live);
    int64_t got = 0;
    for (int64_t i = 0; i < h->slots && got < h->count; ++i)
        if (a[i].state == USED) copy[got++] = a[i];
    unlock_table(h);
    *n = got;
    return copy;
}

// what: 'k' keys, 'v' values, 'i' (key, value) tuples
static Value listing(SabfState *S, Value t, int what, int line) {
    int64_t n;
    Slot *copy = snapshot(S, t, &n, line);
    if (n > INT32_MAX) {
        free(copy);
        sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    }
    int base = S->sp;
    jmp_buf on_error;
    jmp_buf *volatile outer = S->error_jmp;
    S->error_jmp = &on_error;
    if (setjmp(on_error) != 0) {  // out of memory while making the values: the copy is freed first
        S->error_jmp = outer;
        free(copy);
        S->sp = base;
        sabf_rethrow(S);
    }
    push(S, new_list(S, (int)n));
    for (int64_t i = 0; i < n; ++i) {
        const unsigned char *p = copy[i].key;
        Value v = what == 'v' ? slot_value(&copy[i]) : decode_key(S, &p);
        if (what == 'i') {
            push(S, v);
            push(S, new_list(S, 2));
            list_append(S, AS_LIST(S->stack[S->sp - 1]), v);
            list_append(S, AS_LIST(S->stack[S->sp - 1]), slot_value(&copy[i]));
            v = make_tuple(S->stack[S->sp - 1]);
            S->sp -= 2;
        }
        push(S, v);
        list_append(S, AS_LIST(S->stack[base]), v);
        pop(S, 1);
    }
    S->error_jmp = outer;
    free(copy);
    Value list = S->stack[base];
    S->sp = base;
    return list;
}

Value shared_keys(SabfState *S, Value t, int line) { return listing(S, t, 'k', line); }

static void shared_clear(SabfState *S, Value t, int line) {
    SharedMap *h = lock_table(S, t, line);
    switch_array(h, false);
    unlock_table(h);
}

bool shared_attribute(SabfState *S, Value t, const char *name, Value *out) {
    (void)S;
    if (strcmp(name, "capacity") != 0) return false;
    *out = make_int(AS_SHARED(t)->map->capacity);
    return true;
}

Value call_shared_method(SabfState *S, Value target, const char *name, Value *args, int argc,
                         const char *const *kwnames, int kwcount, int line) {
    if (strcmp(name, "add") == 0) {
        static const char *const params[] = {NULL, "n"};
        expect_argc(S, name, argc, 1, 2, line);
        argc = bind_keywords(S, name, params, 2, false, args, argc, kwnames, kwcount, line);
        return shared_add(S, target, args[0], argc > 1 && args[1].type != VAL_NIL ? args[1] : make_int(1), line);
    }
    if (strcmp(name, "get") == 0) {
        static const char *const params[] = {NULL, "default"};
        expect_argc(S, name, argc, 1, 2, line);
        argc = bind_keywords(S, name, params, 2, false, args, argc, kwnames, kwcount, line);
        Value v;
        if (lookup(S, target, args[0], &v, line)) return v;
        return argc > 1 ? args[1] : make_nil();
    }
    if (kwcount) sabf_raise(S, ERR_TYPE, line, "%s() takes no keyword arguments", name);
    if (strcmp(name, "keys") == 0 || strcmp(name, "values") == 0 || strcmp(name, "items") == 0) {
        expect_argc(S, name, argc, 0, 0, line);
        return listing(S, target, name[0], line);
    }
    if (strcmp(name, "clear") == 0) {
        expect_argc(S, name, argc, 0, 0, line);
        shared_clear(S, target, line);
        return make_nil();
    }
    sabf_raise(S, ERR_ATTRIBUTE, line, "A shared table has no method '%s'", name);
}

void shared_free(SabfState *S, ObjShared *t) {
    if (t->map) munmap(t->map, t->size);  // NULL: mmap() failed, though the charge may have been made
    t->map = NULL;
    memory_release(S, t->charged);
    t->charged = 0;
}

// shared(capacity)
static Value native_shared(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "shared", argc, 1, 1, line);
    if (!int_like(args[0]))
        sabf_raise(S, ERR_TYPE, line, "shared() capacity must be an int, not %s", value_type_to_string(args[0].type));
    int64_t capacity = args[0].as.i;
    if (capacity < 1 || capacity > SHARED_MAX)
        sabf_raise(S, ERR_VALUE, line, "shared() capacity must be 1 to %d", SHARED_MAX);
    int64_t slots = 2;
    while (slots * 3 < capacity * 4) slots *= 2;  // at least capacity / 0.75
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t head = (sizeof(SharedMap) + page - 1) / page * page;
    size_t stride = ((size_t)slots * sizeof(Slot) + page - 1) / page * page;
    size_t size = head + 2 * stride;
    ObjShared *t = (ObjShared *)alloc_obj(S, sizeof(ObjShared), VAL_SHARED);
    t->map = NULL;
    t->size = size;
    t->charged = 0;
    push(S, shared_value(t));
    // with a memory limit, the most it can hold (both arrays, during a rebuild) counts against it
    if (S->memory_limit) {
        memory_charge(S, size);
        t->charged = size;
    }
    SharedMap *h = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (h == MAP_FAILED) sabf_raise(S, ERR_MEMORY, line, "shared(): can't map %zu bytes: %s", size, strerror(errno));
    t->map = h;  // freed with t from here on
    pthread_mutexattr_t attr;
    int err = pthread_mutexattr_init(&attr);
    if (!err) err = pthread_mutexattr_setpshared(&attr, PTHREAD_PROCESS_SHARED);
    if (!err) err = pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST);
    if (!err) err = pthread_mutex_init(&h->lock, &attr);
    pthread_mutexattr_destroy(&attr);
    if (err) sabf_raise(S, ERR_OS, line, "shared(): can't make its lock: %s", strerror(err));
    if (getrandom(h->seed, sizeof(h->seed), GRND_NONBLOCK) != (ssize_t)sizeof(h->seed)) {
        h->seed[0] = S->hash_seed[0] ^ (uint64_t)(uintptr_t)h;  // still random: the state's own seed
        h->seed[1] = S->hash_seed[1] ^ 0x9e3779b97f4a7c15ULL;
    }
    h->capacity = capacity;
    h->slots = slots;
    h->head = head;
    h->stride = stride;
    h->count = h->gone = 0;
    h->live = 0;
    pop(S, 1);
    return shared_value(t);
}

void define_shared(SabfState *S) {
    define_builtin(S, "shared", native_shared, NULL, 0, false);
}
