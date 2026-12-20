// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// events(sources, timeout=nil): one stream of (name, item) tuples from several sources (streams and fs.follow
// files), whichever has an item first; every(span): a stream of Times, one every span seconds.
//
// events() is a VAL_STREAM whose fd is an epoll fd, so it can be a source of another events(). Each source's
// fds are added with EPOLLONESHOT: a readable fd only marks its source ready, and the source is then asked
// (without waiting) until it says "nothing yet" (VAL_UNDEF), because it may have buffered more than one item.
// Only then is it armed again, so a source that has ended or was dropped can never keep epoll_wait spinning.
// fs.follow files can't be polled (epoll refuses regular files): while one is a source, a wait lasts at most
// 250 ms, after which the files are looked at again. Ready sources take turns, one item each, starting one
// place further along each time, so a busy source can't starve the others.

#define _XOPEN_SOURCE 700  // clock_gettime

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#include "lang.h"

#define FILE_WAIT_MS 250

typedef struct {
    double last;     // when it last gave an item, or events() was called (monotonic seconds)
    double idle;     // its own timeout= (0: none)
    int    fd, fd2;  // as added to the epoll set (-1: not added)
    bool   file;     // an fs.follow file: always looked at, never in the epoll set
    bool   ready;    // may have an item: ask it
    bool   ended;    // gave (name, nil), or raised: no longer asked
    bool   failing;  // raised the last time it was asked: dropped at the next step
} Source;

typedef struct {
    int    n;
    int    pos;    // where the next round starts
    bool   files;  // some source is an fs.follow file
    Source src[];
} Events;

static Value stream_value(ObjStream *s) {
    Value v;
    v.type = VAL_STREAM;
    v.as.obj = &s->obj;
    return v;
}

static void close_events(ObjStream *s) {
    if (s->fd >= 0) close(s->fd);
    free(s->data);
    s->data = NULL;
}

static void arm(Events *e, int epfd, int i) {
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLONESHOT;
    ev.data.u32 = (uint32_t)i;
    Source *c = &e->src[i];
    if (c->fd >= 0) epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd, &ev);  // fails harmlessly once the fd is closed
    if (c->fd2 >= 0) epoll_ctl(epfd, EPOLL_CTL_MOD, c->fd2, &ev);
}

static void disarm(int epfd, Source *c) {
    if (c->fd >= 0) epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd, NULL);
    if (c->fd2 >= 0) epoll_ctl(epfd, EPOLL_CTL_DEL, c->fd2, NULL);
    c->fd = c->fd2 = -1;
}

static bool source_closed(Value src) {
    return src.type == VAL_STREAM ? AS_STREAM(src)->fd < 0 : !AS_FILE(src)->open;
}

// (name, item) as a tuple; item must be rooted, name is (in s->keep)
static Value pair(SabfState *S, Value name, Value item) {
    Value t = new_list(S, 2);
    ObjList *l = AS_LIST(t);
    l->items[0] = name;
    l->items[1] = item;
    l->count = 2;
    return make_tuple(t);
}

// Source i has ended: (name, nil), and it's never asked again
static Value end_source(SabfState *S, ObjStream *s, Events *e, int i) {
    disarm(s->fd, &e->src[i]);
    e->src[i].ended = true;
    e->pos = (i + 1) % e->n;
    return pair(S, AS_LIST(s->keep)->items[2 * i], make_nil());
}

// One round over the sources from e->pos: the first item or end found, or VAL_UNDEF when none has anything
static Value one_round(SabfState *S, ObjStream *s, Events *e, int line) {
    double now = monotonic_seconds();
    for (int k = 0; k < e->n; ++k) {
        int i = (e->pos + k) % e->n;
        Source *c = &e->src[i];
        if (c->ended) continue;
        if (c->failing) {  // raised last time: dropped, and the error was its (name, nil)
            disarm(s->fd, c);
            c->ended = true;
            continue;
        }
        Value src = AS_LIST(s->keep)->items[2 * i + 1];
        if (source_closed(src)) return end_source(S, s, e, i);  // close()d by the script
        if (c->ready) {
            // a source that raises is dropped, unless the error was one item's (a workers() pool)
            c->failing = c->file || !AS_STREAM(src)->ops || !AS_STREAM(src)->ops->item_errors;
            Value item = c->file ? file_readline_until(S, src, -1, line) : stream_take(S, src, -1, line);
            c->failing = false;
            if (item.type == VAL_NIL) return end_source(S, s, e, i);
            if (item.type != VAL_UNDEF) {
                c->last = now;
                e->pos = (i + 1) % e->n;
                push(S, item);
                Value t = pair(S, AS_LIST(s->keep)->items[2 * i], item);
                pop(S, 1);
                return t;
            }
            c->ready = false;
            if (!c->file) arm(e, s->fd, i);
        }
        if (c->idle > 0 && now >= c->last + c->idle) {  // its own timeout: ended, as in its own `for`
            if (c->file) call_file_method(S, src, "close", NULL, 0, NULL, 0, line);
            else stream_close(AS_STREAM(src));
            return end_source(S, s, e, i);
        }
    }
    return make_undef();
}

// The next (name, item); nil once every source has ended; VAL_UNDEF when there's nothing by `until`
static Value next_event(SabfState *S, ObjStream *s, double until, int line) {
    Events *e = s->data;
    bool looked = false;  // until < 0: the epoll set has been looked at once
    for (;;) {
        Value item = one_round(S, s, e, line);
        if (item.type != VAL_UNDEF) return item;
        double d = until > 0 ? until : 0;  // the earliest a wait must end: `until`, or a source's timeout
        bool any = false;
        for (int i = 0; i < e->n; ++i) {
            Source *c = &e->src[i];
            if (c->ended) continue;
            any = true;
            if (c->idle > 0 && (d == 0 || c->last + c->idle < d)) d = c->last + c->idle;
        }
        if (!any) return make_nil();
        int ms;
        if (until < 0) {
            if (looked) return make_undef();
            looked = true;
            ms = 0;
        } else if (!until_ms(S, d, &ms, line)) {
            if (until > 0 && monotonic_seconds() >= until) return make_undef();
            ms = 0;  // a source's own timeout: the next round ends it
        }
        if (e->files && (ms < 0 || ms > FILE_WAIT_MS)) ms = FILE_WAIT_MS;
        if (ms != 0) fflush(stdout);  // as sleep() does: what was printed shows up before the wait
        struct epoll_event ev[16];
        int got = epoll_wait(s->fd, ev, 16, ms);
        if (got < 0 && errno != EINTR) sabf_raise(S, ERR_OS, line, "events(): %s", strerror(errno));
        for (int j = 0; j < got; ++j) e->src[ev[j].data.u32].ready = true;
        if (e->files)
            for (int i = 0; i < e->n; ++i)
                if (e->src[i].file) e->src[i].ready = true;
    }
}

static const char *const events_params[] = {NULL, "timeout"};

// events(sources, timeout=nil)
static Value native_events(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "events", argc, 1, 2, line);
    if (args[0].type != VAL_DICT)
        sabf_raise(S, ERR_TYPE, line, "events() takes a dict of name: source, not %s", value_type_to_string(args[0].type));
    double idle = 0;
    if (argc > 1 && args[1].type != VAL_NIL) {
        if (args[1].type == VAL_BOOL || !is_number(args[1]))
            sabf_raise(S, ERR_TYPE, line, "events() timeout takes seconds (timeout=10m), not %s",
                       value_type_to_string(args[1].type));
        idle = as_float(args[1]);
        if (!(idle > 0 && idle <= 1e9)) sabf_raise(S, ERR_VALUE, line, "events() timeout must be more than 0");
    }
    ObjDict *d = AS_DICT(args[0]);
    if (d->count == 0) sabf_raise(S, ERR_VALUE, line, "events() needs at least one source");
    int n = d->count;
    Value keep = new_list(S, 2 * n);  // name, source, name, source...
    push(S, keep);
    ObjList *k = AS_LIST(keep);
    for (int i = 0; i < d->used; ++i) {
        DictEntry *ent = &d->entries[i];
        if (ent->key.type == VAL_UNDEF) continue;
        Value src = ent->value;
        if (!(src.type == VAL_STREAM || (src.type == VAL_FILE && AS_FILE(src)->follow))) {
            const char *name = value_type_to_string(src.type);
            char what[64];
            snprintf(what, sizeof(what), "%s %s", src.type == VAL_FILE ? "a plain" : strchr("aeiou", name[0]) ? "an" : "a", name);
            scratch_reset(S);
            format_value(S, ent->key, true);
            sabf_raise(S, ERR_TYPE, line, "events(): source %s is %s, not a stream or an fs.follow() file",
                       S->scratch, what);
        }
        if (src.type == VAL_STREAM ? AS_STREAM(src)->inherited : AS_FILE(src)->inherited)
            raise_inherited(S, src.as.obj, line);  // in a parallel() worker: it would look closed and end at once
        for (int j = 1; j < k->count; j += 2)
            if (k->items[j].as.obj == src.as.obj) {
                scratch_reset(S);
                format_value(S, k->items[j - 1], true);
                scratch_append(S, " and ", 5);
                format_value(S, ent->key, true);
                sabf_raise(S, ERR_VALUE, line, "events(): %s are the same source", S->scratch);
            }
        k->items[k->count++] = ent->key;
        k->items[k->count++] = src;
    }
    ObjStream *s = new_stream(S, "events");
    Value v = stream_value(s);
    s->keep = keep;  // rooted through the stream from here on
    S->stack[S->sp - 1] = v;
    s->num = n;
    s->idle = idle;
    s->next = next_event;
    s->close = close_events;
    Events *e = malloc(sizeof(Events) + sizeof(Source) * (size_t)n);
    if (!e) sabf_raise(S, ERR_MEMORY, line, "Out of memory");
    s->data = e;
    e->n = n;
    e->pos = 0;
    e->files = false;
    s->fd = epoll_create1(EPOLL_CLOEXEC);
    if (s->fd < 0) sabf_raise(S, ERR_OS, line, "events(): %s", strerror(errno));
    double now = monotonic_seconds();
    for (int i = 0; i < n; ++i) {
        Source *c = &e->src[i];
        Value src = k->items[2 * i + 1];
        c->last = now;
        c->file = src.type == VAL_FILE;
        c->idle = c->file ? AS_FILE(src)->idle : AS_STREAM(src)->idle;
        c->ready = true;  // asked once at the start: it may have buffered items
        c->ended = c->failing = false;
        c->fd = c->fd2 = -1;
        if (c->file) {
            e->files = true;
            continue;
        }
        ObjStream *in = AS_STREAM(src);
        int fds[2] = {in->fd, in->fd2};
        for (int j = 0; j < 2; ++j) {
            if (fds[j] < 0) continue;
            struct epoll_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.events = EPOLLIN | EPOLLONESHOT;
            ev.data.u32 = (uint32_t)i;
            if (epoll_ctl(s->fd, EPOLL_CTL_ADD, fds[j], &ev) < 0)
                sabf_raise(S, ERR_OS, line, "events(): %s", strerror(errno));
            if (j == 0) c->fd = fds[j];
            else c->fd2 = fds[j];
        }
    }
    pop(S, 1);
    return v;
}

// ---- every(span) ----

static void close_every(ObjStream *s) {
    if (s->fd >= 0) close(s->fd);
}

// The Time of the next tick; ticks missed while the script was busy are one tick
static Value next_tick(SabfState *S, ObjStream *s, double until, int line) {
    for (;;) {
        uint64_t count;
        ssize_t got = read(s->fd, &count, sizeof(count));
        if (got == (ssize_t)sizeof(count)) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            return time_from_unix(S, ts.tv_sec, ts.tv_nsec, line);
        }
        if (got < 0 && errno != EAGAIN && errno != EINTR) sabf_raise(S, ERR_OS, line, "every(): %s", strerror(errno));
        int ms;
        if (until < 0 || !until_ms(S, until, &ms, line)) return make_undef();
        if (ms != 0) fflush(stdout);
        struct pollfd pfd = {s->fd, POLLIN, 0};
        if (poll(&pfd, 1, ms) < 0 && errno != EINTR) sabf_raise(S, ERR_OS, line, "every(): %s", strerror(errno));
    }
}

// every(span): span in seconds (every(10s))
static Value native_every(SabfState *S, int argc, Value *args, int line) {
    expect_argc(S, "every", argc, 1, 1, line);
    if (args[0].type == VAL_BOOL || !is_number(args[0]))
        sabf_raise(S, ERR_TYPE, line, "every() takes seconds (every(10s)), not %s", value_type_to_string(args[0].type));
    double span = as_float(args[0]);
    if (!(span > 0 && span <= 1e9)) sabf_raise(S, ERR_VALUE, line, "every() span must be more than 0 and at most 1e9 seconds");
    ObjStream *s = new_stream(S, "every");
    Value v = stream_value(s);
    push(S, v);
    s->num = (int64_t)span;
    s->next = next_tick;
    s->close = close_every;
    s->fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    if (s->fd < 0) sabf_raise(S, ERR_OS, line, "every(): %s", strerror(errno));
    struct itimerspec it;
    it.it_value.tv_sec = (time_t)span;
    it.it_value.tv_nsec = (long)((span - (double)(time_t)span) * 1e9);
    if (it.it_value.tv_nsec > 999999999) it.it_value.tv_nsec = 999999999;  // rounding: 1e9 would be EINVAL
    if (it.it_value.tv_sec == 0 && it.it_value.tv_nsec == 0) it.it_value.tv_nsec = 1;  // 0 would disarm it
    it.it_interval = it.it_value;
    if (timerfd_settime(s->fd, 0, &it, NULL) < 0) sabf_raise(S, ERR_OS, line, "every(): %s", strerror(errno));
    pop(S, 1);
    return v;
}

void define_events(SabfState *S) {
    define_builtin(S, "events", native_events, events_params, 2, false);
    define_builtin(S, "every", native_every, NULL, 0, false);
}
