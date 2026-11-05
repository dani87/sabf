// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Internal: a small D-Bus client (dbus.c) for talking to systemd (systemd.c). It connects over a Unix
// socket, authenticates with EXTERNAL, sends method calls and reads replies in either byte order. It
// allocates nothing on the GC heap and never raises: functions return 0 or an errno.
#ifndef SABF_DBUS_H
#define SABF_DBUS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Reading values from a message. Positions are offsets into the whole message, since alignment is
// counted from its start. A read past the end or of a bad value sets `bad` and returns false.
typedef struct {
    const uint8_t *p;
    size_t         pos, end;
    bool           swap;   // the message's byte order isn't ours
    bool           bad;
} DbusRd;

bool rd_byte(DbusRd *r, uint8_t *v);
bool rd_bool(DbusRd *r, bool *v);
bool rd_u32(DbusRd *r, uint32_t *v);
bool rd_u64(DbusRd *r, uint64_t *v);
bool rd_str(DbusRd *r, const char **s);                // s or o: NUL-terminated, valid until the next read
bool rd_sig(DbusRd *r, const char **s);                // g
bool rd_array(DbusRd *r, char elem, size_t *end);      // an array of elem's type: loop while r->pos < *end
bool rd_struct(DbusRd *r);                             // ( or {: aligns to 8
bool rd_variant(DbusRd *r, const char **sig);          // the variant's signature; its value follows
bool rd_skip(DbusRd *r, const char **sig);             // skips one value of the complete type at *sig

typedef struct {
    DbusRd      body;      // at the start of the body; valid until the next call on the bus
    const char *sig;       // the body's signature ("" for none)
    const char *error;     // an error reply's name ("org.freedesktop.DBus.Error.AccessDenied"), else NULL
    const char *message;   // an error reply's message, or ""
} DbusReply;

typedef struct Bus Bus;

// Connects to systemd: user false for the system manager (its private socket as root, else the system
// bus), true for the calling user's own manager. Returns 0 or an errno, with *where set to the socket.
int  bus_open(Bus **out, bool user, char *where, size_t size);
void bus_free(Bus *b);
bool bus_direct(const Bus *b);   // connected to systemd itself, not through a bus daemon

// Calls member of iface on the object at path (destination org.freedesktop.systemd1). The arguments follow
// sig: s and o take a const char *, b an int, u a uint32_t, and "as" two arguments, a const char *const *
// and an int count. Returns 0 (the reply, or an error reply, is in *r) or an errno.
int bus_call(Bus *b, const char *path, const char *iface, const char *member, DbusReply *r, const char *sig, ...);

// Asks systemd for JobRemoved signals (needed before bus_wait_job on the bus).
int bus_subscribe(Bus *b);
// Waits for the job at path to finish; result is systemd's ("done", "failed", "timeout", ...).
int bus_wait_job(Bus *b, const char *path, char *result, size_t size);

#endif
