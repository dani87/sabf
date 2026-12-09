// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Public embedding API. Everything else in include/ is internal.

#ifndef SABF_H
#define SABF_H

#include <stddef.h>

#define SABF_OK    0
#define SABF_ERROR 1   // an uncaught error; see sabf_error() and sabf_error_kind()
#define SABF_EXIT  2   // the script called sys.exit(); see sabf_exit_code()

typedef struct SabfState SabfState;

// The interpreter recurses on the C stack. At the deepest recursion it allows (1000 calls) an -O2
// build needs under 512 KB of stack and an unoptimized one up to 2 MB, so give threads that run
// scripts at least that much.

// Threads: states share nothing, so several threads may each run their own state; one state must not be
// used by two threads at once. What a script does to the process stays in its thread where it can:
// run(input=) blocks SIGPIPE only in the calling thread while it writes. These are the process's:
// - serve.auth() and serve.spoe() block SIGTERM and SIGINT in their thread and read them from a signalfd,
//   which sees a signal sent to the process only if every other thread blocks it too. With systemd
//   socket activation (no listen=) they remove LISTEN_PID, LISTEN_FDS and LISTEN_FDNAMES from the
//   process's environment, so don't read the environment in another thread meanwhile.
// - fw.apply(confirm=) and the net.* changes with confirm= start a watcher that is a fork() of the
//   whole process (only the calling thread is copied into it), and there is one pending confirmation
//   per kind and network namespace on the host, whichever process or thread made it.
// - The umask and the current directory: fs reads them and nothing changes them, except that without
//   /proc mounted the umask can only be read by setting it, for a moment.

// Creates an interpreter with its own globals and heap. Returns NULL if out of memory.
SabfState *sabf_new(void);

// Frees the interpreter and every value it allocated.
void sabf_free(SabfState *S);

// Caps the bytes the script's values may use (0 = unlimited). Exceeding it is a runtime error.
void sabf_set_memory_limit(SabfState *S, size_t bytes);

// Parses and runs a whole script. Nothing runs if the script has a syntax error.
// Returns SABF_OK, or SABF_ERROR with the message available from sabf_error().
// Globals persist between calls on the same state. Functions too, so each script's parsed code
// stays in memory until sabf_free(); use a fresh state per script if that matters.
int sabf_run(SabfState *S, const char *source);

// Reads and runs a script file. Its imports are looked for in its directory first (the real file's, if
// path is a symlink), then in SABF_PATH, then in the directories given to sabf_set_path(); errors in
// other files than this one name theirs ("... on line 3 in lib/m.sab"). __file__ is path. sabf_run()
// source has no directory, so its imports search only SABF_PATH and sabf_set_path(), and __file__ is nil.
// Modules are kept with the state: a later run that imports one again doesn't run its body again.
// Returns as sabf_run(), or SABF_ERROR if the file can't be read.
int sabf_run_file(SabfState *S, const char *path);

// Directories (colon-separated) to look for modules in after the importing file's own directory and
// SABF_PATH (which sabf_new() reads). NULL clears them. Returns SABF_OK, or SABF_ERROR if out of memory.
int sabf_set_path(SabfState *S, const char *dirs);

// Sets sys.args, the script's arguments (not including the script's own name).
// Returns SABF_OK, or SABF_ERROR if out of memory.
int sabf_set_args(SabfState *S, int argc, const char *const *argv);

// The last error's full text, e.g. "OverflowError: Integer overflow on line 7". After SABF_EXIT it's
// the message passed to sys.exit("..."), or empty.
const char *sabf_error(const SabfState *S);

// The last error's kind, e.g. "OverflowError", or NULL.
const char *sabf_error_kind(const SabfState *S);

// The exit code passed to sys.exit() (0 if none), valid after sabf_run() returns SABF_EXIT.
int sabf_exit_code(const SabfState *S);

// ---- What a script may do (call these before sabf_run()) ----

// By default a script may run any command, read and write any file and see every environment
// variable. sabf_restrict() turns that off: from then on only what sabf_allow() grants is permitted,
// anything else raises NotAllowedError, and the env dict (which commands inherit) holds only the
// allowed variables. sabf_allow() calls sabf_restrict() itself.
#define SABF_ALLOW_RUN    0  // item: a command name (looked up in PATH now) or a path to a program
#define SABF_ALLOW_READ   1  // item: a file, or a directory and everything in it
#define SABF_ALLOW_WRITE  2  // item: as for SABF_ALLOW_READ
#define SABF_ALLOW_ENV    3  // item: the name of an environment variable
#define SABF_ALLOW_NET    4  // item: "host" or "host:port" ("[::1]:80"), matched against the name a script uses,
                             // or a unix socket's "/path"
#define SABF_ALLOW_FW     5  // item: a firewall table name ("sabf"), family and name ("inet:sabf"), "log:N" (reading
                             // NFLOG group N: fw.packets) or "conntrack" (net.conntrack, net.conntrack_drop)
#define SABF_ALLOW_SYS    6  // item: "net" (reading network state: net.links, net.routes, net.sockets, ...),
                             // "systemd" (reading units: systemd.unit, systemd.units) or "journal" (journal.read,
                             // journal.follow, journal.send)
#define SABF_ALLOW_NETCFG 7  // item: a network link name the script may change (net.link_set, net.addr_add, ...)
#define SABF_ALLOW_SYSTEMD 8 // item: a systemd unit the script may change ("nginx" is nginx.service)
int sabf_restrict(SabfState *S);
// item NULL allows everything of that kind. Returns SABF_OK, or SABF_ERROR (see sabf_error()) for a
// command that can't be found or a path that can't be resolved, and for a SABF_ALLOW_WRITE path that
// covers the audit log (sabf_set_audit).
int sabf_allow(SabfState *S, int what, const char *item);

// With dry_run on, run() (unless given readonly=true) and every function that changes files are
// recorded but not done, and sys.dry_run is true. The records go to the audit log, or to stderr if
// there is none.
void sabf_set_dry_run(SabfState *S, int on);

// Appends a JSON line for each command and file change to path ("-" for stderr; NULL for none),
// written before the change: when it can't be written, the change isn't made. The outcome follows in
// a line of its own with the same pid and seq. Records, including the ones a dry run prints, name the
// script as script (may be NULL). Returns SABF_OK, or SABF_ERROR if the file can't be opened or the
// SABF_ALLOW_WRITE paths cover it (also checked by a later sabf_allow).
int sabf_set_audit(SabfState *S, const char *path, const char *script);

#endif // SABF_H
