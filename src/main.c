// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

/*
 * SABF Language - Minimal Python-like Language (Prototype)
 * Entry point for interpreting .sab files
 */

#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "sabf.h"

size_t error_text_length(const SabfState *S);  // internal (api.c): sabf_error()'s length, which counts NUL characters

bool guard_starts_programs(SabfState *S);      // internal (guard.c)
bool lockdown(void);                           // lockdown.c

#ifndef SABF_VERSION
#define SABF_VERSION "unknown"
#endif

static const char usage[] =
    "Usage: sabf [options] file.sab [args...]\n"
    "       sabf [options] --confirm | --rollback\n"
    "\n"
    "  --dry-run            record commands and file changes instead of doing them\n"
    "                       (run(..., readonly=true) still runs); sys.dry_run is true\n"
    "  --audit=PATH         append a JSON line per command and file change to PATH (- for stderr)\n"
    "  --sandbox            allow only what the --allow-* options grant (they imply it)\n"
    "  --allow-run[=CMDS]   commands that may run (names looked up in PATH, or paths)\n"
    "  --allow-read[=PATHS] files and directories that may be read\n"
    "  --allow-write[=PATHS] files and directories that may be changed\n"
    "  --allow-env[=NAMES]  environment variables the script and its commands see\n"
    "  --allow-net[=HOSTS]  hosts (host or host:port) that net and http may reach, and unix sockets\n"
    "                       (/path) that http may connect to\n"
    "  --allow-fw[=TABLES]  firewall tables (name, or family:name) that fw.apply may change\n"
    "  --allow-sys[=ITEMS]  system state the script may read: net (links, addresses, routes, sockets),\n"
    "                       systemd (units), journal (journal.read, journal.follow, and journal.send)\n"
    "  --allow-netcfg[=LINKS] network links that may be made, deleted or changed (settings, addresses,\n"
    "                       routes, neighbors)\n"
    "  --allow-systemd[=UNITS] systemd units that may be started, stopped, enabled, ... (without a\n"
    "                       list also systemd.daemon_reload)\n"
    "\n"
    "  --confirm            keep the firewall or network change waiting from confirm=...\n"
    "  --rollback           put the firewall and network back as they were before it, now\n"
    "\n"
    "  --version            print the version\n"
    "\n"
    "Lists are comma-separated; without one, everything of that kind is allowed.\n"
    "\n"
    "Modules (import name) are looked for next to the importing file, then in the directories\n"
    "listed in SABF_PATH (colon-separated).\n";

// --allow-KIND or --allow-KIND=a,b,c
static int allow_option(SabfState *S, int what, const char *list) {
    if (!list) return sabf_allow(S, what, NULL);
    if (!*list) {
        fprintf(stderr, "sabf: an empty list after = allows nothing; leave out the = to allow everything\n");
        return SABF_ERROR;
    }
    char item[4096];
    for (const char *p = list;;) {
        size_t n = strcspn(p, ",");
        if (n == 0 || n >= sizeof(item)) {
            fprintf(stderr, "sabf: bad list \"%s\"\n", list);
            return SABF_ERROR;
        }
        memcpy(item, p, n);
        item[n] = '\0';
        if (sabf_allow(S, what, item) != SABF_OK) {
            fprintf(stderr, "sabf: %s\n", sabf_error(S));
            return SABF_ERROR;
        }
        if (!p[n]) return SABF_OK;
        p += n + 1;
    }
}

// Matches "--name" or "--name=value"; *value is NULL without "=".
static bool option(const char *arg, const char *name, const char **value) {
    size_t n = strlen(name);
    if (strncmp(arg, name, n) != 0 || (arg[n] != '\0' && arg[n] != '=')) return false;
    *value = arg[n] == '=' ? arg + n + 1 : NULL;
    return true;
}

// Frees the state before main() returns early (an option error, --help, --version), so leak checkers stay quiet
static int finish(SabfState *S, int code) {
    sabf_free(S);
    return code;
}

int main(int argc, char **argv) {
    static const char *const allow[] = {"--allow-run", "--allow-read", "--allow-write", "--allow-env",
                                         "--allow-net", "--allow-fw", "--allow-sys", "--allow-netcfg",
                                         "--allow-systemd"};
    // Setuid or setgid, whoever may run sabf could run any script as its owner, with env (SABF_PATH,
    // SABF_RUNTIME_DIR, ...) trusted. A file capability (setcap) is a narrower grant and keeps the user's own ids.
    if (getuid() != geteuid() || getgid() != getegid()) {
        fprintf(stderr, "sabf: refusing to run setuid or setgid: it would run any script with its owner's "
                        "privileges (use sudo, or setcap for a narrow grant)\n");
        return 1;
    }
    SabfState *S = sabf_new();
    if (!S) {
        fprintf(stderr, "Out of memory\n");
        return 1;
    }
    int i = 1;
    bool dry_run = false;
    const char *audit = NULL;
    const char *fw_command = NULL;
    for (; i < argc && argv[i][0] == '-' && argv[i][1] == '-'; ++i) {
        const char *value;
        int what = -1;
        if (strcmp(argv[i], "--") == 0) {
            ++i;
            break;
        }
        for (int k = 0; k < 9; ++k)
            if (option(argv[i], allow[k], &value)) what = k;
        if (what >= 0) {
            if (allow_option(S, what, value) != SABF_OK) return finish(S, 1);
        } else if (strcmp(argv[i], "--dry-run") == 0) {
            dry_run = true;
        } else if (strcmp(argv[i], "--sandbox") == 0) {
            if (sabf_restrict(S) != SABF_OK) return finish(S, 1);
        } else if (option(argv[i], "--audit", &value) && value && *value) {
            audit = value;
        } else if (strcmp(argv[i], "--confirm") == 0 || strcmp(argv[i], "--fw-confirm") == 0) {
            fw_command = "--confirm";
        } else if (strcmp(argv[i], "--rollback") == 0 || strcmp(argv[i], "--fw-rollback") == 0) {
            fw_command = "--rollback";
        } else if (strcmp(argv[i], "--version") == 0) {
#ifdef SABF_CORE
            printf("sabf %s (core)\n", SABF_VERSION);
#else
            printf("sabf %s\n", SABF_VERSION);
#endif
            return finish(S, 0);
        } else if (strcmp(argv[i], "--help") == 0) {
            fputs(usage, stdout);
            return finish(S, 0);
        } else {
            fprintf(stderr, "sabf: unknown option %s\n\n%s", argv[i], usage);
            return finish(S, 1);
        }
    }
    // --confirm and --rollback (and the older --fw-confirm, --fw-rollback) run a small script of their own
    static const char confirm_code[] =
        "done = false\n"
        "if fw.confirm():\n    print(\"Confirmed the firewall change.\")\n    done = true\n"
        "if net.confirm():\n    print(\"Confirmed the network change.\")\n    done = true\n"
        "if not done:\n    sys.exit(\"sabf: no change is waiting for confirmation\")\n";
    static const char rollback_code[] =
        "done = false\n"
        "if fw.rollback():\n    print(\"Rolled the firewall change back.\")\n    done = true\n"
        "if net.rollback():\n    print(\"Rolled the network change back.\")\n    done = true\n"
        "if not done:\n    sys.exit(\"sabf: no change is waiting for confirmation\")\n";
    if (fw_command ? i < argc : i >= argc) {
        fputs(usage, stderr);
        return finish(S, 1);
    }
    const char *script = fw_command ? fw_command : argv[i];
    char *code = NULL;
    if (fw_command) {
        const char *text = strcmp(fw_command, "--confirm") == 0 ? confirm_code : rollback_code;
        code = malloc(strlen(text) + 1);
        if (!code) {
            fprintf(stderr, "Out of memory\n");
            return finish(S, 1);
        }
        strcpy(code, text);
    }
    sabf_set_dry_run(S, dry_run);
    if (sabf_set_audit(S, audit, script) != SABF_OK) {
        fprintf(stderr, "sabf: %s\n", sabf_error(S));
        free(code);
        return finish(S, 1);
    }
    if (!guard_starts_programs(S)) lockdown();  // best effort: guard.c refuses programs either way
    int status = fw_command ? SABF_OK : sabf_set_args(S, argc - i - 1, (const char *const *)argv + i + 1);
    if (status == SABF_OK) status = fw_command ? sabf_run(S, code) : sabf_run_file(S, script);

    int exit_code = 0;
    if (status == SABF_ERROR || (status == SABF_EXIT && error_text_length(S) > 0)) {  // sys.exit("message")
        fwrite(sabf_error(S), 1, error_text_length(S), stderr);  // whole, NUL characters included, as Python
        fputc('\n', stderr);
    }
    if (status == SABF_ERROR) exit_code = 1;
    else if (status == SABF_EXIT) exit_code = sabf_exit_code(S);

    sabf_free(S);
    free(code);
    return exit_code;
}
