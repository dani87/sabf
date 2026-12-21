// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

// Tests for the embedding API in include/sabf.h. Built and run by `make test`.

#define _GNU_SOURCE  // sigtimedwait, syscall

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "sabf.h"

static int failures = 0;

#define CHECK(cond) do { \
        if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } \
    } while (0)

static void test_separate_states(void) {
    SabfState *a = sabf_new(), *b = sabf_new();
    CHECK(sabf_run(a, "x = 1") == SABF_OK);
    CHECK(sabf_run(b, "y = x") == SABF_ERROR);
    CHECK(strcmp(sabf_error(b), "NameError: Undefined variable: x on line 1") == 0);
    CHECK(strcmp(sabf_error_kind(b), "NameError") == 0);
    sabf_free(a);
    sabf_free(b);
}

static void test_globals_persist_and_errors_recover(void) {
    SabfState *S = sabf_new();
    CHECK(sabf_run(S, "x = [1, 2]") == SABF_OK);
    CHECK(sabf_run(S, "x.append(1 // 0)") == SABF_ERROR);
    CHECK(strcmp(sabf_error(S), "ZeroDivisionError: Floor division by zero on line 1") == 0);
    CHECK(sabf_run(S, "x.append(3)\ny = len(x) == 3\nz = y and x[2] == 3") == SABF_OK);
    CHECK(sabf_error_kind(S) == NULL);  // a run that succeeds leaves no error behind
    CHECK(sabf_run(S, "w = z + 0") == SABF_OK);  // bools are numbers
    CHECK(sabf_run(S, "try:\n    1 // 0\nexcept Error:\n    pass") == SABF_OK);
    CHECK(sabf_error_kind(S) == NULL);  // nor does an error the script caught
    sabf_free(S);
}

static void test_syntax_error_runs_nothing(void) {
    SabfState *S = sabf_new();
    CHECK(sabf_run(S, "a = 1\nb = (2 +") == SABF_ERROR);
    CHECK(sabf_run(S, "c = a") == SABF_ERROR);  // line 1 of the failed script never ran
    sabf_free(S);
}

// Parsed templates count against the memory limit (S-27). The cache keeps 64, so distinct texts without
// end fit in any limit; those with a lambda are kept for good, so enough of them reach it.
static void test_template_cache_limit(void) {
    SabfState *S = sabf_new();
    sabf_set_memory_limit(S, 1024 * 1024);
    CHECK(sabf_run(S, "for i in range(20000): template.render(\"{{ x }} \" + str(i), {\"x\": i})") == SABF_OK);
    CHECK(sabf_run(S, "for i in range(20000): template.render(\"{{ (lambda: x)() }} \" + str(i), {\"x\": i})")
          == SABF_ERROR);
    CHECK(strstr(sabf_error(S), "MemoryError: Out of memory: script exceeded the 1048576 byte limit") != NULL);
    sabf_free(S);
}

// A command's output counts against the memory limit; the command is stopped and reaped.
static void test_command_output_limit(void) {
    SabfState *S = sabf_new();
    sabf_set_memory_limit(S, 256 * 1024);
    CHECK(sabf_run(S, "r = run(\"head\", \"-c\", 10000000, \"/dev/zero\")") == SABF_ERROR);
    CHECK(strstr(sabf_error(S), "MemoryError: Out of memory: the command's output exceeded") != NULL);
    CHECK(waitpid(-1, NULL, WNOHANG) == -1 && errno == ECHILD);  // no child left behind
    CHECK(sabf_run(S, "r = run(\"echo\", \"still works\")\nif r.out != \"still works\\n\": boom()") == SABF_OK);
    sabf_free(S);
}

static void test_file_read_limit(void) {
    SabfState *S = sabf_new();
    sabf_set_memory_limit(S, 256 * 1024);
    int before = open("/dev/null", O_RDONLY);
    close(before);
    CHECK(sabf_run(S, "s = fs.read(\"/dev/zero\")") == SABF_ERROR);  // never ends, so the limit stops it
    CHECK(strstr(sabf_error(S), "MemoryError: Out of memory: reading /dev/zero exceeded") != NULL);
    int after = open("/dev/null", O_RDONLY);  // the lowest free fd: the same one if nothing leaked
    close(after);
    CHECK(after == before);
    CHECK(sabf_run(S, "if fs.read(\"/dev/null\") != \"\": boom()") == SABF_OK);
    sabf_free(S);
}

// A shared table counts against the memory limit at its full size (both arrays), and gives it back when collected.
static void test_shared_limit(void) {
    SabfState *S = sabf_new();
    sabf_set_memory_limit(S, 1024 * 1024);
    CHECK(sabf_run(S, "t = shared(5000)") == SABF_ERROR);  // 2 x 8192 slots of 96 bytes
    CHECK(strstr(sabf_error(S), "MemoryError: Out of memory: script exceeded the 1048576 byte limit") != NULL);
    CHECK(sabf_run(S, "for i in range(200):\n    t = shared(1000)\n    t.add(i)\nif len(t) != 1: boom()") == SABF_OK);
    sabf_free(S);
}

// signals() blocks its signals in the calling thread, and sabf_free() gives them back as they were: unblocked if it
// blocked them, still blocked if the program had blocked them itself, and an ignored one ignored again.
static bool blocked(int sig) {
    sigset_t now;
    pthread_sigmask(SIG_BLOCK, NULL, &now);
    return sigismember(&now, sig);
}

static void test_signals_given_back(void) {
    sigset_t usr2, old;
    sigemptyset(&usr2);
    sigaddset(&usr2, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &usr2, &old);
    struct sigaction ign, was;
    memset(&ign, 0, sizeof(ign));
    ign.sa_handler = SIG_IGN;
    sigaction(SIGHUP, &ign, &was);
    SabfState *S = sabf_new();
    CHECK(sabf_run(S, "s = signals(\"USR1\", \"USR2\", \"HUP\")") == SABF_OK);
    CHECK(blocked(SIGUSR1) && blocked(SIGUSR2) && blocked(SIGHUP));
    struct sigaction now;
    sigaction(SIGHUP, NULL, &now);
    CHECK(now.sa_handler == SIG_DFL);  // while taken, so that it reaches the signalfd
    sabf_free(S);
    CHECK(!blocked(SIGUSR1) && blocked(SIGUSR2) && !blocked(SIGHUP));
    sigaction(SIGHUP, NULL, &now);
    CHECK(now.sa_handler == SIG_IGN);
    sigaction(SIGHUP, &was, NULL);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
}

// Crypto inside the memory limit: scrypt's table counts, a result that doesn't fit is a MemoryError that leaves the
// state usable (the C copy is wiped and freed), and an armored file read whole counts as fs.read's file does.
static void test_crypto_memory_limit(void) {
    SabfState *S = sabf_new();
    sabf_set_memory_limit(S, 32 * 1024 * 1024);
    CHECK(sabf_run(S, "c = crypto.encrypt(b\"x\", passphrase=\"pw\")") == SABF_ERROR);  // scrypt needs 256 MiB
    CHECK(strstr(sabf_error(S), "MemoryError: Out of memory: crypto.encrypt(): the passphrase's scrypt needs 256 MiB, "
                                "more than the 33554432 byte memory limit leaves") != NULL);
    sabf_set_memory_limit(S, 0);
    CHECK(sabf_run(S, "k = crypto.age_keygen()\nc = crypto.encrypt(b\"x\" * 4500000, recipients=k[\"recipient\"])")
          == SABF_OK);
    sabf_set_memory_limit(S, 8 * 1024 * 1024);
    CHECK(sabf_run(S, "p = crypto.decrypt(c, identities=k[\"identity\"])") == SABF_ERROR);  // c and p: over 8 MB
    CHECK(strstr(sabf_error(S), "MemoryError: Out of memory: script exceeded the 8388608 byte limit") != NULL);
    CHECK(sabf_run(S, "c = nil\np = crypto.decrypt(crypto.encrypt(b\"ok\", recipients=k[\"recipient\"]), "
                      "identities=k[\"identity\"])\nif p != b\"ok\": boom()") == SABF_OK);
    CHECK(sabf_run(S, "c = crypto.encrypt(b\"x\" * 4500000, recipients=k[\"recipient\"])") == SABF_ERROR);
    CHECK(strstr(sabf_error(S), "MemoryError: Out of memory: script exceeded the 8388608 byte limit") != NULL);
    sabf_free(S);

    char dir[] = "/tmp/sabf-api-XXXXXX", src[64], dst[64];
    CHECK(mkdtemp(dir) != NULL);
    snprintf(src, sizeof src, "%s/big.age", dir);
    snprintf(dst, sizeof dst, "%s/out", dir);
    S = sabf_new();
    char code[256];
    snprintf(code, sizeof code, "fs.write(\"%s\", \"-----BEGIN AGE ENCRYPTED FILE-----\\n\" + \"A\" * 4000000)\n"
                                "k = crypto.age_keygen()\n", src);
    CHECK(sabf_run(S, code) == SABF_OK);
    sabf_set_memory_limit(S, 1024 * 1024);
    int before = open("/dev/null", O_RDONLY);
    close(before);
    snprintf(code, sizeof code, "crypto.decrypt_file(\"%s\", \"%s\", identities=k[\"identity\"])", src, dst);
    CHECK(sabf_run(S, code) == SABF_ERROR);
    CHECK(strstr(sabf_error(S), "MemoryError: Out of memory: crypto.decrypt_file(): an armored file is read whole, "
                                "and this one doesn't fit in the 1048576 byte memory limit") != NULL);
    int after = open("/dev/null", O_RDONLY);  // the lowest free fd: the same one if nothing leaked
    close(after);
    CHECK(after == before);
    CHECK(access(dst, F_OK) != 0);
    sabf_free(S);
    unlink(src);
    rmdir(dir);
}

static void test_memory_limit(void) {
    SabfState *S = sabf_new();
    sabf_set_memory_limit(S, 64 * 1024);

    // Each line doubles s: 64 bytes * 2^12 = 256 KB, well over the limit.
    char source[1024] = "s = \"0123456789012345678901234567890123456789012345678901234567890123\"\n";
    for (int i = 0; i < 12; ++i) strcat(source, "s = s + s\n");
    CHECK(sabf_run(S, source) == SABF_ERROR);
    CHECK(strstr(sabf_error(S), "Out of memory: script exceeded the 65536 byte limit") != NULL);

    // The state stays usable, and dropping the big string makes room again.
    CHECK(sabf_run(S, "s = nil\nt = \"small\" + \"string\"") == SABF_OK);

    // A growing dict hits the limit the same way, and the state still works afterwards.
    CHECK(sabf_run(S, "d = {}\nfor i in range(100000): d[i] = i") == SABF_ERROR);
    CHECK(strcmp(sabf_error_kind(S), "MemoryError") == 0);
    CHECK(sabf_run(S, "d = nil\ne = {\"a\": 1}\nif e[\"a\"] != 1: boom()") == SABF_OK);
    sabf_free(S);
}

// except catches a MemoryError even when memory is still too full to make the error value: strings of
// shrinking size, kept in slots made beforehand (so no list has to grow), fill it to the last bytes, and each
// MemoryError must be caught. The last ones can only be the error made at startup.
static void test_memory_error_caught_when_full(void) {
    SabfState *S = sabf_new();
    sabf_set_memory_limit(S, 1024 * 1024);
    const char *source =
        "keep = [nil] * 20000\n"
        "i = 0\n"
        "n = 4096\n"
        "caught = 0\n"
        "while n >= 1:\n"
        "    try:\n"
        "        while true:\n"
        "            keep[i] = \"x\" * n\n"
        "            i += 1\n"
        "    except MemoryError as e:\n"
        "        caught += 1\n"
        "        last = e\n"
        "        n = n // 2\n"
        "keep = nil\n"
        "if caught != 13 or last.message != \"Out of memory\" or last.line != 8: boom()\n";
    CHECK(sabf_run(S, source) == SABF_OK);
    sabf_free(S);
}

// A run that leaves the memory full to the last bytes doesn't strand the state: setting the args and starting
// the next run (its __name__, parsing, imports) take no room from the limit, so that run can let go.
static void test_full_memory_next_run(void) {
    SabfState *S = sabf_new();
    sabf_set_memory_limit(S, 1024 * 1024);
    const char *fill =
        "keep = [nil] * 20000\n"
        "i = 0\n"
        "n = 4096\n"
        "while n >= 1:\n"
        "    try:\n"
        "        while true:\n"
        "            keep[i] = \"x\" * n\n"
        "            i += 1\n"
        "    except MemoryError:\n"
        "        n = n // 2\n";
    CHECK(sabf_run(S, fill) == SABF_OK);
    CHECK(sabf_run(S, "x = \"no room\" + \"left\"") == SABF_ERROR);
    CHECK(strcmp(sabf_error_kind(S), "MemoryError") == 0);
    const char *argv[] = {"one", "two"};
    CHECK(sabf_set_args(S, 2, argv) == SABF_OK);
    CHECK(sabf_run(S, "keep = nil") == SABF_OK);
    CHECK(sabf_run(S, "t = \"x\" * 100000\nif sys.args != [\"one\", \"two\"]: boom()") == SABF_OK);
    sabf_free(S);
}

static void test_functions_outlive_their_run(void) {
    SabfState *S = sabf_new();
    CHECK(sabf_run(S, "def make(n):\n    def get():\n        return n * 2\n    return get\ng = make(21)") == SABF_OK);
    CHECK(sabf_run(S, "x = g()\nok = x == 42\nif not ok: missing()") == SABF_OK);
    sabf_free(S);
}

static void test_exit_and_args(void) {
    SabfState *S = sabf_new();
    const char *argv[] = {"web1", "restart"};
    CHECK(sabf_set_args(S, 2, argv) == SABF_OK);
    CHECK(sabf_run(S, "if sys.args[1] == \"restart\":\n    sys.exit(3)\nboom()") == SABF_EXIT);
    CHECK(sabf_exit_code(S) == 3);
    CHECK(strcmp(sabf_error(S), "") == 0);
    CHECK(sabf_error_kind(S) == NULL);

    // sys.exit runs finally blocks but can't be caught
    CHECK(sabf_run(S, "done = []\ntry:\n    sys.exit(\"stopping\")\nexcept Error:\n    done.append(1)\n"
                      "finally:\n    done.append(2)") == SABF_EXIT);
    CHECK(sabf_exit_code(S) == 1);
    CHECK(strcmp(sabf_error(S), "stopping") == 0);
    CHECK(sabf_run(S, "if done != [2]: boom()") == SABF_OK);
    sabf_free(S);
}

static void test_permissions(void) {
    SabfState *S = sabf_new();
    // nothing is restricted until something is
    CHECK(sabf_run(S, "r = run(\"true\")") == SABF_OK);
    CHECK(sabf_allow(S, SABF_ALLOW_RUN, "no-such-command-sabf") == SABF_ERROR);
    CHECK(strcmp(sabf_error(S), "--allow-run: command not found: no-such-command-sabf") == 0);
    CHECK(sabf_allow(S, SABF_ALLOW_READ, "test") == SABF_OK);
    CHECK(sabf_run(S, "x = fs.read(\"test/api_test.c\")") == SABF_OK);
    CHECK(sabf_run(S, "x = fs.read(\"Makefile\")") == SABF_ERROR);
    CHECK(strcmp(sabf_error(S), "NotAllowedError: Not allowed to read Makefile (see --allow-read) on line 1") == 0);
    CHECK(sabf_run(S, "r = run(\"true\")") == SABF_ERROR);  // restricted now, and run wasn't allowed
    CHECK(strcmp(sabf_error_kind(S), "NotAllowedError") == 0);
    CHECK(sabf_allow(S, SABF_ALLOW_RUN, NULL) == SABF_OK);
    CHECK(sabf_run(S, "r = run(\"true\")") == SABF_OK);
    CHECK(sabf_run(S, "if len(env) != 0: boom()") == SABF_OK);  // no variables were allowed
    CHECK(sabf_allow(S, SABF_ALLOW_ENV, "PATH") == SABF_OK);
    CHECK(sabf_run(S, "if list(env.keys()) != [\"PATH\"]: boom()") == SABF_OK);
    CHECK(sabf_allow(S, SABF_ALLOW_NETCFG, "eth0:1") == SABF_ERROR);
    CHECK(strcmp(sabf_error(S), "--allow-netcfg: expected a link name (1 to 15 characters, no /, : or spaces), not "
                                "eth0:1") == 0);
    CHECK(sabf_allow(S, SABF_ALLOW_NETCFG, "eth1") == SABF_OK);
#ifndef SABF_CORE  // a core build has neither net.link_set nor systemd
    CHECK(sabf_run(S, "net.link_set(\"eth0\", up=true)") == SABF_ERROR);
    CHECK(strcmp(sabf_error(S), "NotAllowedError: Not allowed to change network link eth0 (see --allow-netcfg) on line 1") == 0);
    CHECK(sabf_allow(S, SABF_ALLOW_SYSTEMD, "bad name") == SABF_ERROR);
    CHECK(sabf_allow(S, SABF_ALLOW_SYSTEMD, "nginx") == SABF_OK);
    CHECK(sabf_run(S, "systemd.start(\"sshd\")") == SABF_ERROR);
    CHECK(strcmp(sabf_error(S), "NotAllowedError: Not allowed to change systemd unit sshd.service (see --allow-systemd) "
                                "on line 1") == 0);
#endif
    CHECK(sabf_allow(S, 9, NULL) == SABF_ERROR);
    sabf_free(S);
}

static void test_dry_run_and_audit(void) {
    char path[] = "/tmp/sabf-api-test-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    close(fd);
    SabfState *S = sabf_new();
    CHECK(sabf_run(S, "if sys.dry_run: boom()") == SABF_OK);
    CHECK(sabf_set_audit(S, path, "api.sab") == SABF_OK);
    sabf_set_dry_run(S, 1);
    CHECK(sabf_run(S, "if not sys.dry_run: boom()\nr = run(\"false\")\nfs.write(\"/nonexistent/x\", \"\")") == SABF_OK);
    sabf_set_dry_run(S, 0);
    CHECK(sabf_run(S, "r = run(\"false\", check=false)") == SABF_OK);
    CHECK(sabf_set_audit(S, "/nonexistent/audit.log", NULL) == SABF_ERROR);
    CHECK(strstr(sabf_error(S), "Can't open the audit log /nonexistent/audit.log") != NULL);
    sabf_free(S);

    char log[2048] = "";
    FILE *f = fopen(path, "r");
    CHECK(f != NULL);
    size_t n = f ? fread(log, 1, sizeof(log) - 1, f) : 0;
    log[n] = '\0';
    if (f) fclose(f);
    unlink(path);
    CHECK(strstr(log, "\"script\":\"api.sab\",\"line\":2,\"action\":\"run\",\"args\":[\"false\"],\"dry_run\":true") != NULL);
    CHECK(strstr(log, "\"line\":3,\"action\":\"fs.write\",\"args\":[\"/nonexistent/x\"],\"dry_run\":true") != NULL);
    // outside a dry run: the record before the command, then its outcome (S-18)
    CHECK(strstr(log, "\"line\":1,\"action\":\"run\",\"args\":[\"false\"],\"seq\":1}\n") != NULL);
    CHECK(strstr(log, "\"seq\":1,\"code\":1,") != NULL);
    int lines = 0;
    for (char *p = log; *p; ++p) lines += *p == '\n';
    CHECK(lines == 4);

    // the log may not be where the script can write, in either order (S-20)
    char dir[] = "/tmp/sabf-api-test-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char inside[64];
    snprintf(inside, sizeof(inside), "%s/audit.log", dir);
    S = sabf_new();
    CHECK(sabf_allow(S, SABF_ALLOW_WRITE, dir) == SABF_OK);
    CHECK(sabf_set_audit(S, inside, NULL) == SABF_ERROR);
    CHECK(strstr(sabf_error(S), "is inside --allow-write=") != NULL);
    CHECK(access(inside, F_OK) != 0);  // refused before it was made
    sabf_free(S);
    S = sabf_new();
    CHECK(sabf_set_audit(S, inside, NULL) == SABF_OK);
    CHECK(sabf_allow(S, SABF_ALLOW_WRITE, "/tmp") == SABF_ERROR);
    CHECK(strstr(sabf_error(S), "is inside --allow-write=/tmp") != NULL);
    CHECK(sabf_allow(S, SABF_ALLOW_WRITE, "test") == SABF_OK);
    CHECK(sabf_allow(S, SABF_ALLOW_WRITE, NULL) == SABF_OK);  // anywhere: nothing to keep it from
    sabf_free(S);
    unlink(inside);
    rmdir(dir);
}

// net.tcp_check against a port we listen on, and --allow-net
static void test_tcp_check(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&addr, len) == 0 && listen(fd, 4) == 0 &&
          getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
    int port = ntohs(addr.sin_port);
    char source[512];
    snprintf(source, sizeof(source),
             "if not net.tcp_check(\"127.0.0.1\", %d): boom()\n"
             "if wait_for(lambda: net.tcp_check(\"127.0.0.1\", %d, timeout=1s), timeout=5s) != true: boom()\n"
             "if \"127.0.0.1\" not in net.resolve(\"127.0.0.1\"): boom()\n", port, port);
    SabfState *S = sabf_new();
    CHECK(sabf_run(S, source) == SABF_OK);
    sabf_free(S);

    S = sabf_new();
    char item[32];
    snprintf(item, sizeof(item), "127.0.0.1:%d", port);
    CHECK(sabf_allow(S, SABF_ALLOW_NET, item) == SABF_OK);
    CHECK(sabf_allow(S, SABF_ALLOW_NET, "db.example.") == SABF_OK);
    CHECK(sabf_allow(S, SABF_ALLOW_NET, "[::1]:80") == SABF_OK);
    CHECK(sabf_allow(S, SABF_ALLOW_NET, "db:0") == SABF_ERROR);
    CHECK(sabf_allow(S, SABF_ALLOW_NET, "[::1]x") == SABF_ERROR);
    CHECK(sabf_run(S, source) == SABF_OK);  // resolve is allowed by any item with that host
    CHECK(sabf_run(S, "net.tcp_check(\"127.0.0.1\", 1)") == SABF_ERROR);
    CHECK(strcmp(sabf_error(S), "NotAllowedError: Not allowed to connect to 127.0.0.1:1 (see --allow-net) on line 1") == 0);
    CHECK(sabf_run(S, "net.tcp_check(\"DB.Example\", 5432, timeout=10ms)\nnet.tcp_check(\"[::1]\", 80, timeout=10ms)") == SABF_OK);
    CHECK(sabf_run(S, "net.resolve(\"localhost\")") == SABF_ERROR);
    CHECK(strcmp(sabf_error(S), "NotAllowedError: Not allowed to look up localhost (see --allow-net) on line 1") == 0);
    sabf_free(S);
    close(fd);
}

static void write_text(const char *dir, const char *name, const char *text) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    if (!f) return;
    fputs(text, f);
    fclose(f);
}

static void remove_file(const char *dir, const char *name) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    unlink(path);
}

static void test_modules(void) {
    char dir[] = "/tmp/sabf-api-modules-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    // lib's body counts its runs in the env dict, which every file shares
    write_text(dir, "lib.sab", "env[\"LIB_RUNS\"] = str(int(env.get(\"LIB_RUNS\", \"0\")) + 1)\nvalue = 41\n");
    write_text(dir, "flaky.sab", "env[\"FLAKY\"] = env.get(\"FLAKY\", \"\") + \"x\"\n"
                                 "if len(env[\"FLAKY\"]) == 1:\n    raise ValueError(\"first time\")\n");
    write_text(dir, "getargs.sab", "def get():\n    return sys.args\n");
    write_text(dir, "main.sab", "import lib\nif lib.value != 41 or __name__ != \"__main__\": boom()\n"
                                "here = __file__\n");
    char main_path[512], expected[600];
    snprintf(main_path, sizeof(main_path), "%s/main.sab", dir);

    SabfState *S = sabf_new();
    CHECK(sabf_run(S, "import lib") == SABF_ERROR);  // no directory: SABF_PATH isn't set by make test
    CHECK(strcmp(sabf_error(S), "ImportError: No module named 'lib' (no directory to look in: set SABF_PATH) "
                                "on line 1") == 0);
    CHECK(sabf_run_file(S, main_path) == SABF_OK);
    snprintf(expected, sizeof(expected), "if here != \"%s\" or env[\"LIB_RUNS\"] != \"1\": boom()", main_path);
    CHECK(sabf_run(S, expected) == SABF_OK);
    CHECK(sabf_run(S, "if __file__ != nil: boom()") == SABF_OK);

    // a later run on the state gets the same module, without running its body again
    CHECK(sabf_set_path(S, dir) == SABF_OK);
    CHECK(sabf_run(S, "import lib\nif lib.value != 41 or env[\"LIB_RUNS\"] != \"1\": boom()") == SABF_OK);

    // a module whose body failed runs again the next time it's imported
    CHECK(sabf_run(S, "import flaky") == SABF_ERROR);
    snprintf(expected, sizeof(expected), "ValueError: first time on line 3 in %s/flaky.sab", dir);
    CHECK(strcmp(sabf_error(S), expected) == 0);
    CHECK(sabf_run(S, "import flaky\nif env[\"FLAKY\"] != \"xx\": boom()") == SABF_OK);

    // a module that can't be loaded is tried again too
    write_text(dir, "later.sab", "x = (\n");
    CHECK(sabf_run(S, "import later") == SABF_ERROR);
    CHECK(strcmp(sabf_error_kind(S), "SyntaxError") == 0);
    write_text(dir, "later.sab", "x = 1\n");
    CHECK(sabf_run(S, "from later import x\nif x != 1: boom()") == SABF_OK);

    // sabf_set_args() reaches the sys modules see, even after the main script binds the name to something else
    const char *argv[] = {"web1"};
    CHECK(sabf_run(S, "sys = 5") == SABF_OK);
    CHECK(sabf_set_args(S, 1, argv) == SABF_OK);
    CHECK(sabf_run(S, "import getargs\nif getargs.get() != [\"web1\"] or sys != 5: boom()") == SABF_OK);

    CHECK(sabf_set_path(S, NULL) == SABF_OK);
    CHECK(sabf_run(S, "import later") == SABF_ERROR);  // every import searches; the cache is by real path
    snprintf(main_path, sizeof(main_path), "%s/missing.sab", dir);
    CHECK(sabf_run_file(S, main_path) == SABF_ERROR);
    CHECK(strcmp(sabf_error_kind(S), "FileNotFoundError") == 0);
    sabf_free(S);

    // SABF_PATH is read when the state is made; empty entries are skipped
    char path_var[600];
    snprintf(path_var, sizeof(path_var), "::%s", dir);
    setenv("SABF_PATH", path_var, 1);
    S = sabf_new();
    unsetenv("SABF_PATH");
    CHECK(sabf_run(S, "from lib import value\nif value != 41: boom()") == SABF_OK);
    sabf_free(S);

    remove_file(dir, "lib.sab");
    remove_file(dir, "flaky.sab");
    remove_file(dir, "main.sab");
    remove_file(dir, "later.sab");
    remove_file(dir, "getargs.sab");
    rmdir(dir);
}

// A new file gets 0666 less the umask, which fs reads without changing it (umask() would, for a moment)
static void test_umask(void) {
    char dir[] = "/tmp/sabf_api_umask_XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char script[200], path[100];
    snprintf(path, sizeof(path), "%s/new", dir);
    snprintf(script, sizeof(script), "fs.write(\"%s\", \"x\")", path);
    mode_t old = umask(0237);
    SabfState *S = sabf_new();
    CHECK(sabf_run(S, script) == SABF_OK);
    sabf_free(S);
    struct stat st;
    CHECK(stat(path, &st) == 0 && (st.st_mode & 07777) == 0440);
    CHECK(umask(old) == 0237);
    remove(path);
    rmdir(dir);
}

// run(input=) to commands that exit without reading it, in two threads at once. SIGPIPE was once ignored
// process-wide while feeding input, so one thread could restore the default while the other was writing (killing
// the process with SIGPIPE), or leave it ignored for good.
static bool sigpipe_blocked_here(void) {
    sigset_t now;
    pthread_sigmask(SIG_SETMASK, NULL, &now);
    return sigismember(&now, SIGPIPE);
}

static bool sigpipe_pending(void) {
    sigset_t pending;
    return sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE);
}

static void *feed_early_exits(void *result) {
    SabfState *S = sabf_new();
    int rc = sabf_run(S, "big = \"x\" * 1000000\n"
                         "for i in range(150):\n"
                         "    r = run([\"head\", \"-c\", \"1\"], input=big)\n"
                         "    if r.out != \"x\": boom()\n");
    if (rc != SABF_OK) fprintf(stderr, "%s\n", sabf_error(S));
    *(bool *)result = rc == SABF_OK && !sigpipe_blocked_here() && !sigpipe_pending();
    sabf_free(S);
    return NULL;
}

static void test_threads(void) {
    struct sigaction was, now;  // SIG_DFL, or SIG_IGN if inherited (as on GitHub's runners): left as it was
    CHECK(sigaction(SIGPIPE, NULL, &was) == 0);
    pthread_t threads[2];
    bool ok[2] = {false, false};
    for (int i = 0; i < 2; ++i) CHECK(pthread_create(&threads[i], NULL, feed_early_exits, &ok[i]) == 0);
    for (int i = 0; i < 2; ++i) pthread_join(threads[i], NULL);
    CHECK(ok[0] && ok[1]);
    CHECK(sigaction(SIGPIPE, NULL, &now) == 0 && now.sa_handler == was.sa_handler);

    // A SIGPIPE already pending (so blocked) is the caller's: it's still there afterwards, and still blocked
    sigset_t pipe_only, before;
    sigemptyset(&pipe_only);
    sigaddset(&pipe_only, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &pipe_only, &before);
    raise(SIGPIPE);
    SabfState *S = sabf_new();
    CHECK(sabf_run(S, "r = run([\"true\"], input=\"x\" * 1000000)") == SABF_OK);
    sabf_free(S);
    CHECK(sigpipe_pending() && sigpipe_blocked_here());
    struct timespec zero = {0, 0};
    CHECK(sigtimedwait(&pipe_only, NULL, &zero) == SIGPIPE);
    pthread_sigmask(SIG_SETMASK, &before, NULL);
}

// The filter main.c puts on a sandboxed script that can't start programs (src/lockdown.c), in a child since it can't
// be taken off again. Each call is one that fails with another error, or not at all, without the filter.
bool lockdown(void);

static bool refused(long result, int err) {
    return result == -1 && errno == err;
}

static void test_lockdown(void) {
#if defined(__x86_64__) || defined(__aarch64__)
    pid_t pid = fork();
    if (pid == 0) {
        failures = 0;
        CHECK(lockdown());
        // false, so that a program that does start fails the test with its exit status
        char *const args[] = {"false", NULL}, *const none[] = {NULL};
        CHECK(refused(execve("/bin/false", args, none), EPERM));
        CHECK(refused(syscall(SYS_execveat, AT_FDCWD, "/bin/false", args, none, 0), EPERM));
        CHECK(refused(syscall(SYS_unshare, 0L), EPERM));
        CHECK(refused(syscall(SYS_clone, 0x10000000L | SIGCHLD, 0L, 0L, 0L, 0L), EPERM));  // CLONE_NEWUSER
#ifdef SYS_clone3
        CHECK(refused(syscall(SYS_clone3, NULL, 0L), ENOSYS));
#endif
        CHECK(refused(ioctl(-1, TIOCSTI, "x"), EPERM));
#ifdef __x86_64__
        CHECK(refused(syscall(0x40000000L | SYS_getpid), EPERM));  // the x32 numbers
#endif
        // What a sandboxed script needs still works: files, sockets, parallel()
        int fd = open("/dev/null", O_RDWR | O_CLOEXEC), status = -1;
        CHECK(fd >= 0 && write(fd, "x", 1) == 1);
        CHECK(socket(AF_INET, SOCK_STREAM, 0) >= 0);
        pid_t child = fork();
        if (child == 0) _exit(refused(execve("/bin/false", args, none), EPERM) ? 7 : 1);  // and children have it too
        CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 7);
        _exit(failures ? 1 : 0);
    }
    int status = -1;
    CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
#endif
}

// Most modules in four threads at once, each with a state of its own: states share nothing. The results are checked
// here, and CI's ThreadSanitizer job looks for data they share after all. It runs first: something set up on first
// use and then kept would only show while no thread has used it yet.
static void *use_modules(void *result) {
    char dir[] = "/tmp/sabf_api_threads_XXXXXX", setup[100];
    if (!mkdtemp(dir)) return NULL;
    snprintf(setup, sizeof(setup), "path = \"%s/file\"", dir);
    SabfState *S = sabf_new();
    sabf_set_memory_limit(S, 64 * 1024 * 1024);
    int rc = sabf_run(S, setup);
    if (rc == SABF_OK)
        rc = sabf_run(S,
            "def check(ok, what):\n"
            "    if not ok: raise ValueError(what)\n"
            "for i in range(5):\n"
            "    data = json.parse(json.text({\"a\": [1, 2.5, nil, true], \"b\": \"\\u00e9\"}))\n"
            "    check(data[\"a\"][1] == 2.5 and data[\"b\"].upper() == \"\\u00c9\", \"json\")\n"
            "    check(f\"{1 / 3:.4f} {1e300}\" == \"0.3333 1e+300\", \"floats\")\n"
            "    check(re.sub(r\"(\\w+)@(\\w+)\", r\"\\2\", \"root@host ok\") == \"host ok\", \"re\")\n"
            "    t = time.at(2026, 1, 1, 9, zone=\"Asia/Kolkata\")\n"
            "    check(str(t) == \"2026-01-01T09:00:00+05:30\" and time.now().year > 2000, \"time\")\n"
            "    check(template.render(\"{% for x in xs %}{{ x }},{% endfor %}\", {\"xs\": [1, 2]}) == \"1,2,\", \"template\")\n"
            "    check(struct.unpack(\">HI\", struct.pack(\">HI\", 7, 9))[1] == 9, \"struct\")\n"
            "    check(net.ip(\"10.0.0.1\").is_private, \"net\")\n"
            "    fs.write(path, \"text\")\n"
            "    check(fs.read(path) == \"text\" and crypto.hash_file(path) == crypto.sha256(\"text\"), \"fs\")\n"
            "    key = crypto.age_keygen()\n"
            "    secret = crypto.encrypt(\"data\", recipients=key[\"recipient\"])\n"
            "    check(crypto.decrypt(secret, identities=key[\"identity\"]) == b\"data\", \"age\")\n"
            "    check(crypto.password_verify(\"pw\", crypto.password_hash(\"pw\", cost=4)), \"password\")\n"
            "    check(len(crypto.uuid4()) == 36, \"uuid4\")\n"
            "    check(run(\"echo\", \"hi\").out == \"hi\\n\", \"run\")\n"
            "    check(parallel(lambda n: n * 2, [3, 1, 2]) == [6, 2, 4], \"parallel\")\n"
            "    try:\n"
            "        1 // 0\n"
            "    except ZeroDivisionError as e:\n"
            "        check(\"zero\" in str(e), \"except\")\n");
    if (rc != SABF_OK) fprintf(stderr, "%s\n", sabf_error(S));
    *(bool *)result = rc == SABF_OK;
    sabf_free(S);
    char path[100];
    snprintf(path, sizeof(path), "%s/file", dir);
    remove(path);
    rmdir(dir);
    return NULL;
}

static void test_modules_in_threads(void) {
    pthread_t threads[4];
    bool ok[4] = {false, false, false, false};
    for (int i = 0; i < 4; ++i) CHECK(pthread_create(&threads[i], NULL, use_modules, &ok[i]) == 0);
    for (int i = 0; i < 4; ++i) pthread_join(threads[i], NULL);
    for (int i = 0; i < 4; ++i) CHECK(ok[i]);
}

#ifndef SABF_CORE
// HTTPS in two threads at once, against test/http/server.py. Every TLS 1.3 handshake puts keys in Mbed TLS's global
// PSA key slots, which are only locked when it's built with MBEDTLS_THREADING_C.
static int https_port;

static void *https_requests(void *result) {
    char script[300];
    snprintf(script, sizeof(script),
             "for i in range(40):\n"
             "    if http.get(\"https://localhost:%d/status/200\", ca=\"test/http/ca.pem\").status != 200: boom()\n",
             https_port);
    SabfState *S = sabf_new();
    int rc = sabf_run(S, script);
    if (rc != SABF_OK) fprintf(stderr, "%s\n", sabf_error(S));
    *(bool *)result = rc == SABF_OK;
    sabf_free(S);
    return NULL;
}

static void test_threaded_https(void) {
    if (system("command -v python3 >/dev/null 2>&1") != 0) {
        printf("api_test: skipped HTTPS in threads (no python3)\n");
        return;
    }
    char dir[] = "/tmp/sabf_api_https_XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char script[400], path[100], text[200] = "";
    snprintf(script, sizeof(script),
             "run(\"sh\", \"-c\", \"python3 test/http/server.py \\\"$0\\\" >/dev/null 2>&1 &\", \"%s\")\n"
             "wait_for(lambda: fs.exists(\"%s/ports\"), timeout=20s, interval=0.05, what=\"the test server\")\n",
             dir, dir);
    SabfState *S = sabf_new();
    CHECK(sabf_run(S, script) == SABF_OK);
    sabf_free(S);
    snprintf(path, sizeof(path), "%s/ports", dir);
    FILE *f = fopen(path, "r");
    if (f) {
        size_t n = fread(text, 1, sizeof(text) - 1, f);
        text[n] = '\0';
        fclose(f);
    }
    const char *at = strstr(text, "\"https\": ");
    https_port = at ? atoi(at + 9) : 0;
    CHECK(https_port > 0);
    if (https_port > 0) {
        pthread_t threads[2];
        bool ok[2] = {false, false};
        for (int i = 0; i < 2; ++i) CHECK(pthread_create(&threads[i], NULL, https_requests, &ok[i]) == 0);
        for (int i = 0; i < 2; ++i) pthread_join(threads[i], NULL);
        CHECK(ok[0] && ok[1]);
    }
    snprintf(path, sizeof(path), "%s/pid", dir);
    f = fopen(path, "r");
    int pid = 0;
    if (f) {
        size_t n = fread(text, 1, sizeof(text) - 1, f);
        text[n] = '\0';
        pid = atoi(text);
        fclose(f);
    }
    if (pid > 0) kill(pid, SIGTERM);
    remove_file(dir, "ports");
    remove_file(dir, "pid");
    remove_file(dir, "http.sock");
    rmdir(dir);
}
#endif

int main(void) {
    setenv("TZDIR", "test/zoneinfo", 1);  // as run_tests.sh: Alpine has no zone files of its own
    test_modules_in_threads();
    test_lockdown();
    test_separate_states();
    test_globals_persist_and_errors_recover();
    test_syntax_error_runs_nothing();
    test_memory_limit();
    test_memory_error_caught_when_full();
    test_full_memory_next_run();
    test_template_cache_limit();
    test_command_output_limit();
    test_file_read_limit();
    test_shared_limit();
    test_signals_given_back();
    test_crypto_memory_limit();
    test_functions_outlive_their_run();
    test_exit_and_args();
    test_permissions();
    test_dry_run_and_audit();
    test_tcp_check();
    test_modules();
    test_umask();
    test_threads();
#ifndef SABF_CORE
    test_threaded_https();
#endif
    if (failures) {
        fprintf(stderr, "api_test: %d check(s) failed\n", failures);
        return 1;
    }
    printf("api_test: all checks passed\n");
    return 0;
}
