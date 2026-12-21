CC = gcc
CFLAGS = -Wall -std=c99 -O2
CPPFLAGS = -Iinclude
LDFLAGS =
LDLIBS = -lm
# What `sabf --version` prints: the release workflow passes the tag; local builds describe the checkout.
VERSION ?= $(or $(shell git describe --tags --always --dirty 2>/dev/null),unknown)

LIB_SRC = src/api.c src/lexer.c src/parser.c src/resolve.c src/interp.c src/value.c src/dtoa.c src/dict.c src/strings.c src/unicode.c src/process.c src/parallel.c src/fs.c src/json.c src/regex.c src/re.c src/time.c src/net.c src/http.c src/ip.c src/fw.c src/nflog.c src/conntrack.c src/netinfo.c src/netcfg.c src/confirm.c src/dbus.c src/systemd.c src/journal.c src/window.c src/shared.c src/events.c src/args.c src/template.c src/diff.c src/binary.c src/crypto.c src/age.c src/serve.c src/spoe.c src/module.c src/guard.c src/memory.c
HDR = $(wildcard include/*.h) src/unicode_tables.h

# `make MODULES=core`: without the system-administration modules (fw, net's netlink functions, systemd, journal),
# http and TLS, and serve, for embedding. Their names stay and raise ImportError when used.
MODULES ?= all
CORE_LEFT_OUT = fw nflog conntrack netinfo netcfg confirm dbus systemd journal http serve spoe
ifeq ($(MODULES),core)
LIB_SRC := $(filter-out $(patsubst %,src/%.c,$(CORE_LEFT_OUT)),$(LIB_SRC))
CPPFLAGS += -DSABF_CORE
else ifneq ($(MODULES),all)
$(error MODULES is all (the default) or core)
endif

# Size and speed. The files below run once per script, or mostly wait on the kernel, the network or fork(), so
# they're built for size: COLD_FLAGS comes after CFLAGS. The rest keep CFLAGS' level. BUILD_FLAGS apply to every
# object, Mbed TLS's too: no unwind tables (errors are longjmp), a section per function and variable so that
# LINK_FLAGS can drop the unused ones, and LTO, which inlines the small helpers across files. dtoa is hot but small
# enough at -Os: still 3x snprintf's speed, for half the size -O2 gives it (4 KB instead of 8).
COLD = main api lexer parser resolve process guard args fw nflog conntrack netinfo netcfg confirm dbus systemd net \
       window events http parallel journal diff module dtoa crypto age lockdown
COLD_FLAGS = -Os
BUILD_FLAGS = -fno-asynchronous-unwind-tables -fno-unwind-tables -ffunction-sections -fdata-sections -flto=auto
LINK_FLAGS = -Wl,--gc-sections
LIB_OBJ = $(patsubst src/%.c,build/%.o,$(LIB_SRC))
flags_for = $(CFLAGS) $(BUILD_FLAGS) $(if $(filter $(1),$(COLD)),$(COLD_FLAGS))

# Mbed TLS (third_party/mbedtls, trimmed to what an HTTPS client and the crypto namespace need), built for size with
# our CFLAGS minus the warning flags: -Werror is for our code. -isystem keeps its headers quiet in ours too. Its
# objects are linked directly: an archive of LTO objects would need gcc-ar or llvm-ar. The core build takes only
# what crypto.c and age.c use. MD5 and SHA-1 are for crypto.c only: they're switched on for their own two objects,
# so the TLS configuration (and what a TLS peer may use) stays without them.
TLS_DIR = third_party/mbedtls
TLS_CORE = sha256 sha512 sha1 md5 platform_util chacha20 poly1305 chachapoly ecp ecp_curves bignum bignum_core \
           constant_time
TLS_OBJ = $(if $(filter core,$(MODULES)),$(patsubst %,build/mbedtls/%.o,$(TLS_CORE)),$(patsubst $(TLS_DIR)/library/%.c,build/mbedtls/%.o,$(wildcard $(TLS_DIR)/library/*.c)))
TLS_CFLAGS = $(filter-out -W%,$(CFLAGS)) -w $(COLD_FLAGS) $(BUILD_FLAGS)
TLS_CPPFLAGS = -isystem $(TLS_DIR)/include -DMBEDTLS_CONFIG_FILE='"sabf_mbedtls_config.h"' \
               $(if $(filter core,$(MODULES)),-DSABF_CORE)
build/mbedtls/md5.o: TLS_CPPFLAGS += -DMBEDTLS_MD5_C
build/mbedtls/sha1.o: TLS_CPPFLAGS += -DMBEDTLS_SHA1_C

# lockdown.c is the command's, not the library's; api_test tests it
sabf: build/main.o build/lockdown.o $(LIB_OBJ) $(TLS_OBJ)
	$(CC) $(CFLAGS) $(BUILD_FLAGS) $(LINK_FLAGS) -o $@ $^ $(LDFLAGS) $(LDLIBS)

api_test: build/api_test.o build/lockdown.o $(LIB_OBJ) $(TLS_OBJ)
	$(CC) $(CFLAGS) $(BUILD_FLAGS) $(LINK_FLAGS) -pthread -o $@ $^ $(LDFLAGS) $(LDLIBS)

# libsabf.a, for embedding (docs/embedding.md): the library's objects and Mbed TLS's linked into one object with
# the link-time optimization done, so any compiler and linker can use it, and only include/sabf.h's functions left
# global, so the interpreter's own names can't clash with a program's.
API_NAMES = ${shell sed -n 's/^[a-zA-Z].*[ *]\(sabf_[a-z_]*\)(.*/\1/p' include/sabf.h}
OBJCOPY = objcopy
# gcc keeps LTO code in a -r link unless told not to; clang has no such option and emits machine code anyway
NOLTO_REL = ${shell $(CC) -flinker-output=nolto-rel -E -x c /dev/null >/dev/null 2>&1 && echo -flinker-output=nolto-rel}
libsabf.a: $(LIB_OBJ) $(TLS_OBJ) include/sabf.h
	$(CC) $(CFLAGS) $(BUILD_FLAGS) -r $(NOLTO_REL) -o build/libsabf.o $(LIB_OBJ) $(TLS_OBJ)
	$(OBJCOPY) $(patsubst %,--keep-global-symbol=%,$(API_NAMES)) build/libsabf.o
	rm -f $@
	$(AR) rcs $@ build/libsabf.o

inventory: build/inventory.o $(LIB_OBJ) $(TLS_OBJ)
	$(CC) $(CFLAGS) $(BUILD_FLAGS) $(LINK_FLAGS) -o $@ $^ $(LDFLAGS) $(LDLIBS)

# Every object depends on every header and on the flags it was built with (a stamp file that changes only
# when they do), so changing a struct or switching to a sanitizer build rebuilds what it must
build/main.o: src/main.c $(HDR) build/flags build/version
	$(CC) $(CPPFLAGS) $(TLS_CPPFLAGS) -DSABF_VERSION='"$(VERSION)"' $(call flags_for,main) -c $< -o $@

build/%.o: src/%.c $(HDR) build/flags
	$(CC) $(CPPFLAGS) $(TLS_CPPFLAGS) $(call flags_for,$*) -c $< -o $@

build/api_test.o: test/api_test.c $(HDR) build/flags
	$(CC) $(CPPFLAGS) $(TLS_CPPFLAGS) $(CFLAGS) $(BUILD_FLAGS) -pthread -c $< -o $@

build/inventory.o: tools/inventory.c $(HDR) build/flags
	$(CC) $(CPPFLAGS) $(TLS_CPPFLAGS) $(CFLAGS) $(BUILD_FLAGS) -c $< -o $@

build/mbedtls/%.o: $(TLS_DIR)/library/%.c build/mbedtls/flags $(wildcard $(TLS_DIR)/include/*.h)
	$(CC) $(TLS_CPPFLAGS) $(TLS_CFLAGS) -c $< -o $@

build/flags: FORCE
	@mkdir -p build
	@echo '$(CC) $(CPPFLAGS) $(CFLAGS) $(BUILD_FLAGS) $(COLD_FLAGS) $(COLD)' | cmp -s - $@ || \
	 echo '$(CC) $(CPPFLAGS) $(CFLAGS) $(BUILD_FLAGS) $(COLD_FLAGS) $(COLD)' > $@

build/version: FORCE
	@mkdir -p build
	@echo '$(VERSION)' | cmp -s - $@ || echo '$(VERSION)' > $@

build/mbedtls/flags: FORCE
	@mkdir -p build/mbedtls
	@echo '$(CC) $(TLS_CPPFLAGS) $(TLS_CFLAGS)' | cmp -s - $@ || echo '$(CC) $(TLS_CPPFLAGS) $(TLS_CFLAGS)' > $@

# tools/doctest.py compiles the C examples in docs/embedding.md with these: against libsabf.a, as a program would
test: export SABF_EMBED_CC = $(CC) $(CPPFLAGS) $(CFLAGS) $(LINK_FLAGS) -pthread
test: export SABF_EMBED_LIBS = libsabf.a $(LDFLAGS) $(LDLIBS)
test: sabf api_test libsabf.a
	./run_tests.sh
	./api_test

clean:
	rm -f sabf api_test inventory libsabf.a
	rm -rf build

FORCE:
.PHONY: test clean FORCE
