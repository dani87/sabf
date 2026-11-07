CC = gcc
CFLAGS = -Wall -std=c99 -O2
CPPFLAGS = -Iinclude
LDFLAGS =
LDLIBS = -lm
# What `sabf --version` prints: the release workflow passes the tag; local builds describe the checkout.
VERSION ?= $(or $(shell git describe --tags --always --dirty 2>/dev/null),unknown)

LIB_SRC = src/api.c src/lexer.c src/parser.c src/resolve.c src/interp.c src/value.c src/dict.c src/strings.c src/unicode.c src/process.c src/parallel.c src/fs.c src/json.c src/regex.c src/re.c src/time.c src/net.c src/http.c src/ip.c src/fw.c src/nflog.c src/conntrack.c src/netinfo.c src/netcfg.c src/confirm.c src/dbus.c src/systemd.c src/journal.c src/window.c src/args.c src/template.c src/diff.c src/binary.c src/serve.c src/spoe.c src/module.c src/guard.c src/memory.c
SRC = src/main.c $(LIB_SRC)
HDR = $(wildcard include/*.h) src/unicode_tables.h

# Mbed TLS (third_party/mbedtls, trimmed to what an HTTPS client needs) is built into its own archive with our
# CFLAGS minus the warning flags: -Werror is for our code. -isystem keeps its headers quiet in ours too. A
# change of compiler or flags (say, a sanitizer build) rebuilds it, through the flags file.
TLS_DIR = third_party/mbedtls
TLS_OBJ = $(patsubst $(TLS_DIR)/library/%.c,build/mbedtls/%.o,$(wildcard $(TLS_DIR)/library/*.c))
TLS_LIB = build/libmbedtls.a
TLS_CFLAGS = $(filter-out -W%,$(CFLAGS)) -w
TLS_CPPFLAGS = -isystem $(TLS_DIR)/include -DMBEDTLS_CONFIG_FILE='"sabf_mbedtls_config.h"'

sabf: $(SRC) $(HDR) $(TLS_LIB)
	$(CC) $(CPPFLAGS) $(TLS_CPPFLAGS) -DSABF_VERSION='"$(VERSION)"' $(CFLAGS) -o sabf $(SRC) $(TLS_LIB) $(LDFLAGS) $(LDLIBS)

api_test: test/api_test.c $(LIB_SRC) $(HDR) $(TLS_LIB)
	$(CC) $(CPPFLAGS) $(TLS_CPPFLAGS) $(CFLAGS) -o api_test test/api_test.c $(LIB_SRC) $(TLS_LIB) $(LDFLAGS) $(LDLIBS)

build/mbedtls/flags: FORCE
	@mkdir -p build/mbedtls
	@echo '$(CC) $(TLS_CFLAGS)' | cmp -s - $@ || echo '$(CC) $(TLS_CFLAGS)' > $@

build/mbedtls/%.o: $(TLS_DIR)/library/%.c build/mbedtls/flags $(wildcard $(TLS_DIR)/include/*.h)
	$(CC) $(TLS_CPPFLAGS) $(TLS_CFLAGS) -c $< -o $@

$(TLS_LIB): $(TLS_OBJ)
	rm -f $@
	$(AR) rcs $@ $(TLS_OBJ)

test: sabf api_test
	./run_tests.sh
	./api_test

clean:
	rm -f sabf api_test
	rm -rf build

FORCE:
.PHONY: test clean FORCE
