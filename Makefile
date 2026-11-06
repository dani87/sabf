CC = gcc
CFLAGS = -Wall -std=c99 -O2
CPPFLAGS = -Iinclude
LDFLAGS =
LDLIBS = -lm
# What `sabf --version` prints: the release workflow passes the tag; local builds describe the checkout.
VERSION ?= $(or $(shell git describe --tags --always --dirty 2>/dev/null),unknown)

LIB_SRC = src/api.c src/lexer.c src/parser.c src/resolve.c src/interp.c src/value.c src/dict.c src/strings.c src/unicode.c src/process.c src/parallel.c src/fs.c src/json.c src/regex.c src/re.c src/time.c src/net.c src/ip.c src/fw.c src/nflog.c src/conntrack.c src/netinfo.c src/netcfg.c src/confirm.c src/dbus.c src/systemd.c src/journal.c src/window.c src/args.c src/guard.c src/memory.c
SRC = src/main.c $(LIB_SRC)
HDR = $(wildcard include/*.h) src/unicode_tables.h

sabf: $(SRC) $(HDR)
	$(CC) $(CPPFLAGS) -DSABF_VERSION='"$(VERSION)"' $(CFLAGS) -o sabf $(SRC) $(LDFLAGS) $(LDLIBS)

api_test: test/api_test.c $(LIB_SRC) $(HDR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o api_test test/api_test.c $(LIB_SRC) $(LDFLAGS) $(LDLIBS)

test: sabf api_test
	./run_tests.sh
	./api_test

clean:
	rm -f sabf api_test

.PHONY: test clean
