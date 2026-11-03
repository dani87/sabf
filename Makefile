CC = gcc
CFLAGS = -Wall -std=c99 -O2
CPPFLAGS = -Iinclude
LDFLAGS =
LDLIBS = -lm

LIB_SRC = src/api.c src/lexer.c src/parser.c src/resolve.c src/interp.c src/value.c src/dict.c src/strings.c src/unicode.c src/process.c src/fs.c src/json.c src/regex.c src/re.c src/guard.c src/memory.c
SRC = src/main.c $(LIB_SRC)
HDR = $(wildcard include/*.h) src/unicode_tables.h

sabf: $(SRC) $(HDR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o sabf $(SRC) $(LDFLAGS) $(LDLIBS)

api_test: test/api_test.c $(LIB_SRC) $(HDR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o api_test test/api_test.c $(LIB_SRC) $(LDFLAGS) $(LDLIBS)

test: sabf api_test
	./run_tests.sh
	./api_test

clean:
	rm -f sabf api_test

.PHONY: test clean
