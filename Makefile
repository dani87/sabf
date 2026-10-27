CC = gcc
CFLAGS = -Wall -std=c99
CPPFLAGS = -Iinclude
LDFLAGS =
LDLIBS = -lm

SRC = src/main.c src/value.c src/lexer.c src/eval.c src/variable_table.c
HDR = $(wildcard include/*.h)

sabf: $(SRC) $(HDR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o sabf $(SRC) $(LDFLAGS) $(LDLIBS)

test: sabf
	./run_tests.sh

clean:
	rm -f sabf

.PHONY: test clean
