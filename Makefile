CC = gcc
CFLAGS = -Wall -std=c99 -Iinclude

SRC = src/main.c src/value.c src/lexer.c src/eval.c src/variable_table.c
HDR = $(wildcard include/*.h)
OBJ = $(SRC:.c=.o)

sabf: $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o sabf $(SRC) -lm

test: sabf
	./run_tests.sh

clean:
	rm -f sabf

.PHONY: test clean
