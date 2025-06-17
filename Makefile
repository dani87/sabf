CC = gcc
CFLAGS = -Wall -std=c99 -Iinclude

SRC = src/main.c src/value.c src/lexer.c src/eval.c src/variable_table.c
OBJ = $(SRC:.c=.o)

sabf: $(SRC)
	$(CC) $(CFLAGS) -o sabf $(SRC) -lm

clean:
	rm -f sabf
