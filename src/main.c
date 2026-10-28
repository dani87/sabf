// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

/*
 * SABF Language - Minimal Python-like Language (Prototype)
 * Entry point for interpreting .sab files
 */

#include <stdio.h>
#include <stdlib.h>
#include "lang.h"
#include "eval.h"

// -------- Main File Loader --------
char *read_file(const char *filename) {
    FILE *f = fopen(filename, "rb");
    if (!f) { perror("fopen"); exit(1); }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    rewind(f);

    char *buffer = malloc(size + 1);
    if (!buffer) { perror("malloc"); exit(1); }
    if (size < 0 || fread(buffer, 1, size, f) != (size_t)size) {
        fprintf(stderr, "Failed to read %s\n", filename);
        exit(1);
    }
    buffer[size] = '\0';
    fclose(f);
    return buffer;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s file.sab\n", argv[0]);
        return 1;
    }
    char *code = read_file(argv[1]);
    interpret(code);
    free(code);
    return 0;
}
