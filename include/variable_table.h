// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

#ifndef VARIABLE_TABLE_H
#define VARIABLE_TABLE_H

#include "lang.h"

void set_var(const char* name, Value value);
Value get_var(const char* name);
int has_var(const char* name);

#endif // VARIABLE_TABLE_H
