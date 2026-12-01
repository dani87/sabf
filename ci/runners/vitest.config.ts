// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    environment: "node",
    // CDK synthesis is slow.
    testTimeout: 60_000,
    // The stack pins its availability zone on purpose.
    onConsoleLog: (log) => (/Avoid hardcoding availability zones|A copy of this report can be found in/.test(log) ? false : undefined),
  },
});
