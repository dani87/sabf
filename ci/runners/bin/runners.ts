// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

/**
 * SABF's CI runners: one stack, `SabfRunners`, in the account of the credentials that deploy it.
 *
 *   cd ci/runners && npm ci && npm run deploy
 *
 * See `lib/runner-stack.ts` for what it builds and `README.md` for the one parameter to create first.
 */

import { App } from "aws-cdk-lib";

import { RUNNER_POOLS, RunnerStack } from "../lib/runner-stack.js";

const account = process.env["CDK_DEFAULT_ACCOUNT"];
if (account === undefined) throw new Error("no AWS account: run through the cdk CLI with credentials for the account to deploy to");

const app = new App();

new RunnerStack(app, "SabfRunners", {
  env: { account, region: "eu-west-1" },
  repository: "dani87/sabf",
  pools: RUNNER_POOLS,
  tokenParameter: "/sabf/ci/github-token",
  registrationParameter: "/sabf/ci/runner-registration-token",
  // Long enough to span the gaps between one run's jobs, and a merge after a pull request's run.
  idleMinutes: 10,
  // Past a job's own six-hour limit nothing legitimate is still running.
  maxHours: 6,
  availabilityZone: "eu-west-1a",
  description: "SABF's self-hosted CI runners: Spot instances launched per burst of jobs, gone when idle",
});
