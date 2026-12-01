// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

/**
 * The function that launches a runner when a job is waiting for one.
 *
 *   every minute → queued jobs (GitHub API) → labels a pool serves → no live instance for that label?
 *     → a registration token into Parameter Store → RunInstances from the pool's launch template: Spot in each of the
 *       pool's instance types in turn, else on-demand
 *     → offline runners whose instance is gone are deleted from the repository (or held while GitHub still has a
 *       job on one)
 *
 * ## Why a fresh instance per burst
 *
 * A runner launched for the jobs waiting now and terminated when it falls idle costs nothing in between — not even a
 * disk — and is a clean machine every time, which matters for a box that runs every branch's code. It also makes
 * Spot safe: a one-time request ends with its instance. A stopped-and-restarted Spot instance needs a persistent
 * request instead, and that request outlives the instance CloudFormation replaces or deletes, launching new ones
 * outside the stack. The price is the install on each boot (`runner-host.ts`), a couple of minutes.
 *
 * Spot first, in the pool's own type and then each alternative of the same size: Spot capacity runs out one type in
 * one zone at a time, and the next type usually has it. Only when none has, on-demand, so a job never waits on the
 * market. Every refusal is logged with its type, so a run that waited shows why. An interruption mid-job fails that
 * job (re-run it); with jobs of minutes that is rare.
 *
 * ## Why a sweep and not a webhook
 *
 * A webhook needs a public endpoint, a shared secret and a handler for GitHub's ten-second delivery timeout, and it
 * misses the job queued while an idle runner was shutting down: no second event ever comes. A sweep asks what is
 * waiting, so it sees that job a minute later. Three or four API calls a minute is far inside the token's limit.
 *
 * ## Why the function mints the registration token
 *
 * The personal access token can administer the repository. The runners run branch code, so they never see it:
 * the function holds it, and hands an instance only a registration token — valid for an hour, good for nothing but
 * registering a runner — in a parameter the instance can read. One token per sweep, shared by every pool it launches.
 *
 * ## Source
 *
 * Plain CommonJS with no dependencies but the AWS SDK the Lambda runtime provides, so there is nothing to bundle. The
 * tests run this exact text in a VM with the SDK and `fetch` replaced, so what is tested is what deploys.
 */

export const SWEEP_SOURCE = String.raw`
const { EC2Client, DescribeInstancesCommand, RunInstancesCommand } = require("@aws-sdk/client-ec2");
const { SSMClient, GetParameterCommand, PutParameterCommand } = require("@aws-sdk/client-ssm");
const ec2 = new EC2Client({});
const ssm = new SSMClient({});
const { REPOSITORY, POOLS, SUBNET, TOKEN_PARAMETER, REGISTRATION_PARAMETER, LABEL_TAG } = process.env;
// label → { template: launch template id, spot: the instance types Spot is asked for, in order }
const pools = JSON.parse(POOLS);
// The Spot refusals on-demand can still satisfy.
const NO_SPOT = new Set(["InsufficientInstanceCapacity", "SpotMaxPriceTooLow", "MaxSpotInstanceCountExceeded"]);
let token;

// A status in "expected" is returned to the caller rather than thrown.
async function github(path, init, expected) {
  if (token === undefined) {
    const out = await ssm.send(new GetParameterCommand({ Name: TOKEN_PARAMETER, WithDecryption: true }));
    token = out.Parameter.Value;
  }
  const response = await fetch("https://api.github.com/repos/" + REPOSITORY + path, {
    ...init,
    headers: {
      authorization: "Bearer " + token,
      accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28",
      "user-agent": "sabf-runner-sweep",
    },
  });
  // A refused token is read again next time: a rotated one is picked up without waiting for a cold start.
  if (response.status === 401) token = undefined;
  if (expected !== undefined && expected.includes(response.status)) return response.status;
  if (!response.ok) throw new Error("GitHub " + path + " answered " + response.status);
  return response.status === 204 ? null : response.json();
}

// Every run that has not completed, whatever GitHub calls its state. An unfinished run is in_progress, queued,
// requested, waiting or pending (docs.github.com/en/rest/actions/workflow-runs, read 2026-11-03), and a run left in
// pending after a concurrency cancellation once held a queued job for hours while the sweep asked only for queued and
// in_progress runs. The latest 100 runs: far more than this repository starts between two sweeps.
async function waiting() {
  const labels = new Set();
  const runs = await github("/actions/runs?per_page=100");
  for (const run of runs.workflow_runs) {
    if (run.status === "completed") continue;
    const jobs = await github("/actions/runs/" + run.id + "/jobs?filter=latest&per_page=100");
    for (const job of jobs.jobs) {
      if (job.status !== "queued") continue;
      for (const label of job.labels) if (Object.hasOwn(pools, label)) labels.add(label);
    }
  }
  return labels;
}

// The runner instances that are, or are about to be, able to take a job.
async function live() {
  const out = await ec2.send(new DescribeInstancesCommand({
    Filters: [
      { Name: "tag-key", Values: [LABEL_TAG] },
      { Name: "instance-state-name", Values: ["pending", "running"] },
    ],
  }));
  const labels = new Set();
  const ids = new Set();
  for (const reservation of out.Reservations ?? []) {
    for (const instance of reservation.Instances ?? []) {
      ids.add(instance.InstanceId);
      const tag = (instance.Tags ?? []).find((entry) => entry.Key === LABEL_TAG);
      if (tag) labels.add(tag.Value);
    }
  }
  return { labels, ids };
}

// The Spot refusals of this sweep, as label:type:reason.
async function launch(label, refused) {
  const request = {
    LaunchTemplate: { LaunchTemplateId: pools[label].template, Version: "$Latest" },
    // The runners' own subnet; without it EC2 would pick the default VPC's.
    SubnetId: SUBNET,
    MinCount: 1,
    MaxCount: 1,
    TagSpecifications: [{
      ResourceType: "instance",
      Tags: [{ Key: LABEL_TAG, Value: label }, { Key: "Name", Value: "sabf-runner/" + label }],
    }],
  };
  for (const type of pools[label].spot) {
    try {
      await ec2.send(new RunInstancesCommand({
        ...request,
        InstanceType: type,
        InstanceMarketOptions: { MarketType: "spot", SpotOptions: { SpotInstanceType: "one-time", InstanceInterruptionBehavior: "terminate" } },
      }));
      return "spot:" + type;
    } catch (error) {
      if (!NO_SPOT.has(error.name)) throw error;
      refused.push(label + ":" + type + ":" + error.name);
    }
  }
  // The launch template's own type.
  await ec2.send(new RunInstancesCommand(request));
  return "on-demand";
}

// Runners are named <label>-<instance id>-<slot>; once the instance is gone its runners are only clutter.
// Two refusals are not failures. 422: GitHub still has a job on the runner — its instance died mid-job (a Spot
// interruption) and GitHub has not yet failed that job; it is held and tried again next minute. 404: another
// invocation (a retry, an overlapping minute) deleted it first. Throwing on either would abort the sweep at the first
// such runner, leaving every one after it, every minute, until GitHub let go.
async function tidy(ids) {
  const listed = await github("/actions/runners?per_page=100");
  const removed = [];
  const held = [];
  for (const runner of listed.runners) {
    const name = /^(.+)-(i-[0-9a-f]+)-\d+$/.exec(runner.name);
    if (runner.status !== "offline" || !name || !Object.hasOwn(pools, name[1]) || ids.has(name[2])) continue;
    const refused = await github("/actions/runners/" + runner.id, { method: "DELETE" }, [404, 422]);
    if (refused === 422) held.push(runner.name);
    else if (refused !== 404) removed.push(runner.name);
  }
  return { removed, held };
}

exports.handler = async () => {
  const labels = [...(await waiting())].sort();
  const { labels: running, ids } = await live();
  const launched = [];
  const refused = [];
  let registration;
  for (const label of labels) {
    if (running.has(label)) continue;
    if (registration === undefined) {
      registration = (await github("/actions/runners/registration-token", { method: "POST" })).token;
      await ssm.send(new PutParameterCommand({
        Name: REGISTRATION_PARAMETER, Value: registration, Type: "SecureString", Overwrite: true,
      }));
    }
    try {
      launched.push(label + ":" + (await launch(label, refused)));
    } catch (error) {
      // On-demand refused too (a vCPU quota, say): the Spot refusals before it are why a job is still waiting.
      if (refused.length > 0) console.log(JSON.stringify({ waiting: labels, launched, refused }));
      throw error;
    }
  }
  const { removed, held } = await tidy(ids);
  if (labels.length > 0 || removed.length > 0 || held.length > 0) {
    console.log(JSON.stringify({ waiting: labels, launched, refused, removed, held }));
  }
  return { waiting: labels, launched, refused, removed, held };
};
`;
