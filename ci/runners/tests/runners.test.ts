// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

/**
 * The CI runners (`lib/runner-stack.ts`): what the stack grants, what the sweep launches, and what the host runs.
 *
 * The sweep is tested as the text that deploys — `SWEEP_SOURCE` run in a VM with the AWS SDK and `fetch` replaced —
 * so a test cannot pass against a copy that differs from the function CloudFormation receives.
 */

import { execFileSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runInNewContext } from "node:vm";

import { App } from "aws-cdk-lib";
import { Match, Template } from "aws-cdk-lib/assertions";
import { describe, expect, it } from "vitest";

import { runnerUserData, type RunnerHost } from "../lib/runner-host.js";
import { RUNNER_LABEL_TAG, RUNNER_POOLS, RunnerStack, type RunnerStackProps } from "../lib/runner-stack.js";
import { SWEEP_SOURCE } from "../lib/runner-sweep.js";

const REPOSITORY = "dani87/sabf";
const TOKEN = "/sabf/ci/github-token";
const REGISTRATION = "/sabf/ci/runner-registration-token";

const PROPS: RunnerStackProps = {
  env: { account: "111122223333", region: "eu-west-1" },
  repository: REPOSITORY,
  pools: RUNNER_POOLS,
  tokenParameter: TOKEN,
  registrationParameter: REGISTRATION,
  idleMinutes: 10,
  maxHours: 6,
  availabilityZone: "eu-west-1a",
};

const pool = (label: string) => RUNNER_POOLS.find((entry) => entry.label === label)!;

interface Statement {
  Action: string | string[];
  Resource: unknown;
  Condition?: Record<string, Record<string, unknown>>;
}

describe("the runner stack", () => {
  const template = Template.fromStack(new RunnerStack(new App(), "SabfRunners", PROPS));
  const policies = Object.values(template.findResources("AWS::IAM::Policy"));
  const policyOf = (role: string) => policies.find((policy) => JSON.stringify(policy.Properties.Roles).includes(role))!;
  const sweepStatements = policyOf("SweepServiceRole").Properties.PolicyDocument.Statement as Statement[];

  it("keeps no instance and no disk between bursts: a launch template per pool, on Ubuntu 26.04", () => {
    template.resourceCountIs("AWS::EC2::Instance", 0);
    template.resourceCountIs("AWS::EC2::Volume", 0);
    template.resourceCountIs("AWS::EC2::LaunchTemplate", 2);
    template.hasResourceProperties("AWS::EC2::LaunchTemplate", {
      LaunchTemplateData: Match.objectLike({
        InstanceType: "c7a.2xlarge",
        ImageId: "resolve:ssm:/aws/service/canonical/ubuntu/server/26.04/stable/current/amd64/hvm/ebs-gp3/ami-id",
      }),
    });
    template.hasResourceProperties("AWS::EC2::LaunchTemplate", {
      LaunchTemplateData: Match.objectLike({
        InstanceType: "c7g.xlarge",
        ImageId: "resolve:ssm:/aws/service/canonical/ubuntu/server/26.04/stable/current/arm64/hvm/ebs-gp3/ami-id",
      }),
    });
  });

  it("terminates on a power-off with its disk, and requires IMDSv2", () => {
    for (const resource of Object.values(template.findResources("AWS::EC2::LaunchTemplate"))) {
      const data = resource.Properties.LaunchTemplateData;
      expect(data.InstanceInitiatedShutdownBehavior).toBe("terminate");
      expect(data.MetadataOptions.HttpTokens).toBe("required");
      expect(data.BlockDeviceMappings[0].Ebs).toMatchObject({ VolumeType: "gp3", Encrypted: true, DeleteOnTermination: true });
    }
  });

  it("has no inbound rule and no NAT gateway", () => {
    for (const group of Object.values(template.findResources("AWS::EC2::SecurityGroup"))) {
      expect(group.Properties.SecurityGroupIngress).toBeUndefined();
    }
    template.resourceCountIs("AWS::EC2::SecurityGroupIngress", 0);
    template.resourceCountIs("AWS::EC2::NatGateway", 0);
  });

  it("lets the runners read the registration token and never the repository token", () => {
    const text = JSON.stringify(policyOf("RunnerRole").Properties.PolicyDocument);
    expect(text).toContain(`parameter${REGISTRATION}`);
    expect(text).not.toContain(TOKEN);
    expect(text).not.toMatch(/ssm:PutParameter|ec2:RunInstances|iam:PassRole/);
  });

  it("lets the sweep launch an instance only from the runners' launch templates", () => {
    const launches = sweepStatements.filter((statement) => statement.Action === "ec2:RunInstances");
    const instance = launches.find((statement) => JSON.stringify(statement.Resource).includes("instance/*"))!;
    expect(JSON.stringify(instance.Condition?.ArnLike?.["ec2:LaunchTemplate"])).toContain("launch-template/");
    expect(instance.Condition!.ArnLike!["ec2:LaunchTemplate"]).toHaveLength(2);
    // No statement grants RunInstances on every resource.
    for (const statement of launches) expect(statement.Resource).not.toBe("*");
  });

  it("lets the sweep tag only what it launches, pass only the runner role, and create only Spot's linked role", () => {
    const tags = sweepStatements.find((statement) => statement.Action === "ec2:CreateTags")!;
    expect(tags.Condition).toEqual({ StringEquals: { "ec2:CreateAction": "RunInstances" } });
    const pass = sweepStatements.find((statement) => statement.Action === "iam:PassRole")!;
    expect(JSON.stringify(pass.Resource)).toContain("RunnerRole");
    expect(pass.Condition).toEqual({ StringEquals: { "iam:PassedToService": "ec2.amazonaws.com" } });
    const linked = sweepStatements.find((statement) => statement.Action === "iam:CreateServiceLinkedRole")!;
    expect(linked.Condition).toEqual({ StringEquals: { "iam:AWSServiceName": "spot.amazonaws.com" } });
    const put = sweepStatements.find((statement) => statement.Action === "ssm:PutParameter")!;
    expect(JSON.stringify(put.Resource)).toContain(`parameter${REGISTRATION}`);
  });

  it("runs the sweep every minute, told which launch template serves which label and which subnet to use", () => {
    template.hasResourceProperties("AWS::Events::Rule", { ScheduleExpression: "rate(1 minute)" });
    // Never retried beside the next scheduled sweep: two overlapping sweeps launch two instances for one pool.
    template.hasResourceProperties("AWS::Lambda::EventInvokeConfig", { MaximumRetryAttempts: 0 });
    const [fn] = Object.values(template.findResources("AWS::Lambda::Function", { Properties: { Handler: "index.handler" } }));
    expect(fn!.Properties.Runtime).toBe("nodejs22.x");
    const environment = fn!.Properties.Environment.Variables;
    expect(environment.REPOSITORY).toBe(REPOSITORY);
    expect(environment.LABEL_TAG).toBe(RUNNER_LABEL_TAG);
    expect(environment.SUBNET).toBeDefined();
    expect(JSON.stringify(environment.POOLS)).toMatch(/sabf-x64.*sabf-arm64/);
    // The pool's own type first, then the alternatives in order.
    expect(JSON.stringify(environment.POOLS)).toContain(
      JSON.stringify(JSON.stringify(["c7a.2xlarge", "c6a.2xlarge", "c7i.2xlarge", "m6a.2xlarge", "m7i.2xlarge", "m7a.2xlarge"])).slice(1, -1),
    );
  });

  it("refuses two pools with one label", () => {
    expect(() => new RunnerStack(new App(), "Twice", { ...PROPS, pools: [RUNNER_POOLS[0]!, RUNNER_POOLS[0]!] })).toThrow(/distinct/);
  });

  it("refuses a Spot alternative the pool's slots and boot script were not sized for", () => {
    const withAlternatives = (spotAlternatives: string[]) => () =>
      new RunnerStack(new App(), "Alternatives", { ...PROPS, pools: [{ ...pool("sabf-x64"), spotAlternatives }] });
    expect(withAlternatives(["c7a.4xlarge"])).toThrow(/architecture and size/);
    expect(withAlternatives(["c7g.2xlarge"])).toThrow(/architecture and size/);
    expect(withAlternatives(["c6a.2xlarge", "c6a.2xlarge"])).toThrow(/distinct/);
    expect(withAlternatives(["c7a.2xlarge"])).toThrow(/distinct/);
  });
});

/* ------------------------------------------------------------------------------------------------------------ */

/** The repository's workflows, as `label → jobs that start together on a pull request`. Only what the pools need:
 *  each job's `runs-on` label and how many jobs its matrix makes. */
function pullRequestJobs(): Map<string, string[]> {
  const dir = new URL("../../../.github/workflows/", import.meta.url);
  const byLabel = new Map<string, string[]>();
  for (const file of readdirSync(dir).filter((name) => /\.ya?ml$/.test(name)).sort()) {
    const text = readFileSync(new URL(file, dir), "utf8");
    const on = text.slice(text.indexOf("\non:\n"), text.indexOf("\njobs:\n"));
    if (!/^ {2}pull_request:/m.test(on)) continue;
    const blocks = text.slice(text.indexOf("\njobs:\n")).split(/^ {2}(?=[a-z][\w-]*:$)/m).slice(1);
    for (const block of blocks) {
      const name = block.slice(0, block.indexOf(":"));
      const label = /^ {4}runs-on: \[self-hosted, ([\w-]+)\]$/m.exec(block)?.[1];
      if (label === undefined) throw new Error(`${file}: job ${name} does not run on a self-hosted pool`);
      // A matrix is as many jobs as its `include` entries, or the product of its lists' lengths.
      const entries = block.includes("        include:") ? block.match(/^ {10}- /gm)?.length : undefined;
      const lists = [...block.matchAll(/^ {8}\w+: \[(.+)\]$/gm)].map((match) => match[1]!.split(",").length);
      const width = entries ?? lists.reduce((product, length) => product * length, 1);
      const jobs = byLabel.get(label) ?? [];
      for (let index = 0; index < width; index += 1) jobs.push(`${file}:${name}`);
      byLabel.set(label, jobs);
    }
  }
  return byLabel;
}

describe("the pools against the workflows", () => {
  it("gives sabf-x64 a slot for every job a pull request starts, so they all run at once", () => {
    // A CI job added without a slot would queue behind the others on every pull request.
    const jobs = pullRequestJobs();
    expect(jobs.get("sabf-x64")).toEqual([
      "ci.yml:build-test",
      "ci.yml:build-test",
      "ci.yml:sanitizers",
      "ci.yml:sanitizers",
      "ci.yml:static-musl",
      "ci.yml:core",
      "fuzz.yml:fuzz",
    ]);
    expect(pool("sabf-x64").slots).toBe(jobs.get("sabf-x64")!.length);
    expect([...jobs.keys()]).toEqual(["sabf-x64"]);
  });

  it("serves every label a workflow asks for, releases included", () => {
    const dir = new URL("../../../.github/workflows/", import.meta.url);
    const asked = new Set<string>();
    for (const file of readdirSync(dir)) {
      const text = readFileSync(new URL(file, dir), "utf8");
      for (const match of text.matchAll(/^\s+runs-on: (.+)$/gm)) {
        expect(match[1], `${file}: ${match[0].trim()}`).toMatch(/^\[self-hosted, /);
        for (const label of match[1]!.matchAll(/sabf-[\w-]+/g)) asked.add(label[0]);
      }
      for (const label of text.matchAll(/runner: (sabf-[\w-]+)/g)) asked.add(label[1]!);
    }
    expect([...asked].sort()).toEqual(RUNNER_POOLS.map((entry) => entry.label).sort());
  });
});

/* ------------------------------------------------------------------------------------------------------------ */

interface Job {
  status: string;
  labels: string[];
}

interface Run {
  id: number;
  status: string;
  jobs: Job[];
}

interface Runner {
  id: number;
  name: string;
  status: "online" | "offline";
}

interface World {
  runs: Run[];
  /** Live (pending or running) runner instances: id → label. */
  live?: Record<string, string>;
  runners?: Runner[];
  /** What GitHub answers a DELETE of these runner ids with, instead of 204. */
  deleteRefusals?: Record<number, number>;
  /** The error RunInstances throws for a Spot request of any type, if any. */
  spotError?: string;
  /** The error RunInstances throws for a Spot request of these types. */
  spotErrors?: Record<string, string>;
  /** The error RunInstances throws for an on-demand request, if any. */
  onDemandError?: string;
  failGitHub?: boolean;
}

function sweep(world: World) {
  const calls = {
    tokenReads: 0,
    launched: [] as { template: string; spot: boolean; type?: string; subnet: string; label: string }[],
    logged: [] as unknown[],
    put: [] as Record<string, unknown>[],
    deleted: [] as number[],
    jobListings: [] as number[],
    registrationTokens: 0,
  };
  const command = (kind: string) =>
    class {
      readonly kind = kind;
      constructor(readonly input: Record<string, never>) {}
    };
  const sdk: Record<string, unknown> = {
    "@aws-sdk/client-ec2": {
      DescribeInstancesCommand: command("describe"),
      RunInstancesCommand: command("run"),
      EC2Client: class {
        async send(cmd: { kind: string; input: Record<string, any> }) {
          if (cmd.kind === "describe") {
            expect(cmd.input.Filters).toEqual([
              { Name: "tag-key", Values: [RUNNER_LABEL_TAG] },
              { Name: "instance-state-name", Values: ["pending", "running"] },
            ]);
            const instances = Object.entries(world.live ?? {}).map(([id, label]) => ({ InstanceId: id, Tags: [{ Key: RUNNER_LABEL_TAG, Value: label }] }));
            return { Reservations: [{ Instances: instances }] };
          }
          const spot = cmd.input.InstanceMarketOptions !== undefined;
          const type: string | undefined = cmd.input.InstanceType;
          const refusal = spot ? (world.spotError ?? world.spotErrors?.[type!]) : world.onDemandError;
          if (refusal) throw Object.assign(new Error(refusal), { name: refusal });
          if (spot) expect(cmd.input.InstanceMarketOptions).toEqual({ MarketType: "spot", SpotOptions: { SpotInstanceType: "one-time", InstanceInterruptionBehavior: "terminate" } });
          // On-demand launches the template's own type.
          else expect(type).toBeUndefined();
          const tags = cmd.input.TagSpecifications[0].Tags as { Key: string; Value: string }[];
          const label = tags.find((tag) => tag.Key === RUNNER_LABEL_TAG)!.Value;
          expect(tags.find((tag) => tag.Key === "Name")!.Value).toBe(`sabf-runner/${label}`);
          calls.launched.push({ template: cmd.input.LaunchTemplate.LaunchTemplateId, spot, type, subnet: cmd.input.SubnetId, label });
          return {};
        }
      },
    },
    "@aws-sdk/client-ssm": {
      GetParameterCommand: command("get"),
      PutParameterCommand: command("put"),
      SSMClient: class {
        async send(cmd: { kind: string; input: Record<string, unknown> }) {
          if (cmd.kind === "put") {
            calls.put.push(cmd.input);
            return {};
          }
          expect(cmd.input).toEqual({ Name: TOKEN, WithDecryption: true });
          calls.tokenReads += 1;
          return { Parameter: { Value: "github_pat_test" } };
        }
      },
    },
  };
  const json = (body: unknown) => ({ ok: true, status: 200, json: async () => body });
  const prefix = `https://api.github.com/repos/${REPOSITORY}`;
  const fetch = async (url: string, init?: { method?: string; headers?: Record<string, string> }) => {
    expect(init?.headers?.authorization).toBe("Bearer github_pat_test");
    expect(init?.headers?.["user-agent"]).toBe("sabf-runner-sweep");
    if (world.failGitHub) return { ok: false, status: 401, json: async () => ({}) };
    if (!url.startsWith(prefix)) throw new Error(`outside the repository: ${url}`);
    const path = url.slice(prefix.length);
    const method = init?.method ?? "GET";
    if (path === "/actions/runs?per_page=100") return json({ workflow_runs: world.runs.map(({ id, status }) => ({ id, status })) });
    const jobs = path.match(/^\/actions\/runs\/(\d+)\/jobs\?filter=latest&per_page=100$/);
    if (jobs) {
      calls.jobListings.push(Number(jobs[1]));
      return json({ jobs: world.runs.find(({ id }) => id === Number(jobs[1]))!.jobs });
    }
    if (path === "/actions/runners/registration-token" && method === "POST") {
      calls.registrationTokens += 1;
      return json({ token: "AREG123" });
    }
    if (path === "/actions/runners?per_page=100") return json({ runners: world.runners ?? [] });
    const remove = path.match(/^\/actions\/runners\/(\d+)$/);
    if (remove && method === "DELETE") {
      const refusal = world.deleteRefusals?.[Number(remove[1])];
      if (refusal !== undefined) return { ok: false, status: refusal, json: async () => ({}) };
      calls.deleted.push(Number(remove[1]));
      return { ok: true, status: 204, json: async () => Promise.reject(new Error("204 has no body")) };
    }
    throw new Error(`unexpected ${method} ${url}`);
  };
  const module = {
    exports: {} as { handler: () => Promise<{ waiting: string[]; launched: string[]; refused: string[]; removed: string[]; held: string[] }> },
  };
  runInNewContext(SWEEP_SOURCE, {
    require: (name: string) => sdk[name],
    module,
    exports: module.exports,
    fetch,
    console: { log: (line: string) => calls.logged.push(JSON.parse(line)) },
    process: {
      env: {
        REPOSITORY,
        POOLS: JSON.stringify({
          "sabf-x64": { template: "lt-x64", spot: ["c7a.2xlarge", "m7a.2xlarge"] },
          "sabf-arm64": { template: "lt-arm", spot: ["c7g.xlarge"] },
        }),
        SUBNET: "subnet-runners",
        TOKEN_PARAMETER: TOKEN,
        REGISTRATION_PARAMETER: REGISTRATION,
        LABEL_TAG: RUNNER_LABEL_TAG,
      },
    },
  });
  return { run: () => module.exports.handler(), calls };
}

const CI_JOB: Job = { status: "queued", labels: ["self-hosted", "sabf-x64"] };
const RELEASE_ARM_JOB: Job = { status: "queued", labels: ["self-hosted", "sabf-arm64"] };
const queued = (...jobs: Job[]): Run[] => [{ id: 1, status: "queued", jobs }];

describe("the sweep", () => {
  it("launches a Spot runner for a queued job carrying a pool's label, after leaving it a registration token", async () => {
    const { run, calls } = sweep({ runs: queued(CI_JOB) });
    expect(await run()).toEqual({ waiting: ["sabf-x64"], launched: ["sabf-x64:spot:c7a.2xlarge"], refused: [], removed: [], held: [] });
    expect(calls.put).toEqual([{ Name: REGISTRATION, Value: "AREG123", Type: "SecureString", Overwrite: true }]);
    expect(calls.launched).toEqual([{ template: "lt-x64", spot: true, type: "c7a.2xlarge", subnet: "subnet-runners", label: "sabf-x64" }]);
  });

  it("finds a queued job in a run of any unfinished state, and lists jobs only for unfinished runs", async () => {
    const { run, calls } = sweep({
      runs: [
        { id: 7, status: "completed", jobs: [CI_JOB] },
        { id: 8, status: "pending", jobs: [CI_JOB] },
        { id: 9, status: "completed", jobs: [CI_JOB] },
      ],
    });
    expect((await run()).launched).toEqual(["sabf-x64:spot:c7a.2xlarge"]);
    expect(calls.jobListings).toEqual([8]);
  });

  it("asks Spot for the pool's next type when the first has no capacity, and says what it was refused", async () => {
    const { run, calls } = sweep({ runs: queued(CI_JOB), spotErrors: { "c7a.2xlarge": "InsufficientInstanceCapacity" } });
    const report = await run();
    expect(report.launched).toEqual(["sabf-x64:spot:m7a.2xlarge"]);
    expect(report.refused).toEqual(["sabf-x64:c7a.2xlarge:InsufficientInstanceCapacity"]);
    expect(calls.launched).toEqual([{ template: "lt-x64", spot: true, type: "m7a.2xlarge", subnet: "subnet-runners", label: "sabf-x64" }]);
    expect(calls.logged).toEqual([expect.objectContaining({ refused: report.refused })]);
  });

  it("falls back to on-demand when EC2 has no Spot capacity in any of the types, so a job never waits on the market", async () => {
    for (const refusal of ["InsufficientInstanceCapacity", "MaxSpotInstanceCountExceeded", "SpotMaxPriceTooLow"]) {
      const { run, calls } = sweep({ runs: queued(CI_JOB), spotError: refusal });
      const report = await run();
      expect(report.launched).toEqual(["sabf-x64:on-demand"]);
      expect(report.refused).toEqual([`sabf-x64:c7a.2xlarge:${refusal}`, `sabf-x64:m7a.2xlarge:${refusal}`]);
      expect(calls.launched).toEqual([{ template: "lt-x64", spot: false, subnet: "subnet-runners", label: "sabf-x64" }]);
    }
  });

  it("still logs every Spot refusal when on-demand is refused as well, before failing", async () => {
    const { run, calls } = sweep({ runs: queued(CI_JOB), spotError: "InsufficientInstanceCapacity", onDemandError: "VcpuLimitExceeded" });
    await expect(run()).rejects.toThrow(/VcpuLimitExceeded/);
    expect(calls.launched).toEqual([]);
    expect(calls.logged).toEqual([
      {
        waiting: ["sabf-x64"],
        launched: [],
        refused: ["sabf-x64:c7a.2xlarge:InsufficientInstanceCapacity", "sabf-x64:m7a.2xlarge:InsufficientInstanceCapacity"],
      },
    ]);
  });

  it("does not fall back on a refusal on-demand would meet too — a permission, say", async () => {
    const { run, calls } = sweep({ runs: queued(CI_JOB), spotError: "UnauthorizedOperation" });
    await expect(run()).rejects.toThrow(/UnauthorizedOperation/);
    expect(calls.launched).toEqual([]);
  });

  it("finds a queued job inside a run already in progress — the next job of a fanned-out run", async () => {
    const { run, calls } = sweep({
      runs: [{ id: 2, status: "in_progress", jobs: [{ status: "completed", labels: ["self-hosted", "sabf-x64"] }, CI_JOB] }],
    });
    await run();
    expect(calls.launched.map((launch) => launch.label)).toEqual(["sabf-x64"]);
  });

  it("launches nothing for a pool that already has a live runner, and mints no token for it", async () => {
    const { run, calls } = sweep({ runs: queued(CI_JOB), live: { "i-0abc": "sabf-x64" } });
    expect(await run()).toEqual({ waiting: ["sabf-x64"], launched: [], refused: [], removed: [], held: [] });
    expect(calls.registrationTokens).toBe(0);
    expect(calls.put).toEqual([]);
  });

  it("launches nothing for a job on GitHub's own runners, a finished job, or a label that only looks like a key", async () => {
    const { run, calls } = sweep({
      runs: queued(
        { status: "queued", labels: ["ubuntu-latest"] },
        { status: "completed", labels: ["self-hosted", "sabf-arm64"] },
        { status: "queued", labels: ["constructor", "__proto__", "toString"] },
      ),
    });
    expect(await run()).toEqual({ waiting: [], launched: [], refused: [], removed: [], held: [] });
    expect(calls.launched).toEqual([]);
  });

  it("launches one runner per waiting pool, sharing one registration token", async () => {
    const { run, calls } = sweep({
      runs: [
        { id: 1, status: "queued", jobs: [CI_JOB, CI_JOB] },
        { id: 3, status: "queued", jobs: [RELEASE_ARM_JOB] },
      ],
    });
    expect((await run()).launched).toEqual(["sabf-arm64:spot:c7g.xlarge", "sabf-x64:spot:c7a.2xlarge"]);
    expect(calls.launched.map((launch) => launch.template).sort()).toEqual(["lt-arm", "lt-x64"]);
    expect(calls.registrationTokens).toBe(1);
    expect(calls.put).toHaveLength(1);
  });

  it("deletes offline runners whose instance is gone, and nothing else", async () => {
    const { run, calls } = sweep({
      runs: [],
      live: { "i-0ccc3": "sabf-x64" },
      runners: [
        { id: 1, name: "sabf-x64-i-0aaa1-1", status: "offline" },
        { id: 2, name: "sabf-arm64-i-0bbb2-1", status: "offline" },
        // Its instance is still up: offline for a moment, perhaps restarting.
        { id: 3, name: "sabf-x64-i-0ccc3-2", status: "offline" },
        { id: 4, name: "sabf-x64-i-0aaa1-3", status: "online" },
        // Not one of ours.
        { id: 5, name: "someone-elses-runner", status: "offline" },
        { id: 6, name: "other-pool-i-0aaa1-1", status: "offline" },
      ],
    });
    expect((await run()).removed).toEqual(["sabf-x64-i-0aaa1-1", "sabf-arm64-i-0bbb2-1"]);
    expect(calls.deleted).toEqual([1, 2]);
  });

  it("holds a runner GitHub still has a job on — an instance lost mid-job — and goes on to the rest", async () => {
    const { run, calls } = sweep({
      runs: [],
      runners: [
        { id: 1, name: "sabf-x64-i-0aaa1-1", status: "offline" },
        { id: 2, name: "sabf-x64-i-0aaa1-2", status: "offline" },
      ],
      deleteRefusals: { 1: 422 },
    });
    const result = await run();
    expect(result.removed).toEqual(["sabf-x64-i-0aaa1-2"]);
    expect(result.held).toEqual(["sabf-x64-i-0aaa1-1"]);
    expect(calls.deleted).toEqual([2]);
  });

  it("passes over a runner another invocation deleted first, claiming nothing for it", async () => {
    const { run, calls } = sweep({
      runs: [],
      runners: [
        { id: 1, name: "sabf-x64-i-0aaa1-1", status: "offline" },
        { id: 2, name: "sabf-x64-i-0aaa1-2", status: "offline" },
      ],
      deleteRefusals: { 1: 404 },
    });
    const result = await run();
    expect(result.removed).toEqual(["sabf-x64-i-0aaa1-2"]);
    expect(result.held).toEqual([]);
    expect(calls.deleted).toEqual([2]);
  });

  it("still fails loudly on any other refusal to delete", async () => {
    const { run } = sweep({ runs: [], runners: [{ id: 1, name: "sabf-x64-i-0aaa1-1", status: "offline" }], deleteRefusals: { 1: 403 } });
    await expect(run()).rejects.toThrow(/runners\/1 answered 403/);
  });

  it("fails loudly, launching nothing, when GitHub refuses the token — and reads the token again on the next sweep", async () => {
    const { run, calls } = sweep({ runs: [], failGitHub: true });
    await expect(run()).rejects.toThrow(/answered 401/);
    await expect(run()).rejects.toThrow(/answered 401/);
    expect(calls.launched).toEqual([]);
    expect(calls.tokenReads).toBe(2);
  });
});

/* ------------------------------------------------------------------------------------------------------------ */

const HOST: RunnerHost = {
  label: "sabf-x64",
  slots: 3,
  architecture: "x86_64",
  repository: REPOSITORY,
  registrationParameter: REGISTRATION,
  region: "eu-west-1",
  idleMinutes: 10,
  maxHours: 6,
  packages: ["clang", "nftables"],
};

describe("the runner host", () => {
  const script = runnerUserData(HOST).join("\n");

  it("is a script bash parses, for either architecture", () => {
    const dir = mkdtempSync(join(tmpdir(), "sabf-runner-host-"));
    for (const architecture of ["x86_64", "arm64"] as const) {
      const file = join(dir, `${architecture}.sh`);
      writeFileSync(file, ["#!/bin/bash", ...runnerUserData({ ...HOST, architecture })].join("\n"));
      execFileSync("bash", ["-n", file]);
    }
  });

  it("never stays up for nothing: a failure powers off, and a hard limit stands behind the idle check", () => {
    const lines = runnerUserData(HOST);
    expect(lines.slice(0, 3)).toEqual(["set -euxo pipefail", "trap 'systemctl poweroff' ERR", 'shutdown -P +360 "runner: 6-hour limit"']);
    // The trap is lifted only once the runners are up.
    expect(lines.at(-1)).toBe("trap - ERR");
    // errexit, and so the trap, ignores a failure anywhere but last in an `&&` chain: none in the boot path.
    const boot = script.slice(0, script.indexOf("cat > /usr/local/sbin/sabf-runner-idle"));
    expect(boot.split("\n").filter((line) => line.includes("&&") && !line.includes("sudoers"))).toEqual([]);
  });

  it("installs the pool's packages beside every runner's", () => {
    expect(script).toMatch(/^apt-get install -y --no-install-recommends docker\.io .* clang nftables$/m);
  });

  it("installs the runner for its architecture, in one directory per slot, and starts a unit for each", () => {
    expect(script).toContain("actions-runner-linux-x64-");
    expect(script).toContain("for slot in 1 2 3;");
    expect(script).toContain("systemctl start sabf-runner@1.service sabf-runner@2.service sabf-runner@3.service");
    expect(runnerUserData({ ...HOST, architecture: "arm64", slots: 1 }).join("\n")).toContain("actions-runner-linux-arm64-");
  });

  it("registers each slot under this instance's id and the pool's label, with the token the sweep left", () => {
    expect(script).toContain(`--url https://github.com/${REPOSITORY} --token "$token" --name sabf-x64-$instance-$slot --labels sabf-x64`);
    expect(script).toContain("--disableupdate");
    expect(script).toContain(`--name ${REGISTRATION} --with-decryption`);
    expect(script).toContain("X-aws-ec2-metadata-token");
  });

  it("gives each slot its own home, so concurrent jobs never write a cache another is running from", () => {
    expect(script).toContain("Environment=HOME=/opt/actions-runner/%i/home");
    expect(script).toContain("install -d -o runner -g runner /opt/actions-runner/$slot /opt/actions-runner/$slot/home");
  });

  it("hands each slot's work directory back to the runner user before every job", () => {
    expect(script).toContain("Environment=ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/sbin/sabf-runner-reclaim.sh");
    // The runner refuses a hook whose name does not end in .sh, .ps1 or .js, failing every job (runner 2.338.2).
    for (const [, path] of script.matchAll(/^Environment=ACTIONS_RUNNER_HOOK_\w+=(.+)$/gm)) {
      expect(path).toMatch(/\.(sh|ps1|js)$/);
      expect(script).toContain(`cat > ${path} <<'EOF'`);
    }
    expect(script).toContain("Environment=RUNNER_SLOT_WORK=/opt/actions-runner/%i/_work");
    expect(script).toContain('sudo -n chown -R runner:runner "$RUNNER_SLOT_WORK"');
  });

  it("serialises apt for concurrent jobs, and powers off when idle, first taking the runners offline", () => {
    expect(script).toContain("exec flock -w 900 /var/lib/sabf-runner/apt.lock /usr/bin/apt-get");
    expect(script).toContain("< 600 )) && exit 0");
    expect(script.indexOf("systemctl stop 'sabf-runner@*.service'")).toBeLessThan(script.lastIndexOf("systemctl poweroff"));
  });

  it("refuses an idle wait short enough to end between a run's jobs, a limit past a day, and names a shell would split", () => {
    expect(() => runnerUserData({ ...HOST, idleMinutes: 2 })).toThrow(/idleMinutes/);
    expect(() => runnerUserData({ ...HOST, maxHours: 48 })).toThrow(/maxHours/);
    expect(() => runnerUserData({ ...HOST, slots: 0 })).toThrow(/slots/);
    expect(() => runnerUserData({ ...HOST, label: "ci; rm -rf /" })).toThrow(/label/);
    expect(() => runnerUserData({ ...HOST, packages: ["clang; reboot"] })).toThrow(/packages/);
  });

  it("is the boot script of each pool's launch template", () => {
    const template = Template.fromStack(new RunnerStack(new App(), "SabfRunners", PROPS));
    for (const entry of RUNNER_POOLS) {
      const [resource] = Object.values(
        template.findResources("AWS::EC2::LaunchTemplate", { Properties: { LaunchTemplateData: { InstanceType: entry.instanceType } } }),
      );
      const userData = JSON.stringify(resource!.Properties.LaunchTemplateData.UserData);
      expect(userData).toContain(`--labels ${entry.label}`);
      for (const name of entry.packages ?? []) expect(userData).toContain(` ${name}`);
    }
  });
});
