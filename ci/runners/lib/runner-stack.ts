// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

/**
 * Self-hosted GitHub Actions runners for SABF that cost nothing while nothing runs.
 *
 *   a job waits for a label → the sweep (every minute) launches that pool's launch template: Spot, else on-demand
 *   → the instance installs, registers, takes jobs → terminates itself after `idleMinutes` without one
 *
 * Nothing exists between bursts but two launch templates and a function: no instance, no disk.
 *
 * ## The pools
 *
 *   - `sabf-x64` runs every job of ci.yml and fuzz.yml, and release.yml's x86_64 build and publish job.
 *   - `sabf-arm64` builds release.yml's aarch64 binary natively, so the release needs no QEMU. Up only for a tag.
 *
 * ## Isolation
 *
 * Runners execute branch code, so they get their own VPC (a public subnet, no NAT, no inbound rule — Session Manager
 * for a shell) and their own role, which can read one parameter: the registration token.
 */

import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { CfnOutput, Duration, Stack, type StackProps, Validations } from "aws-cdk-lib";
import * as ec2 from "aws-cdk-lib/aws-ec2";
import * as events from "aws-cdk-lib/aws-events";
import * as targets from "aws-cdk-lib/aws-events-targets";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import * as logs from "aws-cdk-lib/aws-logs";
import type { Construct } from "constructs";

import { runnerUserData } from "./runner-host.js";
import { SWEEP_SOURCE } from "./runner-sweep.js";

export interface RunnerPool {
  label: string;
  architecture: "x86_64" | "arm64";
  instanceType: string;
  /** Other types Spot may fill the pool with, in order, when it has no capacity for `instanceType`: same
   *  architecture and size, so the slots and the boot script fit any of them. On-demand stays `instanceType`. */
  spotAlternatives?: readonly string[];
  slots: number;
  volumeGiB: number;
  /** Ubuntu packages the pool's jobs expect on the machine, beyond the ones every runner gets. */
  packages?: readonly string[];
}

export interface RunnerStackProps extends StackProps {
  /** `owner/name`. */
  repository: string;
  pools: readonly RunnerPool[];
  /** Holds the token the sweep reads (an owner creates it; SecureString). */
  tokenParameter: string;
  /** Where the sweep leaves a registration token for an instance it launches. */
  registrationParameter: string;
  idleMinutes: number;
  maxHours: number;
  availabilityZone: string;
}

/** The pools `bin/runners.ts` deploys. */
export const RUNNER_POOLS: readonly RunnerPool[] = [
  /* Every job a CI run had in flight at once, on one machine: ci.yml's six jobs plus fuzz.yml's, as they were when
     the workflows ran here (until 2026-12-14; they now run on GitHub's hosted runners, see README.md). A run then
     takes about as long as its longest job (the GC-stress one), and the instance is up for no longer than that.
     8 vCPUs: seven jobs at once took 4.5 minutes for the longest in a local run on 8 cores. The account's Spot vCPU
     quota is 32, so a 2xlarge leaves room for a second burst and the arm64 pool. Spot can run out of one type in a
     zone, so it is asked for the other x86 types with 8 vCPUs too.
     Ubuntu 26.04 like GitHub's ubuntu-latest (gcc 15, clang 21), so the warnings CI enforces are the same. */
  {
    label: "sabf-x64",
    architecture: "x86_64",
    instanceType: "c7a.2xlarge",
    spotAlternatives: ["c6a.2xlarge", "c7i.2xlarge", "m6a.2xlarge", "m7i.2xlarge", "m7a.2xlarge"],
    slots: 7,
    volumeGiB: 40,
    // clang: the clang job. nftables, iproute2, procps: the fw and network-namespace tests. file: release's check
    // that the binary is static. python3: tools/inventory.py. tzdata: the time tests.
    packages: ["clang", "nftables", "iproute2", "procps", "file", "python3", "tzdata"],
  },
  /* Release's aarch64 build only: it runs in an Alpine container, so the host needs little beyond Docker. */
  {
    label: "sabf-arm64",
    architecture: "arm64",
    instanceType: "c7g.xlarge",
    spotAlternatives: ["c6g.xlarge", "m7g.xlarge", "m6g.xlarge"],
    slots: 1,
    volumeGiB: 30,
    packages: ["file"],
  },
];

/** The tag every runner instance carries, with its pool's label: how the sweep tells which pools are live. */
export const RUNNER_LABEL_TAG = "sabf:runner-label";

const UBUNTU_AMI_ROOT = "/aws/service/canonical/ubuntu/server/26.04/stable/current";
/** Canonical's own pointer to the current Ubuntu 26.04 image, resolved by EC2 at every launch. */
const ubuntuAmi = (architecture: RunnerPool["architecture"]) =>
  `${UBUNTU_AMI_ROOT}/${architecture === "arm64" ? "arm64" : "amd64"}/hvm/ebs-gp3/ami-id`;

export class RunnerStack extends Stack {
  /** Each pool's launch template, by label. */
  readonly templates: ReadonlyMap<string, ec2.LaunchTemplate>;
  readonly sweep: lambda.Function;

  constructor(scope: Construct, id: string, props: RunnerStackProps) {
    super(scope, id, props);
    const labels = props.pools.map((pool) => pool.label);
    if (new Set(labels).size !== labels.length) throw new Error(`runner pool labels must be distinct, got ${labels.join(", ")}`);
    for (const pool of props.pools) {
      const types = [pool.instanceType, ...(pool.spotAlternatives ?? [])];
      if (new Set(types).size !== types.length) throw new Error(`${pool.label}: Spot types must be distinct, got ${types.join(", ")}`);
      const size = (type: string) => type.slice(type.indexOf(".") + 1);
      for (const type of pool.spotAlternatives ?? []) {
        if (size(type) !== size(pool.instanceType) || new ec2.InstanceType(type).architecture !== new ec2.InstanceType(pool.instanceType).architecture) {
          throw new Error(`${pool.label}: ${type} is not the architecture and size of ${pool.instanceType}`);
        }
      }
    }

    const vpc = new ec2.Vpc(this, "Network", {
      availabilityZones: [props.availabilityZone],
      natGateways: 0,
      subnetConfiguration: [{ name: "Runners", subnetType: ec2.SubnetType.PUBLIC, cidrMask: 24 }],
    });
    const subnet = vpc.publicSubnets[0]!;
    const securityGroup = new ec2.SecurityGroup(this, "Runners", {
      vpc,
      description: "CI runners: outbound only",
      allowAllOutbound: true,
    });

    const role = new iam.Role(this, "RunnerRole", {
      assumedBy: new iam.ServicePrincipal("ec2.amazonaws.com"),
      managedPolicies: [iam.ManagedPolicy.fromAwsManagedPolicyName("AmazonSSMManagedInstanceCore")],
    });
    // The registration token and nothing else: never the repository token the sweep holds.
    role.addToPolicy(
      new iam.PolicyStatement({
        actions: ["ssm:GetParameter"],
        resources: [this.parameterArn(props.registrationParameter)],
      }),
    );

    const templates = new Map<string, ec2.LaunchTemplate>();
    for (const pool of props.pools) {
      const userData = ec2.UserData.forLinux();
      userData.addCommands(
        ...runnerUserData({
          label: pool.label,
          slots: pool.slots,
          architecture: pool.architecture,
          repository: props.repository,
          registrationParameter: props.registrationParameter,
          region: this.region,
          idleMinutes: props.idleMinutes,
          maxHours: props.maxHours,
          ...(pool.packages === undefined ? {} : { packages: pool.packages }),
        }),
      );
      const template = new ec2.LaunchTemplate(this, `${pool.label}-template`, {
        instanceType: new ec2.InstanceType(pool.instanceType),
        machineImage: ec2.MachineImage.resolveSsmParameterAtLaunch(ubuntuAmi(pool.architecture)),
        userData,
        role,
        securityGroup,
        requireImdsv2: true,
        // Every way a runner ends — idle, a failed boot, the hard limit — removes the machine and its disk.
        instanceInitiatedShutdownBehavior: ec2.InstanceInitiatedShutdownBehavior.TERMINATE,
        blockDevices: [
          {
            deviceName: "/dev/sda1",
            volume: ec2.BlockDeviceVolume.ebs(pool.volumeGiB, {
              volumeType: ec2.EbsDeviceVolumeType.GP3,
              encrypted: true,
              deleteOnTermination: true,
            }),
          },
        ],
      });
      /* CDK's template validator expects an AMI id here; `resolve:ssm:` is EC2's documented form for a launch
         template, and what `resolveSsmParameterAtLaunch` exists to write. */
      Validations.of(template).acknowledge({ id: "CloudFormation-Validate::E1152", reason: "resolve:ssm: is a valid launch template ImageId" });
      templates.set(pool.label, template);
      new CfnOutput(this, `${pool.label}-template-id`, { value: template.launchTemplateId!, description: `Launch template for ${pool.label}` });
    }
    this.templates = templates;

    // The function's source as a one-file asset: plain CommonJS, nothing to bundle.
    const source = mkdtempSync(join(tmpdir(), "sabf-runner-sweep-"));
    writeFileSync(join(source, "index.js"), SWEEP_SOURCE);
    this.sweep = new lambda.Function(this, "Sweep", {
      runtime: lambda.Runtime.NODEJS_22_X,
      handler: "index.handler",
      code: lambda.Code.fromAsset(source),
      timeout: Duration.seconds(50),
      memorySize: 256,
      /* A failed sweep is not retried: the next minute's sweep is the retry. With Lambda's default two async retries
         running beside the scheduled sweeps, two sweeps that both saw no live instance would launch one each. */
      retryAttempts: 0,
      description: "Launches a CI runner when a job is waiting for its label",
      environment: {
        REPOSITORY: props.repository,
        POOLS: this.toJsonString(
          Object.fromEntries(
            props.pools.map((pool) => [
              pool.label,
              { template: templates.get(pool.label)!.launchTemplateId!, spot: [pool.instanceType, ...(pool.spotAlternatives ?? [])] },
            ]),
          ),
        ),
        SUBNET: subnet.subnetId,
        TOKEN_PARAMETER: props.tokenParameter,
        REGISTRATION_PARAMETER: props.registrationParameter,
        LABEL_TAG: RUNNER_LABEL_TAG,
      },
      logGroup: new logs.LogGroup(this, "SweepLogs", {
        logGroupName: "/sabf/ci/runner-sweep",
        retention: logs.RetentionDays.TWO_WEEKS,
      }),
    });

    const ec2Arn = (resource: string) => `arn:aws:ec2:${this.region}:${this.account}:${resource}`;
    const grant = (statement: iam.PolicyStatementProps) => this.sweep.addToRolePolicy(new iam.PolicyStatement(statement));
    grant({ actions: ["ssm:GetParameter"], resources: [this.parameterArn(props.tokenParameter)] });
    grant({ actions: ["ssm:PutParameter"], resources: [this.parameterArn(props.registrationParameter)] });
    // A launch template that names its image as `resolve:ssm:` needs the launcher to be able to read that parameter.
    grant({ actions: ["ssm:GetParameters"], resources: [`arn:aws:ssm:${this.region}::parameter${UBUNTU_AMI_ROOT}/*`] });
    // DescribeInstances cannot be scoped to a resource.
    grant({ actions: ["ec2:DescribeInstances"], resources: ["*"] });
    // An instance only from these launch templates; the other resources a launch touches, as they come.
    grant({
      actions: ["ec2:RunInstances"],
      resources: [ec2Arn("instance/*")],
      conditions: { ArnLike: { "ec2:LaunchTemplate": [...templates.values()].map((template) => ec2Arn(`launch-template/${template.launchTemplateId}`)) } },
    });
    grant({
      actions: ["ec2:RunInstances"],
      resources: [
        `arn:aws:ec2:${this.region}::image/*`,
        ec2Arn(`subnet/${subnet.subnetId}`),
        ec2Arn(`security-group/${securityGroup.securityGroupId}`),
        ...[...templates.values()].map((template) => ec2Arn(`launch-template/${template.launchTemplateId}`)),
        ec2Arn("network-interface/*"),
        ec2Arn("volume/*"),
        ec2Arn("spot-instances-request/*"),
      ],
    });
    grant({
      actions: ["ec2:CreateTags"],
      resources: [ec2Arn("instance/*"), ec2Arn("volume/*"), ec2Arn("spot-instances-request/*")],
      conditions: { StringEquals: { "ec2:CreateAction": "RunInstances" } },
    });
    grant({
      actions: ["iam:PassRole"],
      resources: [role.roleArn],
      conditions: { StringEquals: { "iam:PassedToService": "ec2.amazonaws.com" } },
    });
    // The first Spot request in an account creates EC2's Spot service-linked role.
    grant({
      actions: ["iam:CreateServiceLinkedRole"],
      resources: ["*"],
      conditions: { StringEquals: { "iam:AWSServiceName": "spot.amazonaws.com" } },
    });

    new events.Rule(this, "EveryMinute", {
      schedule: events.Schedule.rate(Duration.minutes(1)),
      targets: [new targets.LambdaFunction(this.sweep, { retryAttempts: 0 })],
      description: "Look for CI jobs waiting on a runner",
    });
  }

  private parameterArn(name: string): string {
    return `arn:aws:ssm:${this.region}:${this.account}:parameter${name}`;
  }
}
