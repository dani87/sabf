# CI runners

Self-hosted runners in AWS (eu-west-1). This directory is the AWS CDK app that builds them: one stack,
`SabfRunners`.

**Not in use.** Since 2026-12-14 every workflow runs on GitHub's hosted runners, and the stack is destroyed. The
repository is public, and a fork's pull request runs the workflows from its own merge commit, so it can name these
pools in its `runs-on`. It would then get passwordless sudo on a machine shared with the release job. Don't deploy the
stack for a public repository unless workflow runs from all outside contributors need approval, and approve only
after reading the PR's changes to `.github/`. To use it again, set the jobs' `runs-on` back to
`[self-hosted, sabf-x64]` (release's aarch64 build: `sabf-arm64`).

What follows describes the pools as they ran.

| Pool | Instance | Runs | Why that shape |
|---|---|---|---|
| `sabf-x64` | c7a.2xlarge (8 vCPU), 7 runner slots, Ubuntu 26.04 | every job of `ci.yml` and `fuzz.yml`, release's x86_64 build and publish | a slot for each job a pull request starts, so they all run at once |
| `sabf-arm64` | c7g.xlarge, 1 slot, Ubuntu 26.04 | release's aarch64 build | native, so no QEMU |

Between bursts **nothing runs and nothing is stored**: the stack is two launch templates and a function. Every
minute the function asks GitHub for queued jobs and launches a fresh **Spot** instance for each pool that a job is
waiting on. It tries the pool's other instance types of the same size before it falls back to on-demand. The
instance installs the toolchain, registers its runners, takes jobs, and **terminates itself** after 10 minutes
without a job, or after 6 hours whatever it is doing. The first job of a burst starts a minute or two after it is
queued.

**At most one instance per pool.** A pull request's jobs fit the x64 machine whole. `slots` in `lib/runner-stack.ts`
was the number of jobs the workflows started on a pull request, so **a new CI job needs a slot**. Jobs beyond the slots
wait for one; no second machine is launched. The jobs share the machine, so a test must not write a fixed path outside
its checkout. A Spot interruption fails the job it hits, so re-run that job.

What the machines have: the packages in `RUNNER_POOLS` plus Docker, git, gh, jq and build-essential, passwordless
sudo for the `runner` user (the `# needs: root` and network-namespace tests use it), and an apt lock wrapper so
concurrent `sudo apt-get` calls wait for each other. A job-started hook hands each slot's work directory back to
`runner`, because container jobs leave root-owned files there.

## Set up, once, in this order

Until the stack exists, a job waits in the queue.

```sh
# 1. A fine-grained personal access token with access to this repository only, with these permissions:
#    - Administration: read and write, to mint runner registration tokens and delete departed runners;
#    - Actions: read, to see queued jobs.
#    Only the function reads it; the runners never do.
aws ssm put-parameter --region eu-west-1 --name /sabf/ci/github-token --type SecureString --value '<token>'

# 2. The stack, in the account of your current AWS credentials. Nothing is launched until a job waits.
cd ci/runners && npm ci && npm test && npm run deploy

# 3. Open a pull request, or re-run a queued job, and watch a runner come up.
aws ec2 describe-instances --region eu-west-1 --filters Name=tag-key,Values=sabf:runner-label \
  Name=instance-state-name,Values=pending,running \
  --query 'Reservations[].Instances[].[Tags[?Key==`sabf:runner-label`]|[0].Value,InstanceId,InstanceLifecycle,State.Name]' --output table
```

## Operating it

- The function logs to the CloudWatch log group `/sabf/ci/runner-sweep`: one line for each sweep that found a job
  waiting or removed a runner, naming what it launched and whether on Spot or on-demand. `GitHub … answered 401`
  means the token has expired: `put-parameter --overwrite` a new one, and the next sweep reads it.
- A shell on a live runner: Session Manager (`aws ssm start-session --target i-…`).
  - The boot log is `/var/log/cloud-init-output.log`.
  - The runners are `sabf-runner@1..7` and the idle check is `sabf-runner-idle.timer`; their logs are in `journalctl`.
- Every launch boots Canonical's current Ubuntu 26.04 image and the current runner release, so there is nothing to
  patch or redeploy for either.
- Runners are named `<label>-<instance id>-<slot>`. They show under Settings → Actions → Runners while their
  instance lives, and the function deletes them once it has gone.
- While the repository is public, workflow runs from all outside contributors must need approval (see the top).

## Development

```sh
npm ci
npm run typecheck
npm test            # stack, sweep (the deployed source, run in a VM against fakes) and host script
npm run synth       # needs AWS credentials only to name the account
```
