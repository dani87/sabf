// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2025-2026 Daniel Smilevski. Commercial licenses available; see README.md.

/**
 * What a runner instance does from boot to termination. It lives for one burst of jobs.
 *
 *   boot (user data): packages, the `runner` user, N runner copies → register each under this instance's id
 *     → sabf-runner@1..N
 *   every minute: sabf-runner-idle → no job for `idleMinutes` → runners offline → power off (= terminate)
 *
 * ## Never billed for nothing
 *
 * The launch template terminates on power-off, so every way this ends removes the machine and its disk: idle, a
 * failed install or registration (an `ERR` trap powers off, and the sweep launches another for the jobs still
 * waiting), and a hard limit of `maxHours` against anything that keeps it busy for ever.
 *
 * ## Several runners on one machine
 *
 * A pull request starts several jobs at once, and one runner would run them one after another. `slots` copies of the
 * runner share the machine, each with its own work directory and home. Concurrent jobs that run `sudo apt-get` are
 * serialised by a `flock` wrapper, because two apt runs fail on dpkg's lock rather than waiting for it.
 *
 * ## Root-owned files in the work directory
 *
 * A container job runs as root in the container, and `docker run -v "$PWD":…` writes as root too, so both leave files
 * in the slot's work directory that the `runner` user cannot delete; the next job's checkout on that slot would then
 * fail to clean it. A job-started hook hands the slot's work directory back to `runner` before every job.
 *
 * ## Names
 *
 * `<label>-<instance id>-<slot>`: unique per machine, so two bursts never contend for a name, and the sweep can tell
 * from the name alone that a runner's machine is gone and delete it from the repository.
 */

export interface RunnerHost {
  /** The label jobs select this pool with (`runs-on: [self-hosted, <label>]`). */
  label: string;
  /** Runner processes on the instance; each takes one job at a time. */
  slots: number;
  architecture: "x86_64" | "arm64";
  /** `owner/name`. */
  repository: string;
  /** Where the sweep leaves a registration token. */
  registrationParameter: string;
  region: string;
  /** Minutes without a job before the instance terminates itself. */
  idleMinutes: number;
  /** Hours after which the instance terminates whatever it is doing. */
  maxHours: number;
  /** Ubuntu packages the pool's jobs expect on the machine, beyond the ones every runner gets. */
  packages?: readonly string[];
}

const RUNNER_ROOT = "/opt/actions-runner";
const BASE_PACKAGES = ["docker.io", "docker-buildx", "git", "gh", "jq", "curl", "unzip", "zstd", "build-essential", "ca-certificates"];

/** The boot script, as user data lines. */
export function runnerUserData(host: RunnerHost): string[] {
  if (!Number.isInteger(host.slots) || host.slots < 1) throw new Error(`slots must be a whole number ≥ 1, got ${host.slots}`);
  if (!Number.isInteger(host.idleMinutes) || host.idleMinutes < 5) {
    throw new Error(`idleMinutes must be a whole number ≥ 5 (a shorter wait ends the instance between a run's jobs), got ${host.idleMinutes}`);
  }
  if (!Number.isInteger(host.maxHours) || host.maxHours < 1 || host.maxHours > 24) {
    throw new Error(`maxHours must be a whole number from 1 to 24, got ${host.maxHours}`);
  }
  if (!/^[a-z0-9][a-z0-9-]*$/.test(host.label)) throw new Error(`label must be lowercase letters, digits and hyphens, got ${JSON.stringify(host.label)}`);
  for (const name of host.packages ?? []) {
    // Debian's package name rule: the names go into a shell command line.
    if (!/^[a-z0-9][a-z0-9.+-]+$/.test(name)) throw new Error(`packages must be Ubuntu package names, got ${JSON.stringify(name)}`);
  }
  const runnerArch = host.architecture === "arm64" ? "arm64" : "x64";
  const numbers = Array.from({ length: host.slots }, (_, index) => index + 1);
  const slots = numbers.join(" ");
  const units = numbers.map((slot) => `sabf-runner@${slot}.service`).join(" ");

  return [
    "set -euxo pipefail",
    // Whatever fails from here, the machine does not stay up doing nothing.
    "trap 'systemctl poweroff' ERR",
    `shutdown -P +${host.maxHours * 60} "runner: ${host.maxHours}-hour limit"`,
    "export DEBIAN_FRONTEND=noninteractive",

    // A machine that lives for an hour has nothing to gain from unattended upgrades but a held apt lock; the image is
    // Canonical's current one at every launch.
    "systemctl disable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer || true",
    "apt-get update",
    `apt-get install -y --no-install-recommends ${[...BASE_PACKAGES, ...(host.packages ?? [])].join(" ")}`,
    "snap wait system seed.loaded",
    "snap install aws-cli --classic",
    "systemctl enable --now docker",

    // Concurrent jobs may each run `sudo apt-get`; serialise them instead of failing one.
    "install -d -m 0755 /var/lib/sabf-runner",
    "install -m 0666 /dev/null /var/lib/sabf-runner/apt.lock",
    "cat > /usr/local/bin/apt-get <<'EOF'",
    "#!/bin/sh",
    'exec flock -w 900 /var/lib/sabf-runner/apt.lock /usr/bin/apt-get "$@"',
    "EOF",
    "chmod 0755 /usr/local/bin/apt-get",

    "useradd --create-home --shell /bin/bash runner",
    "usermod -aG docker runner",
    // The tests marked `# needs: root` and the network-namespace tests run through `sudo -n`.
    "echo 'runner ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/runner && chmod 0440 /etc/sudoers.d/runner",

    // The current runner release, fetched at every launch, so it never needs to update itself mid-burst.
    `version=$(curl -fsSL https://api.github.com/repos/actions/runner/releases/latest | jq -r .tag_name | sed 's/^v//')`,
    `curl -fsSL -o /tmp/runner.tar.gz "https://github.com/actions/runner/releases/download/v\${version}/actions-runner-linux-${runnerArch}-\${version}.tar.gz"`,
    // Separate commands, not `&&`: errexit, and so the ERR trap, ignores a failure anywhere but last in a chain.
    `for slot in ${slots}; do`,
    `  install -d -o runner -g runner ${RUNNER_ROOT}/$slot ${RUNNER_ROOT}/$slot/home`,
    `  tar -xzf /tmp/runner.tar.gz -C ${RUNNER_ROOT}/$slot`,
    `  chown -R runner:runner ${RUNNER_ROOT}/$slot`,
    "done",
    `${RUNNER_ROOT}/1/bin/installdependencies.sh`,
    "rm -f /tmp/runner.tar.gz",

    "imds=$(curl -fsS -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')",
    'instance=$(curl -fsS -H "X-aws-ec2-metadata-token: $imds" http://169.254.169.254/latest/meta-data/instance-id)',
    `token=$(/snap/bin/aws ssm get-parameter --region ${host.region} --name ${host.registrationParameter} --with-decryption --query Parameter.Value --output text)`,
    `for slot in ${slots}; do`,
    `  sudo -u runner ${RUNNER_ROOT}/$slot/config.sh --unattended --disableupdate --url https://github.com/${host.repository} --token "$token" --name ${host.label}-$instance-$slot --labels ${host.label} --work _work`,
    "done",

    "cat > /usr/local/sbin/sabf-runner-idle <<'EOF'",
    ...idleScript(host),
    "EOF",
    "chmod 0755 /usr/local/sbin/sabf-runner-idle",
    "cat > /usr/local/sbin/sabf-runner-reclaim.sh <<'EOF'",
    ...reclaimScript(),
    "EOF",
    "chmod 0755 /usr/local/sbin/sabf-runner-reclaim.sh",

    "cat > /etc/systemd/system/sabf-runner@.service <<'EOF'",
    "[Unit]",
    "Description=SABF CI: runner %i",
    "Wants=network-online.target docker.service",
    "After=network-online.target docker.service",
    "[Service]",
    "User=runner",
    // Each slot its own home, so concurrent jobs never write a cache another job is reading.
    `Environment=HOME=${RUNNER_ROOT}/%i/home`,
    // The runner reads its hook from its environment, and passes the slot's work directory on to it. The hook's name
    // must end in .sh (or .ps1, .js): the runner fails every job's set-up on any other.
    "Environment=ACTIONS_RUNNER_HOOK_JOB_STARTED=/usr/local/sbin/sabf-runner-reclaim.sh",
    `Environment=RUNNER_SLOT_WORK=${RUNNER_ROOT}/%i/_work`,
    `WorkingDirectory=${RUNNER_ROOT}/%i`,
    `ExecStart=${RUNNER_ROOT}/%i/run.sh`,
    "Restart=always",
    "RestartSec=5",
    // As the runner's own service template: SIGTERM to the listener only, so a job is given time to stop.
    "KillMode=process",
    "KillSignal=SIGTERM",
    "TimeoutStopSec=5min",
    "EOF",

    "cat > /etc/systemd/system/sabf-runner-idle.service <<'EOF'",
    "[Unit]",
    "Description=SABF CI: terminate the instance when no job has run for a while",
    "[Service]",
    "Type=oneshot",
    "ExecStart=/usr/local/sbin/sabf-runner-idle",
    "EOF",
    "cat > /etc/systemd/system/sabf-runner-idle.timer <<'EOF'",
    "[Unit]",
    "Description=SABF CI: idle check",
    "[Timer]",
    "OnActiveSec=1min",
    "OnUnitActiveSec=1min",
    "EOF",

    "systemctl daemon-reload",
    `systemctl start ${units}`,
    "systemctl start sabf-runner-idle.timer",
    "trap - ERR",
  ];
}

function idleScript(host: RunnerHost): string[] {
  return [
    "#!/bin/bash",
    "set -euo pipefail",
    // Until the first job the wait counts from when the runners started.
    "mark=/run/sabf-runner-busy",
    "[ -f $mark ] || touch $mark",
    "if pgrep -f Runner.Worker >/dev/null; then touch $mark; exit 0; fi",
    `(( $(date +%s) - $(stat -c %Y $mark) < ${host.idleMinutes * 60} )) && exit 0`,
    // Offline first, so a job queued from here goes to the next machine instead of to one shutting down; and once
    // more, for a job that arrived since the first look.
    "pgrep -f Runner.Worker >/dev/null && exit 0",
    "systemctl stop 'sabf-runner@*.service'",
    "systemctl poweroff",
  ];
}

/** The job-started hook: runs as `runner` before each job, with the slot's own environment. */
function reclaimScript(): string[] {
  return [
    "#!/bin/bash",
    "set -euo pipefail",
    // Before the slot's first job there is nothing to reclaim; inside a job container the path does not exist.
    '[ -d "${RUNNER_SLOT_WORK:-}" ] || exit 0',
    'sudo -n chown -R runner:runner "$RUNNER_SLOT_WORK"',
  ];
}
