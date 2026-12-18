# Fleet Manager

Fleet management for Linux hosts, written in Rust: inventory, OS patching, node operations
(including staggered reboots), alerting, Kubernetes upgrades, and disk encryption with
TPM2-backed remote unlock from the initramfs.

Ubuntu is supported first. RHEL, Rocky Linux and NixOS come later. See [ROADMAP.md](ROADMAP.md).

## Components

| Crate | What it is |
|---|---|
| `fleet-agent` | Daemon on each managed host. Sends a heartbeat (facts and metrics) to the server and runs the jobs it receives |
| `fleet-server` | Control plane: HTTP API and SQLite store. Dispatches jobs, runs batched rollouts, evaluates alert rules and sends webhooks |
| `fleetctl` | Admin CLI |
| `fleet-common` | Types shared by the other three crates |

Agents **pull**: each heartbeat returns the jobs waiting for that host, so hosts need no inbound ports.
Hosts are identified by `/etc/machine-id`.

## Quick start (local)

```sh
cargo build --release

# Server
export FLEET_ADMIN_TOKEN=$(openssl rand -hex 32) FLEET_AGENT_TOKEN=$(openssl rand -hex 32)
cat > server.toml <<CONF
listen = "127.0.0.1:8080"
database = "./fleet.db"
CONF
./target/release/fleet-server -c server.toml &

# Agent (on a Linux host; it uses /proc and /etc/machine-id)
cat > agent.toml <<CONF
server_url = "http://127.0.0.1:8080"
dry_run = true
[labels]
env = "dev"
CONF
./target/release/fleet-agent -c agent.toml facts   # print what this host would report
./target/release/fleet-agent -c agent.toml run &

# CLI
export FLEET_SERVER=http://127.0.0.1:8080 FLEET_TOKEN=$FLEET_ADMIN_TOKEN
./target/release/fleetctl hosts list
./target/release/fleetctl hosts show <hostname>
./target/release/fleetctl refresh -l env=dev
./target/release/fleetctl jobs list

# Patching (Ubuntu): plan first, then apply
./target/release/fleetctl patch security -l env=dev --dry-run --wait
./target/release/fleetctl patch security -l env=dev --wait
./target/release/fleetctl patch packages -p openssl -p libssl3t64 --host web-1 --wait
./target/release/fleetctl jobs show <job-id>

# Reboots always run as a rollout: one host at a time by default, stopping at the first failure.
# A reboot counts as done when the host checks in again with a new boot id.
./target/release/fleetctl reboot --host web-1 --wait
./target/release/fleetctl reboot -l env=dev --only-if-required --batch-size 2 --batch-delay 2m --wait

# Patch and reboot where needed, two hosts at a time, tolerating one failure
./target/release/fleetctl patch security -l env=dev --reboot-if-required --batch-size 2 --max-failures 1 --wait

./target/release/fleetctl rollouts list
./target/release/fleetctl rollouts watch <rollout-id>     # also: show, pause, resume, cancel
```

Jobs that wait for an offline host expire unrun: after 15 minutes for jobs that reboot, 24 hours
otherwise (`--pending-ttl` overrides this). A reboot queued for an offline host therefore never
fires days later when the host returns.

## Alerting

Rules are evaluated on the server every 30 s against each host's latest heartbeat. A rule's
condition is one of:

| Type | Fires when |
|---|---|
| `metric` | A metric crosses a threshold, e.g. `disk_used_pct_max > 90` (`fleetctl rules metrics` lists them) |
| `host_down` | No heartbeat for `after_secs`. Hosts rebooting for a job, or in an active rollout batch, are not "down" |
| `reboot_required` | The OS says a reboot is needed |
| `check` | A custom check on the host reports `min_status` (default `critical`) or worse |

An alert is `pending` until the condition has held for the rule's `for_secs`, then `firing`, then
`resolved`. While a host is offline its metric and check alerts keep their state rather than resolving.

**Custom checks** are commands with Nagios plugin semantics, defined in the *agent* config
(`[[checks]]`, see `deploy/agent.example.toml`). The server never sends commands to run, so the
admin token cannot run arbitrary code on hosts. `fleet-agent checks` runs them once locally.

**Notifications** go to generic JSON webhooks configured in the server config (see
`deploy/server.example.toml`). Deliveries are queued in the database with the alert change and
retried for about two hours; each is signed with HMAC-SHA256 when the webhook has a secret.
`lab/webhook-receiver.py` is a small receiver that verifies signatures.

```sh
fleetctl alerts list                      # open alerts; --state resolved for history
fleetctl rules list                       # rules from the config file and the API
fleetctl rules apply -f rules.toml        # create or replace API-managed rules
fleetctl webhooks test ops                # send a test event now
fleetctl webhooks deliveries --state failed
```

## Container lab (real Ubuntu, no VM needed)

```sh
lab/build-linux.sh        # builds Linux binaries inside Ubuntu 22.04
lab/ubuntu-lab.sh up      # server plus Ubuntu 22.04 and 24.04 agents (24.04 has libc-bin held)
export FLEET_SERVER=http://127.0.0.1:18080 FLEET_TOKEN=lab-admin-token-0000000001
fleetctl hosts list
fleetctl patch security --all --dry-run --wait
lab/ubuntu-lab.sh down
```

The containers have no systemd and cannot reboot, so test reboots and disk encryption on VMs.

## VM lab (real reboots)

```sh
lab/build-linux.sh
lab/vm-lab.sh up          # Ubuntu 24.04 Lima VMs with the agent under systemd
export FLEET_SERVER=http://127.0.0.1:18081 FLEET_TOKEN=lab-admin-token-0000000001
fleetctl reboot --all --batch-size 1 --yes --wait

# Alerting demo (rules in lab/vm-lab-alerting.toml)
FLEET_WEBHOOK_SECRET=lab-webhook-secret-000001 lab/webhook-receiver.py &
limactl shell fleet-vm-1 touch /tmp/fleet-lab-fail      # fires the lab-flag alert
fleetctl alerts list
limactl shell fleet-vm-1 rm /tmp/fleet-lab-fail         # resolves it
lab/vm-lab.sh down        # or `destroy` to delete the VMs
```

For production deployments, see `deploy/` for systemd units and example configs. Run the
server behind a TLS-terminating reverse proxy: the MVP authenticates with bearer tokens.

## API

All routes are under `/api/v1`. **Agent routes** (agent token):

| Method | Path | Purpose |
|---|---|---|
| POST | `/agent/heartbeat` | Report facts and metrics. The response contains the host's pending jobs |
| POST | `/agent/jobs/{id}` | Report a job's state: `running`, `rebooting` (with `boot_id`), `succeeded` or `failed` |

**Admin routes** (admin token):

| Method | Path | Purpose |
|---|---|---|
| GET | `/hosts?labels=k=v,…` | List hosts |
| GET, DELETE | `/hosts/{id-or-hostname}` | Show or delete a host |
| GET | `/jobs?host=&state=&rollout=&limit=` | List jobs |
| POST | `/jobs` | Create jobs: `{"selector": {...}, "spec": {"type": "..."}}`. Jobs that reboot may target one host only; use a rollout for more |
| GET | `/jobs/{id}` | Show a job |
| POST | `/jobs/{id}/cancel` | Cancel a job that is still pending or queued |
| GET | `/rollouts?state=&limit=` | List rollouts |
| POST | `/rollouts` | Create a rollout: `{"selector": {...}, "spec": {...}, "policy": {"batch_size": 1, "batch_delay_secs": 0, "max_failures": 0}}` |
| GET | `/rollouts/{id}` | Show a rollout and its jobs |
| POST | `/rollouts/{id}/pause`, `/resume`, `/cancel` | Control a rollout. Cancelling also cancels jobs it has not started |
| GET | `/alerts?state=open\|pending\|firing\|resolved&host=&rule=&limit=` | List alerts (default: open) |
| GET | `/alerts/{id}` | Show an alert |
| GET | `/alert-rules` | List rules, with their source (`config` or `api`) |
| GET, PUT, DELETE | `/alert-rules/{name}` | Show, create or replace, or delete an API-managed rule |
| GET | `/alerting/webhooks` | List webhooks (target host only, never secrets) |
| POST | `/alerting/webhooks/{name}/test` | Send a test event now |
| GET | `/alerting/notifications?state=&limit=` | Delivery history |

`GET /healthz` needs no token.

## Development

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace     # includes end-to-end tests: real server + real agent client
```

The agent also builds and runs on macOS, which is handy for development. Metrics from `/proc`
are empty there, and `host_id` must be set in the config because macOS has no `/etc/machine-id`.
