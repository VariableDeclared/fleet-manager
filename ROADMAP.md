# Fleet Manager — Roadmap

A fleet-management system written in Rust: a Linux agent plus a central control plane for
OS patching, node operations (including staggered reboots), alerting with custom rules,
Kubernetes detection and upgrades, and disk encryption adoption with remote unlock (including
root volumes unlocked from the initramfs).

**Status (2026-12-14):** Phases 0–5 are done. APT patching is validated on real Ubuntu 22.04 and 24.04 in the
container lab; reboots, rollouts and alerting (checks, host-down, signed webhooks) on Ubuntu 24.04 VMs in the VM lab
(`lab/`). 126 tests pass. **Next up: Phase 6 (Kubernetes), with Phase 10 W.0 (web UI foundations) once the UI
questions in section 6 are answered.**

---

## 1. Architecture decisions

| Decision | Choice | Rationale |
|---|---|---|
| Communication model | **Pull-based**: the agent sends a heartbeat, and the server replies with pending jobs and check definitions | Works behind NAT and firewalls, needs no inbound ports on hosts, and makes each heartbeat a single round trip |
| Transport | HTTP/JSON (axum server, reqwest client, rustls) | Simple to debug. gRPC can be added later if needed |
| Host identity | `/etc/machine-id` | Stable and unique per host, so no registration handshake is needed |
| Storage | SQLite via `sqlx` (runtime queries, JSON columns for specs and facts) | Single binary with no external DB to run. Postgres can come later |
| Auth (MVP) | Bearer tokens: one shared agent token and one admin token | mTLS and per-host enrollment are on the roadmap. TLS terminates at a reverse proxy at first |
| OS abstraction | `PackageManager` trait (via `async-trait`, so it works as `dyn`) chosen by `/etc/os-release` family | Ubuntu (APT) first. DNF and Nix get stub implementations that are filled in later |
| Command execution | `CommandRunner` trait: `SystemRunner`, `DryRunRunner`, `MockRunner` | Makes apt and kubeadm flows unit-testable, and gives a real dry-run mode |
| Remote unlock | **Clevis SSS `t=2` over `{tpm2, fleet}`.** The TPM seals one share, and a custom `fleet` pin releases the other once the server approves | Reuses audited crypto and the existing initramfs/dracut hooks. Neither the server nor the machine alone can unlock a disk |
| Key material store | Kubernetes Secrets (in etcd) behind a `KeyStore` trait, with envelope encryption behind a `Kek` trait. Never in the fleet SQLite DB | Decided 2026-12-10. No KMS today: etcd uses `secretbox` encryption at rest. KMS integration comes later behind the same traits |
| Unlock service | A separate, stateless `fleet-unlock-broker` Deployment with at least 2 replicas | Decided 2026-12-10. Hosts cannot boot while unlock is down, so unlock must not depend on the single-replica fleet-server |
| Provisioning | **Out of scope.** fleet-manager never installs an OS or encrypts root volumes | Decided 2026-12-10. Unencrypted root volumes are reported for compliance; fixing them belongs to the provisioning pipeline |
| Web UI | **SPA (React + TypeScript) that only talks to the public `/api/v1`**, embedded into `fleet-server`, with OIDC login handled server-side (session cookie) | The API stays complete because the CLI and UI share it, and it is still one binary to deploy. No tokens in the browser. *Proposed; framework open (see section 6)* |
| Agent build target | Linux at runtime, but it must still compile on macOS for development | Read `/proc` directly and use `libc::statvfs`, which avoids churn in the `sysinfo` API |

## 2. Workspace layout

```
fleet-manager/
├── Cargo.toml                 # workspace
├── crates/
│   ├── fleet-common/          # shared types: os, host facts/metrics, jobs, patch, rollouts, alerts, checks, API DTOs
│   ├── fleet-agent/           # daemon on Linux hosts
│   │   ├── sys.rs             # /proc parsers, uname, statvfs (the only unsafe code)
│   │   ├── facts.rs           # host facts and metrics
│   │   ├── exec.rs            # CommandRunner: system / dry-run / mock
│   │   ├── pkg/               # PackageManager trait; apt.rs (dnf/nix in phase 8)
│   │   ├── patch.rs           # patch orchestration: refresh, resolve, plan, apply
│   │   ├── jobs.rs            # job executor (patch, reboot)
│   │   ├── checks.rs          # custom checks from the agent config
│   │   └── agent.rs           # heartbeat loop, report-then-reboot
│   │                          # later: kubernetes.rs (phase 6), encryption/ (phase 7)
│   ├── fleet-server/          # control plane
│   │   ├── api.rs, store.rs   # HTTP API, SQLite store and migrations
│   │   ├── rollout.rs         # batched rollouts
│   │   └── alerting/          # rule engine, alert/outbox store, webhook delivery
│   └── fleetctl/              # admin CLI (clap)
├── web/                       # phase 10: UI source (React + TS + Vite); the built assets are embedded in fleet-server
├── lab/                       # container lab, VM lab (Lima), webhook receiver
├── deploy/                    # systemd units, example configs
└── ROADMAP.md
```

### Dependency versions (latest checked 2026-12-10)
tokio 1.53 · axum 0.8.9 · reqwest 0.13 (rustls) · sqlx 0.9 (sqlite) · clap 4.6 · serde 1 / serde_json 1 ·
toml 1.1 · anyhow 1 · thiserror 2 · tracing 0.1 / tracing-subscriber 0.3 · uuid 1 · chrono 0.4 ·
async-trait 0.1 · humantime 2.4 · tower-http 0.7 · libc 0.2

## 3. Core domain model (`fleet-common`)

- **`OsInfo`**: id, id_like, version_id, pretty_name, `OsFamily { Debian, RedHat, NixOS, Unknown }`
- **`HostFacts`**: hostname, os, kernel, arch, `boot_id`, boot_time, agent_version, labels, `Option<KubernetesInfo>`
- **`Metrics`**: load1/5/15, cpu_count, mem total/available, per-mount disk usage, uptime,
  pending_updates, security_updates, reboot_required. Exposed to alerting by string name, for example
  `load1`, `mem_used_pct`, `disk_used_pct:/`, `pending_updates`, `security_updates`, `uptime_days`, `reboot_required`
- **`Heartbeat`**: host_id, facts, metrics, check results → server replies with `PollResponse { jobs, checks, poll_interval_secs }`
- **`JobSpec`**:
  - `Patch { mode: Security | All | Full | Packages, packages, dry_run, reboot_if_required }`
  - `Reboot { only_if_required }`
  - `KubernetesUpgrade { target_version, kubeadm_mode: Apply | Node, drain }`
  - `RefreshFacts`
- **`JobState`**: (Queued →) Pending → Dispatched → Running → (Rebooting) → Succeeded | Failed | Cancelled | TimedOut | Expired.
  `Queued` jobs wait for their rollout batch; `Expired` jobs were never collected by their host
- **`Rollout`**: spec, selector, `RolloutPolicy { batch_size, batch_delay_secs, max_failures }`, state
  `Running | Paused | Succeeded | Halted | Cancelled`, current batch. Each job records its `rollout_id` and `batch`
- **`TpmInfo`** (in `HostFacts`): TPM present, version, PCR banks, Secure Boot state
- **`EncryptionInfo`** (in `HostFacts`): one entry per volume with
  `{ mount, device, encrypted, luks_version, cipher, pbkdf, unlock_methods: [passphrase|tang|tpm2|fleet|recovery|fido2] }`
- **Encryption jobs**: `EncryptionBind`, `EncryptionUnbind`, `EncryptionRotate`, `EncryptVolume { device, mode: New | InPlace }`
- **Host boot state**: `running` (agent heartbeat) or `awaiting_unlock` (initramfs unlock client), shown as separate states
- **`HostSelector`**: explicit ids/hostnames, label match, or all
- **Auto-labels** are merged with the labels from the agent config: `os.id`, `os.version`, `k8s.role`, `k8s.cluster`, `k8s.distribution`

## 4. Phased delivery

### Phase 0: Scaffolding ✅
- [x] Cargo workspace, four crates, CI (fmt, clippy `-D warnings`, test), `deploy/` examples
- [x] Shared types in `fleet-common` with serde round-trip tests

### Phase 1: Agent foundation (Ubuntu) ✅
- [x] Parse `/etc/os-release` and map it to an OS family plus a `SupportLevel` (tested against Ubuntu 24.04, RHEL 9, Rocky 9, NixOS and Mint samples)
- [x] Collect metrics from `/proc` and `statvfs`. Mounts are filtered to real local filesystems, so snap squashfs and NFS are skipped
- [x] `CommandRunner` (`SystemRunner`, `DryRunRunner`, `MockRunner`) with timeouts. Commands are tagged mutating or read-only, so dry-run still runs the read-only ones
- [x] Config file with `token` / `token_file` / `FLEET_AGENT_TOKEN`, labels, `ca_cert`, `dry_run`, and a `host_id` override
- [x] Heartbeat loop with exponential backoff (capped at 5 min) and ±10% jitter. After running any job it sends a heartbeat immediately
- [x] `fleet-agent facts` subcommand prints what the host would report, which helps when debugging
- [x] systemd unit
- [ ] *Moved to Phase 6:* k8s `node_name` / `kubeconfig` config options

### Phase 2: Control plane MVP ✅
- [x] axum server, SQLite store with migrations tracked in `PRAGMA user_version`. Tables: `hosts`, `jobs`. The rest arrive with their phases
- [x] Agent API: `POST /api/v1/agent/heartbeat`, `POST /api/v1/agent/jobs/{id}` (reports state running/succeeded/failed)
- [x] Admin API: hosts (list/show/delete), jobs (list/show/create/cancel)
- [x] Separate bearer tokens for agent and admin routes, compared in constant time
- [x] Job lifecycle:
  - jobs are claimed and dispatched atomically (`UPDATE … RETURNING`)
  - the server checks that the reporting host owns the job, and rejects invalid state transitions
  - a background reaper marks stuck jobs `timed_out`
- [x] Creating jobs is guarded: an empty selector is refused, and so is any named host that doesn't exist (typo protection)
- [x] `fleetctl`:
  - `hosts list/show/delete`, `jobs list/show/cancel`, `refresh`
  - output as table or `-o json`

### Phase 3: Patch management (Ubuntu / APT) ✅
- [x] A `PackageManager` trait in the agent (`pkg/`), with `Apt` as the first implementation.
      `pkg::for_os` picks the implementation by OS family, and other families get a clear "not supported yet" job failure
- [x] Parse `apt list --upgradable`. A package is a security update if any of its suites ends in `-security`
- [x] Modes:
  - `security`: `install --only-upgrade <security pkgs>`
  - `all`: `upgrade --with-new-pkgs`
  - `full`: `dist-upgrade`
  - `packages`: an explicit list, with names validated against Debian policy, so a name can never be read as an option
- [x] **Plan before applying.** An `apt-get -s` simulation runs immediately before the real run, and its
      `Inst`/`Remv` lines become the reported changes. A dry run is just the plan
- [x] apt runs with:
  - `DEBIAN_FRONTEND=noninteractive`, `--force-confdef --force-confold`, `NEEDRESTART_MODE=a`, `LC_ALL=C`
  - `DPkg::Lock::Timeout=600`. Verified in the lab: a patch waited about 30s for another apt process holding the lock, then succeeded
- [x] **Holds:**
  - held packages are excluded from `security` mode and reported as `held_back`
  - in `packages` mode, asking for a held package is refused
  - if a security update would change a held package, apt fails the whole transaction. The agent then
    simulates package by package and skips only the blocked ones
- [x] Report packages apt keeps back (phasing, or upgrades that need removals) as `not_upgraded`
- [x] Detect reboot-required (`/run/reboot-required` and `.pkgs`) and include it in the patch summary
- [x] Report pending and security update counts in heartbeats. They are cached (`update_check_interval_secs`,
      default 1h) and recounted right after any patch job
- [x] Structured job results: `JobResultData::Patch(PatchSummary)`, stored in a new `jobs.result` column
      (schema migration 2, with an upgrade test)
- [x] `fleetctl patch <security|all|full|packages> [-p pkg] [--dry-run] [--timeout] [--wait] <selector>`.
      `--wait` prints a per-host results table, and `jobs show` renders the summary
- [x] *Done in Phase 4:* `--reboot-if-required`
- [ ] *For Phase 7d:* the patch flow is ready for a post-update check before reboot, which will verify the initramfs unlock hook

**Findings from the Ubuntu lab** (real `apt` output, now used as test fixtures):
- `install --only-upgrade` with an **unknown** package name fails the whole command (exit 100). Only packages that are known but not installed are skipped
- Holding a package does not block upgrades of its dependents when the version constraints are loose (`>>`/`<<`).
  It does block when the dependency is pinned to an exact version
- `apt list` prints a "no stable CLI" warning on stderr. Parsing stdout only is fine
- Phased updates (`deferred due to phasing`) have not been observed in a container yet. The parser handles the
  documented header, but this needs confirming on a VM that has phased updates

### Phase 4: Node management and staggered rollouts ✅
- [x] **Pending-job TTL.** Every pending job has an `expires_at`; the reaper moves overdue ones to `expired` and
      they are never dispatched. Defaults: 15 min for jobs that can reboot, 1 h for `refresh_facts`, 24 h otherwise;
      `pending_ttl_secs` / `--pending-ttl` override. Migration 3 gives jobs left pending by older versions a one-day deadline
- [x] **Reboot job** (`{"type":"reboot","only_if_required":false}`). The agent reports `rebooting` with its current
      `boot_id` **before** running `systemctl reboot`, and only reboots once the server has acknowledged that report.
      The server completes the job when a heartbeat arrives with a **different boot id**; if the host does not come back
      within the job timeout (default 20 min from dispatch) the job times out. The agent cannot report a reboot job
      succeeded itself; it can only report that the reboot command failed
- [x] Jobs dispatched in the same heartbeat as a reboot are reported failed ("not started: the host is rebooting")
      rather than started and cut off. After asking systemd to reboot, the agent stops polling for 10 minutes
- [x] **Rollout engine** (`fleet-server/src/rollout.rs`), ticking every 5 s together with the reaper:
  - planned once at creation: hosts resolved and ordered by hostname, one job per host with its batch number.
    Batch 1 starts `pending`; later batches wait as `queued`
  - the next batch starts when every job in the current one is terminal and `batch_delay_secs` has passed
  - halts as soon as failures (`failed`, `timed_out`, `expired`; not `cancelled`) exceed `max_failures`, and cancels the
    jobs it has not started. Running jobs are never interrupted
  - pause (no new batches) / resume / cancel. Every write is guarded on the state it was planned from
  - *dropped:* a separate `health_timeout`. The reboot job's own timeout already covers "back and checking in";
    health gates based on alerts come with Phase 5
- [x] `POST /jobs` refuses a job that can reboot when it matches more than one host: rebooting several hosts at once
      must be a rollout with an explicit batch size
- [x] `fleetctl reboot <selector> [--only-if-required] [--batch-size 1] [--batch-delay 2m] [--max-failures 0] [--wait]`.
      It shows the matching hosts (warning about offline ones) and asks for confirmation; `--yes` skips this, and it
      refuses to proceed without a TTY
- [x] `fleetctl patch … --reboot-if-required`, and `--batch-size/--batch-delay/--max-failures` on `patch` to run it as a rollout
- [x] `fleetctl rollouts list|show|watch|pause|resume|cancel`, `fleetctl jobs list --rollout <id>`
- [x] `lab/vm-lab.sh`: Lima VMs (Ubuntu 24.04, systemd) for real reboots
- [ ] *Later:* order control-plane nodes first and drain before reboot (Phase 6); gate batches on alert health (Phase 5)

**Findings from the VM lab** (two Ubuntu 24.04 VMs, Lima `vz` driver, agent under systemd):
- Staggered reboot of both VMs, one at a time: 22 s end to end. Batch 2 was dispatched 1.3 s after batch 1's host came back
- Order on the host, from the journal: report `rebooting` → `systemctl reboot` → systemd stops the agent →
  new boot → first heartbeat with the new boot id completes the job
- `patch security --reboot-if-required --batch-size 1`: 114 security updates per VM, including a new kernel
  (6.8.0-147 → 6.8.0-155), each VM rebooted in turn; 4 minutes total
- With one agent stopped and `--pending-ttl 15s`: that host's job expired, the rollout halted, and the other VM's job was
  cancelled without rebooting it. When the stopped agent came back, the expired reboot did **not** fire
- `reboot --only-if-required` after patching: both hosts succeeded without rebooting
- Pause during the batch delay held the next batch past its start time; resume finished the rollout
- Lima's `vz` driver handles guest reboots, and `host.lima.internal` reaches ports published on the Mac's loopback

### Phase 5: Alerting ✅
- [x] Alert engine (`fleet-server/src/alerting/`) evaluates every enabled rule against every matching host's latest
      heartbeat, every `evaluation_interval_secs` (default 30 s)
- [x] Condition types: `metric { metric, op, threshold }`, `host_down { after_secs }`, `reboot_required`,
      `check { name, min_status }`. Metric names are validated against the list `fleetctl rules metrics` prints
- [x] `pending → firing → resolved` with `for_secs`; resolve notifications; repeat notifications every `renotify_secs`
      (default 4 h, 0 disables). A pending alert whose condition clears is forgotten
- [x] While a host is offline, its metric/check/reboot alerts keep their state (no false "resolved"); `host_down`
      covers the outage. A metric the host does not report, or a check it does not run, does not hold
- [x] **Custom alerts:** threshold rules on any named metric, and **custom checks**
  - *changed from the plan:* checks are defined in the **agent** config (`[[checks]]`: absolute program path and
    arguments, no shell, interval, timeout), not distributed by the server. A server that can send commands would
    turn the admin token into root on every host; today it can only patch and reboot. `fleet-agent checks` runs
    them once locally. Results (Nagios semantics; timeouts and missing programs are `unknown`) ride in each heartbeat
- [x] **Generic JSON webhook** notifier, configured in the server TOML (`[[alerting.webhooks]]`): optional HMAC-SHA256
      signature over `"<timestamp>.<body>"`, `X-Fleet-Delivery` id stable across retries, extra headers,
      `min_severity`, `send_resolved`. Redirects are not followed. `lab/webhook-receiver.py` is a verifying receiver
- [x] **Outbox:** notifications are inserted in the same transaction as the alert change, delivered by a worker every
      2 s, retried after 30 s, 2 min, 10 min, 30 min and 1 h, then marked failed. Events for the same alert and webhook
      are delivered in order. `fleetctl webhooks deliveries` shows the history; `fleetctl webhooks test` sends now
- [x] `host_down` is not raised for hosts with a job in `rebooting`, or with an unfinished job in a running or paused
      rollout. Other rules are unaffected
- [x] Rules from the config file (read-only through the API, synced at startup) and from the API/CLI
      (`fleetctl rules list|show|apply -f|delete`). Removing or disabling a rule resolves its alerts; deleting a host
      resolves its alerts first, with notifications
- [x] `fleetctl alerts list|show`, check results in `fleetctl hosts show`
- [x] Resolved alerts and finished deliveries are pruned after `history_days` (default 30)
- [ ] *Later:* Slack, PagerDuty and email notifiers; grouping several alerts into one notification; acknowledgements
      and user-defined silences (Phase 9 / W.3); gating rollout batches on alerts (Phase 4 follow-up)

**Findings from the VM lab** (two Ubuntu 24.04 VMs, rules in `lab/vm-lab-alerting.toml`, 5 s evaluation):
- A failing check (critical) and a stopped `cron` (warning) each fired within one evaluation, were delivered once with
  signatures verified by the independent Python receiver, and resolved within seconds of being fixed
- An agent stopped right before a reboot rollout was queued for it stayed silent for 70 s against a 30 s `host_down`
  rule without an alert while the reboot job was pending; `host_down` fired within a second of the job expiring and
  resolved as soon as the agent came back
- With the receiver down, the first attempt failed (connection refused); the 30 s retry delivered it
- The server container reaches a receiver on the Mac through `--add-host=host.docker.internal:host-gateway`

### Phase 6: Kubernetes enablement
- [ ] **Detection**:
  - kubeadm: `/etc/kubernetes/{admin,kubelet}.conf`, binaries
  - k3s: `/etc/rancher/k3s`
  - RKE2: `/etc/rancher/rke2`
  - MicroK8s: snap
  - role: control-plane if static manifests exist in `/etc/kubernetes/manifests`
  - versions of kubelet, kubeadm and kubectl
  - held packages (`apt-mark showhold`), pins in `/etc/apt/preferences.d`
  - pkgs.k8s.io repo minor (`/core:/stable:/v1.XX/`)
  - cluster identity = API server URL from `kubelet.conf`
- [ ] `fleetctl k8s clusters` groups hosts by cluster
- [ ] **kubeadm upgrade on Ubuntu**, one job per node:
  1. Validate the skew: target minor ≤ current minor + 1
  2. If the minor changes, rewrite the pkgs.k8s.io source to the new minor, then run `apt-get update`
  3. Upgrade kubeadm: `apt-mark unhold kubeadm` → install `kubeadm=<ver>-*` → `apt-mark hold kubeadm`
  4. Run `kubeadm upgrade apply v<ver> -y` on the **first** control plane, and `kubeadm upgrade node` on the others
  5. Drain the node (when `drain`), using the agent's kubeconfig
  6. Upgrade kubelet and kubectl the same way: unhold → install → hold
  7. Run `systemctl daemon-reload && systemctl restart kubelet`, then uncordon
- [ ] The cluster upgrade is a rollout: control planes first, one at a time (the first gets `Apply`), then workers in configurable batches
- [ ] `fleetctl k8s upgrade --cluster <id> --version 1.31.4 [--drain] [--worker-batch-size N]`
- [ ] k3s, RKE2 and MicroK8s are detect-only in the MVP. Upgrading them returns `Unsupported`

### Phase 7: Disk encryption adoption and remote unlock

**Goals:**
1. Know which hosts and volumes are encrypted, and drive adoption towards 100%.
2. Unlock encrypted volumes at boot, including **root volumes from the initramfs**, without anyone at a console.
3. Make patching and staggered reboots of encrypted hosts safe and unattended, with no host left stuck at a passphrase prompt.

**Decisions (2026-12-10):**
- Every managed host has a **TPM2**.
- **Tier 2 (unlock through the fleet server, with approval) is the primary mechanism.** Tang (Tier 1) is deferred and optional.
- **The server holds key material** at first, stored as **Kubernetes Secrets (etcd)**. The fleet server runs on Kubernetes.
- Initramfs networking must support **DHCP and static** addressing.
- **Unlock runs as a separate HA service**, `fleet-unlock-broker`.
- **No KMS today.** etcd encryption at rest uses `secretbox`. KMS integration is future work (see 7f).
- **Secure Boot is enabled on every host.** PCR 7 binding is therefore meaningful, and Secure Boot being off is treated as an incident.
- **An admin holds the recovery key**: a single operator age identity.
- **Provisioning is out of scope.** The fleet never encrypts root volumes. It reports unencrypted ones, and fixing
  them happens in the provisioning pipeline outside fleet-manager.
- **Design assumption:** fleet-manager does **not** manage root unlock for the nodes of the Kubernetes cluster that
  hosts it (fleet-server, the unlock broker, etcd). Those nodes unlock on their own, e.g. TPM2-only or a console.
  This rules out the bootstrap deadlock, where nodes need the fleet to boot and the fleet needs the nodes to run.
  Guardrail: the server refuses to bind the `fleet` pin to root volumes on hosts labelled `fleet.io/role=fleet-infra`.

#### 7.0 Prerequisite: per-host identity
- [ ] Per-host enrollment: a one-time token is exchanged for a client certificate, then the host uses mTLS,
      with certificate rotation. This was pulled forward from Phase 9 because key release cannot depend on a token every agent shares
- [ ] **The client key lives in the TPM and cannot be exported.** Both the agent and the initramfs unlock client use it,
      so copying the disk does not let anyone impersonate the host. Implement with `tss-esapi` (ECDSA P-256) as a custom
      rustls signing key. Fallback: a key file sealed to the TPM

#### 7a Inventory and compliance
This step is cheap and depends on nothing else, so it can be pulled forward right after Phase 3.
- [ ] Map each mount to its backing devices with `lsblk --json -o NAME,PATH,TYPE,FSTYPE,MOUNTPOINTS,UUID,PKNAME`.
      Walk down through LVM and mdraid; a volume is encrypted if a `crypt` layer sits beneath it.
      Cover `/`, `/var`, `/home`, data volumes and swap. `/boot` is expected to be plain
- [ ] Read LUKS2 details with `cryptsetup luksDump --dump-json-metadata`: cipher, PBKDF, keyslots, and the
      tokens (clevis, systemd-tpm2) that show how each volume unlocks
- [ ] TPM inventory from `/sys/class/tpm/tpm0` (version, PCR banks) and Secure Boot state from efivars
- [ ] Add auto-labels `fleet.io/root-encrypted`, `fleet.io/disk-encryption=full|partial|none`, `fleet.io/secure-boot`,
      and the metric `unencrypted_volumes`
- [ ] Add built-in alert rules (these need Phase 5):
  - volume not encrypted
  - LUKS1, or a weak PBKDF
  - no recovery keyslot
  - no fleet binding on a host that reboots unattended
  - **Secure Boot disabled: critical.** It should never happen, and fleet binding is refused while it is off
- [ ] `fleetctl encryption report`: adoption percentage across the fleet, broken down by label and by volume

#### 7b Tier 2: remote unlock through the fleet server, using the TPM (primary)
- [ ] **Binding:**
      `clevis luks bind -d <dev> sss '{"t":2,"pins":{"tpm2":{"pcr_bank":"sha256","pcr_ids":"7"},"fleet":{...}}}'`
  - **tpm2 share:** sealed to PCR 7 (Secure Boot policy). A disk moved to another machine is useless
  - **fleet share:** a custom pin, `clevis-{encrypt,decrypt}-fleet`, backed by a static (musl) `fleet-unlock` binary
    1. At bind time the pin generates a random 256-bit wrapping key and encrypts its share with it (JWE, A256GCM)
    2. It registers the wrapping key with the server under `(host_id, luks_uuid, key_id)`
    3. At boot it fetches the wrapping key, but only if the server approves
  - So the server holds a wrapping key for one share and never a disk key. A stolen disk has no TPM, and a stolen
    whole machine is refused by the server
- [ ] **Boot flow:**
  1. The initramfs brings up the network (see below)
  2. `fleet-unlock` authenticates with mTLS, using the TPM key, and is recorded as `awaiting_unlock`
  3. The policy check passes
  4. The server releases the wrapping key
  5. Clevis combines the two shares and unlocks the volume
  6. The system switches to the real root and the normal agent takes over
- [ ] **Policies** (per host or per label):
  - `auto`: release immediately, audited and revocable
  - `approval`: an operator runs `fleetctl unlock <host>`
  - `job-scoped`: a reboot or patch job started by the fleet pre-authorizes **exactly one** unlock within N minutes
  - `deny`: the host is marked stolen or decommissioned, and its key is never released
- [ ] **Unlock broker (decided): a separate, stateless `fleet-unlock-broker` Deployment with at least 2 replicas, and a PodDisruptionBudget.**
  - When the broker is down, no encrypted host can finish booting, so its availability must not depend on the
    main fleet-server, which is a single replica because it uses SQLite
  - The broker reads wrapping keys from Secrets, and reads unlock grants from Kubernetes objects (an `UnlockGrant` CRD, or ConfigMaps)
  - The main server creates the grants. A job-scoped grant is consumed when it is used
- [ ] **Key storage in Kubernetes:**
  - A `KeyStore` trait. The first implementation is `KubernetesSecretStore`: one Secret per volume in a dedicated
    namespace (`fleet-keys`), labelled with the host id and LUKS UUID. Vault or a KMS can follow later
  - **Required:** etcd encryption at rest. With no KMS, use `EncryptionConfiguration` with **`secretbox`** as the first
    provider. Without it, Secrets sit in etcd and its backups as base64.
    - The secretbox key is a file on the hosting cluster's control-plane disks. Those disks are encrypted and unlock
      themselves (see the design assumption), so the key is only exposed while a node is running and unlocked
    - Document how to rotate the secretbox key (add the new key first, rewrite all Secrets, then remove the old key)
    - Keep etcd backups separate from the secretbox key. A backup together with its key equals every wrapping key in plaintext
  - RBAC: only the broker's ServiceAccount may `get` in `fleet-keys`, and the server's may `create`/`delete`.
    No `list` for humans. The API server audit policy logs every Secret read in that namespace
  - Key material never enters the fleet SQLite database or its backups
  - Preflight: `fleetctl encryption preflight` checks:
    - the namespace and RBAC
    - that kube-apiserver runs with `--encryption-provider-config`, and that its first provider for Secrets is
      `secretbox`, `aesgcm` or `kms`, not `identity`. This reuses Phase 6 detection
    - by spot-checking that a test Secret in etcd is stored as `k8s:enc:` and not as plaintext

    Storing keys is refused if the preflight fails
  - Crypto-shred: deleting the Secret destroys the fleet share. Destroying the escrowed recovery key completes the shred
- [ ] **PCR 7 and updates.** PCR 7 changes when the Secure Boot state or the db/dbx change, e.g. updates to `secureboot-db`
      or `shim-signed`, or firmware updates via fwupd. TPM unseal then fails, and with `t=2` the host will not unlock.
  - The patch flow (Phase 3) recognizes updates that affect PCR 7
  - **Maintenance keyslot:** a second binding, the `fleet` pin alone, with a policy that is only ever
    `approval` or `job-scoped`, never `auto`. A reboot that changes PCR 7 grants this slot for one use.
    After boot the agent re-seals the tpm2 share (`clevis luks regen`) and the grant is consumed
  - Do not use PCRs 4, 8 or 9 (kernel, initramfs, cmdline): they change on every kernel update.
    Later: signed PCR policies (`systemd-pcrlock` / `systemd-measure`)
- [ ] Future: TPM remote attestation, where the unlock request carries a quote over the PCRs and the broker verifies the boot chain

#### 7b′ Tier 3: break-glass (required, because `t=2` is strict)
- [ ] Recovery keys:
  - one per volume, in its own keyslot
  - encrypted to the **admin's age recipient** (public key) and stored as a Secret. The server only has the
    recipient, so it can never decrypt a recovery key
  - `fleetctl encryption recovery-key <host>` returns the encrypted blob, and the admin decrypts it **locally** with
    their age identity. Every retrieval is audited and forces the key to be rotated after use
- [ ] **Single custody** means there is a bus-factor risk. Recommended mitigations:
  - keep the age identity on a hardware token (`age-plugin-yubikey`), with a second, sealed offline backup
  - provide `fleetctl encryption rewrap` for when the admin key changes. It decrypts locally with the old identity
    and re-encrypts to the new recipient, so plaintext never reaches the server
- [ ] Optional: `dropbear-initramfs` SSH unlock, with the fleet managing `authorized_keys` and restricting it to `cryptroot-unlock`

#### 7b″ Tier 1: Tang (deferred, optional)
- [ ] Add Tang as an alternative to `fleet` inside the SSS policy, e.g. `t=2 {tpm2, sss t=1 {fleet, tang}}`.
      This gives automatic unlock on trusted networks

#### 7c Adoption (encrypting volumes)
- [ ] **Already-encrypted volumes that use a passphrase:** add the SSS binding, then rotate the passphrase into an escrowed recovery key
- [ ] **New or empty data volumes:** `luksFormat --type luks2`, bind, `mkfs`, then write `crypttab` and `fstab`. Fully automated
- [ ] **Existing data volumes, encrypted in place** with `cryptsetup reencrypt --encrypt --reduce-device-size 32M`:
  - ext4 must be shrunk first. **XFS cannot shrink**, so XFS volumes need a copy-migration instead
  - Gates: a confirmed backup, a dry-run plan, a free-space check, and one volume at a time
  - Reencryption can resume after a crash, and the agent must handle that
- [ ] **Root volumes:** the fleet **never encrypts them** (provisioning is out of scope). It binds root volumes that are already
      encrypted, and reports unencrypted ones through compliance labels, alerts and `fleetctl encryption report`
- [ ] **Per-OS mechanics:**
  - Ubuntu: initramfs-tools with `clevis-initramfs` and `clevis-tpm2`
  - RHEL/Rocky: dracut with `clevis-dracut`
  - NixOS: declarative `boot.initrd.clevis`
  - Verify in the lab that the tpm2 pin and the custom pin are both copied into the initramfs

#### 7d Safety integration with other phases (non-negotiable)
- [ ] **Patching (Phase 3).** After any kernel or initramfs update, check the new image (`lsinitramfs` / `lsinitrd`) for:
  - the Clevis hook, `tpm2-tools`, the `fleet` pin, the `fleet-unlock` binary and the CA
  - the network parameters
  - the NIC driver module
  If anything is missing, **fail the job and refuse to reboot**
- [ ] **Pre-reboot checks:**
  - the binding is present
  - the TPM unseals with the current PCRs
  - the broker is reachable and a dry-run unlock request is authorized
  - the initramfs network config still matches the host's current network config
  - if the reboot will change PCR 7, the maintenance-slot grant exists
- [ ] **Rollouts (Phase 4):**
  - `awaiting_unlock` is its own state, not "down"
  - fleet reboots issue job-scoped grants
  - the health timeout allows time for unlock
- [ ] **Alerting (Phase 5):**
  - while a host is `awaiting_unlock`, suppress `HostDown` and instead fire "awaiting unlock for more than N minutes"
  - also alert on: TPM unseal failure, broker unreachable, unlock denied, binding drift, and repeated unlock requests (possible tampering)

#### 7e Initramfs networking (DHCP and static)
- [ ] **DHCP:** `ip=:::::<iface>:dhcp`. Pin a single NIC, so the initramfs doesn't wait for DHCP on every interface
- [ ] **Static:**
  - The agent derives the setting from netplan:
    `ip=<addr>::<gw>:<netmask>:<hostname>:<iface>:none:<dns0>:<dns1>`
  - DNS is required, because the broker is reached by hostname for TLS. The fleet hook writes `resolv.conf`
    from `/run/net-<iface>.conf`
- [ ] Apply the setting through `/etc/default/grub.d/90-fleet-unlock.cfg` followed by `update-grub`
      (on RHEL, `grubby` and dracut `rd.neednet=1`)
- [ ] **Drift detection:** whenever netplan changes (e.g. a new static IP or NIC), recompute and compare.
      A mismatch blocks reboots (7d). Validate that the interface name and driver exist in the initramfs
- [ ] **Teardown:** flush the addresses configured in the initramfs before netplan/networkd takes over, a known
      Ubuntu problem. Test on every supported LTS
- [ ] **Out of initial scope:** bonds, VLANs, and IPv6-only networks

#### 7f Future: KMS integration
- [ ] A `Kek` trait for envelope encryption: wrapping keys are stored encrypted under a KMS key-encryption key, so a dump of etcd or the Secrets is useless without the KMS
  - implementations: `Local` (none, today), then **HashiCorp Vault Transit first** (decided 2026-12-10).
    AWS KMS, GCP KMS and Azure Key Vault may follow
  - Vault specifics:
    - the broker authenticates with the Vault Kubernetes auth method, using its ServiceAccount
    - the policy allows only `encrypt`/`decrypt` on a dedicated Transit key (`fleet-unlock`)
    - Transit key versions allow online rotation, followed by `rewrap`
  - the broker unwraps keys per request, and that access is audited by the KMS as well
- [ ] Migration: re-wrap every stored key under the KMS key, online, as a resumable job
- [ ] Recommend switching the hosting cluster's etcd encryption to a KMS v2 provider at the same time. This is cluster config, not fleet code
- [ ] Optionally move the recovery escrow to the KMS too. Keep the admin age path for break-glass

#### Testing
- Lab: QEMU with OVMF (Secure Boot) and swtpm, Ubuntu LUKS2 root volumes, and the broker on kind. Test both DHCP and static networking
- Scenarios to cover:
  - normal reboot, with each policy
  - broker down
  - host marked `deny`
  - disk moved to another VM (TPM mismatch)
  - a dbx update that changes PCR 7 (the maintenance slot path)
  - a kernel update with a deliberately broken initramfs hook (the reboot must be refused)
  - a static IP change without updating the cmdline (the reboot must be blocked)

### Phase 8: Additional operating systems
- [ ] **RHEL / Rocky Linux (DNF)**:
  - `dnf check-update` (exit code 100 means updates are available)
  - `dnf updateinfo list --security`, `dnf upgrade --security`
  - `needs-restarting -r`
  - versionlock plugin for Kubernetes pins
  - pkgs.k8s.io rpm repos
- [ ] **NixOS (immutable)**:
  - patching = `nixos-rebuild switch --upgrade`, or a pinned flake input update + `nixos-rebuild boot`
  - reboot-required = compare `/run/booted-system` with `/run/current-system` (kernel/initrd)
  - rollback via generations
  - Kubernetes is declared in the config (`services.kubernetes`), so an upgrade bumps the channel/flake rather than unpinning packages
- [ ] Possibly other immutable OSes (Fedora CoreOS / rpm-ostree, Flatcar)

### Phase 9: Hardening and production readiness
- [ ] *Moved to Phase 7 (step 7.0):* mTLS with per-host enrollment
- [ ] Optional built-in TLS on the server
- [ ] *Moved to Phase 10 (W.0):* RBAC for admin users, and an audit log of every action
- [ ] Server-delegated drain: run the drain/uncordon for workers from a control-plane agent, so workers need no admin kubeconfig
- [ ] Maintenance windows, and alert silences/inhibitions defined by users
- [ ] Prometheus `/metrics` endpoint on the server, and an optional OpenTelemetry export
- [ ] Postgres backend, and HA for the server
- [ ] Packaging: `.deb` (cargo-deb), `.rpm` (cargo-generate-rpm), Nix flake/module
- [ ] *Moved to Phase 10:* Web UI
- [ ] Agent self-update

### Phase 10: Web UI (parallel track)
The UI runs alongside the other phases. W.0 and W.1 can start once Phase 4 is done; each later milestone
follows the phase that provides its backend.

**Principles:**
- **API-first.** The UI is just another client of `/api/v1`, exactly like `fleetctl`. There is no UI-only business logic
  and no private endpoints. Anything the UI can do, the CLI and automation can do too
- **One binary.** The built assets are embedded in `fleet-server` (`rust-embed`), behind a cargo feature `ui`,
  so the server still builds without Node. They are served same-origin
- **Safe by default.** Every mutating flow is the same sequence:
  1. Selector
  2. Live preview of the matched hosts
  3. Plan: a dry run where one exists
  4. Explicit confirmation, which must be typed for fleet-wide or large targets
  5. Submit as a rollout, with conservative default batching
- **No secrets in the browser.** Recovery keys stay CLI-only, because the admin decrypts them locally with age
- Strict CSP with no inline scripts, standard security headers, keyboard accessible, light and dark themes

#### W.0 Foundations
- [ ] **Human authentication: OIDC with a backend-for-frontend (BFF) pattern.**
  - `fleet-server` performs the authorization-code + PKCE flow and issues an `HttpOnly; Secure; SameSite=Strict`
    session cookie. Access and refresh tokens never reach JavaScript
  - CSRF protection: SameSite=Strict, plus an `Origin` check and a required custom header on mutating requests
  - The admin bearer token remains for automation, re-scoped as service-account tokens with roles.
    `fleetctl` gains OIDC device-flow login
- [ ] **RBAC** (pulled forward from Phase 9). Roles are mapped from IdP groups:
  - `viewer`: read only
  - `operator`: patch, reboot, rollouts, cancel
  - `admin`: rules, checks, deleting hosts, settings
  - `unlock-approver`: Tier 2 unlock approvals and denials
- [ ] **Audit log** (pulled forward from Phase 9). Every mutating API call records:
  - who (user or service account) and when
  - the action
  - the selector, the resolved host count and the job/rollout ids
  - the outcome

  It is queryable through the API and the UI, and can be exported (JSON lines)
- [ ] **Step-up authentication** for high-risk actions (fresh re-authentication via OIDC `max_age`; WebAuthn later):
  - unlock approve/deny
  - `deny` / crypto-shred
  - fleet-wide operations
  - deleting hosts
- [ ] **Live updates:** a Server-Sent Events stream, `GET /api/v1/events`, carrying job state changes, host
      online/offline, rollout progress, alerts and unlock requests. `fleetctl --wait` switches from polling to it
- [ ] **API additions:**
  - server-side pagination, filtering and sorting for hosts and jobs
  - `GET /api/v1/summary` for dashboard aggregates
  - `POST /api/v1/hosts/resolve`: selector → matched hosts, for live previews and CLI confirmation prompts
- [ ] **OpenAPI** generated from the Rust types (`utoipa`), and a TypeScript client generated from it.
      CI fails if the spec and the client drift apart
- [ ] **Tooling:**
  - Vite build and the `ui` cargo feature in CI
  - Playwright end-to-end tests against the container lab (`lab/ubuntu-lab.sh`)

#### W.1 Read-only fleet view
- [ ] **Overview dashboard:** hosts online/offline, OS and version distribution, hosts with pending **security** updates,
      reboot required, and stale agents (old version or not seen recently)
- [ ] **Hosts table:** label filters, search, sortable columns (the same data as `fleetctl hosts list`), and saved views
- [ ] **Host detail:** facts, labels, metrics, disks, update counts, and job history
- [ ] **Jobs:** list and detail. The detail shows the patch summary (changes, security flags, held back, reboot) and the output log

#### W.2 Operations (needs Phase 4)
- [ ] **Patch wizard:**
  1. Selector, with a live host preview
  2. Mode
  3. **Aggregated dry-run plan**, e.g. "libssl3t64 → 3.0.13-0ubuntu3.18 on 37 hosts, 4 hosts hold libc-bin"
  4. Batching
  5. Confirm
- [ ] **Reboot / rollout wizard**, and a **live rollout view:** batches, per-host state, `rebooting`, failures,
      and pause / resume / cancel
- [ ] Cancel pending jobs. Re-run on failed hosts only

#### W.3 Alerting (needs Phase 5)
- [ ] Active alerts, with history and acknowledgements
- [ ] **Rule editor** with a live preview: "would fire now on N hosts"
- [ ] **Custom checks editor**
- [ ] Silences and maintenance windows
- [ ] A "send test notification" button for notifiers

#### W.4 Kubernetes (needs Phase 6)
- [ ] Clusters view: nodes, roles, kubelet/kubeadm versions, version-skew warnings, held packages
- [ ] **Upgrade wizard:** target version validated against skew rules, control planes first, with live progress

#### W.5 Disk encryption (needs Phase 7)
- [ ] Adoption dashboard: fleet percentage by label and per-volume compliance, including Secure Boot and TPM status
- [ ] **Unlock queue:** hosts in `awaiting_unlock`, with approve/deny. Requires the `unlock-approver` role plus step-up authentication. Every decision is audited
- [ ] Health: unlock broker replicas, binding drift, PCR-7 maintenance grants
- [ ] Recovery keys are deliberately **not** in the UI. The UI links to the CLI procedure

### Known gaps and fixes (Phases 0–5)
- With one shared agent token, any agent can claim any `host_id`. The server does check that a
  job's reporter is the job's owner, but true per-host identity needs mTLS (Phase 7, step 7.0)
- Agents cannot cancel a job that is already running. Only `pending` jobs can be cancelled
- Hostnames are not unique. `find_host` returns a conflict if a hostname is shared; use the host id in that case
- Any reboot of the host completes a `rebooting` job, not only the one the agent asked for. That is fine for
  "the host came back", but a crash and reboot in the same window would also count as success
- `fleetctl reboot` resolves the selector on the client to show the confirmation; the server resolves it again when
  creating the rollout. A host registering in between could be included without being shown. W.0's
  `POST /hosts/resolve` plus a "resolved host list" in the create request will close this
- Not yet tested: restarting the server mid-rollout. All rollout state is in SQLite, so it should resume on the next tick
- Alerting sends one webhook request per alert event; a fleet-wide outage means one request per host. Grouping comes
  with richer notifiers
- `host_down` is suppressed for a host with a *pending* job in an active rollout, so a host that is really down when
  a rollout starts is quiet until that job expires (15 min by default for reboots). The rollout itself reports the
  expiry as a failure and halts
- A resolved alert keeps the summary it had while firing (what was wrong), not the healthy value
- No way yet to redeliver a failed notification by hand, acknowledge an alert or silence one

- **Fixed:** the agent crashed at startup on hosts without the `ca-certificates` package, because reqwest 0.13's
  platform verifier requires system roots. Now, with `ca_cert` set, the agent trusts **only** that CA; plain http never
  loads roots; and https without `ca_cert` fails with a clear message
- **Fixed:** logs went to stdout and broke `fleet-agent facts` JSON output. Logs now go to stderr, with colours only on a TTY
- **Fixed:** bind-mounted files such as `/etc/resolv.conf` were reported as disks. Only directories are reported now

### Library notes
- **sqlx 0.9** rejects SQL built at runtime. Queries use `concat!` with the `job_cols!()` / `host_cols!()`
  macros so they stay `&'static str`; anything truly dynamic needs `sqlx::AssertSqlSafe`
- **reqwest 0.13** puts `RequestBuilder::query` behind the `query` feature (enabled in `fleetctl`).
  `add_root_certificate` is deprecated; use `tls_certs_only` / `tls_certs_merge`
- **MSRV is 1.88**, because the code uses let-chains

## 5. Testing strategy

- **Unit tests** for the pure logic:
  - os-release parsing
  - parsing `apt list --upgradable`, `apt-mark showhold` and `dnf updateinfo`
  - alert rule evaluation and its state machine
  - rollout batching and ordering (control planes first)
  - k8s version-skew validation
- **Flow tests** run apt and kubeadm sequences against `MockRunner` and assert the exact command order
- **Integration tests** start the server in-process with an in-memory SQLite database and drive it with a fake agent
- **Encryption lab**: QEMU with swtpm, LUKS root volumes and Tang containers (see Phase 7)
- **Container lab** (`lab/build-linux.sh`, `lab/ubuntu-lab.sh up`): the real server plus Ubuntu 22.04 and 24.04 agents,
  for package management. Containers have no systemd and cannot reboot
- **VM lab** (`lab/vm-lab.sh up`): Ubuntu 24.04 Lima VMs with the agent installed as a systemd service, for reboots and
  rollouts. The same VMs are the starting point for the encryption lab (which also needs swtpm/QEMU)
- **UI end-to-end tests:** Playwright against the container lab, including the RBAC and CSRF negative cases
- **End-to-end tests** run on Ubuntu VMs (Multipass/Lima, or a kind/kubeadm lab) for patching, staggered reboots and kubeadm upgrades

## 6. Open questions to decide

1. **Server-delegated drain:** is it acceptable for the MVP to require an admin kubeconfig on workers when drain is
   enabled? The alternative is to build server-delegated drain early.
2. **Web UI:**
   - Framework: React + TypeScript (recommended: largest ecosystem, and TanStack Query/Table fit the polling-and-tables
     workload), or Svelte, or Rust-native (Leptos)?
   - Which OIDC identity provider (Keycloak, Entra ID, Okta, Google, Dex)?
   - Should `fleetctl` also move to OIDC device flow, or keep service tokens only?
3. **Storage:** is SQLite enough, or is Postgres/HA required from the start?
4. **Fleet size:** how many hosts are expected? The answer sets the heartbeat interval and decides whether long-polling or a push channel is needed.
5. **Kubernetes distributions:** is kubeadm the only target, or must k3s and RKE2 upgrades also be in scope early?

**Resolved 2026-12-14:** the first notifier is a generic JSON webhook.

**Resolved 2026-12-10:**
- TPM2 is on every host, and Secure Boot is enabled everywhere
- Tier 2 is primary
- Unlock runs as a separate HA broker
- Key material is stored as Kubernetes Secrets with etcd `secretbox` encryption; KMS integration comes later, Vault Transit first
- An admin holds the recovery age key
- Provisioning is out of scope
- Initramfs networking covers DHCP and static
- The hosting cluster's nodes are not unlocked by the fleet

## 7. Next session: start here

1. **Phase 6: Kubernetes enablement** (detection, version-skew checks, kubeadm upgrades through APT unpinning).
   Answer open questions 1 (drain) and 5 (distributions) in section 6 first. The VM lab can host a small kubeadm cluster
2. **Phase 10 W.0** (OIDC sessions, RBAC, audit log, SSE events, OpenAPI) can run in parallel once the UI questions in
   section 6 are answered. Rollouts and alerts are ready for the W.2 and W.3 views
3. **Optional, can be pulled forward:** the Phase 7a encryption inventory (read-only `lsblk`/`cryptsetup` facts)
4. Still open from Phase 3: confirm phased-update parsing. The VM lab had no phased updates pending on 2026-12-14;
   recheck `apt-get -s upgrade` on the VMs from time to time
