#!/usr/bin/env bash
# VM lab: fleet-server in a container plus Ubuntu 24.04 Lima VMs running the agent under
# systemd. Unlike the container lab, these hosts really reboot.
#
#   lab/build-linux.sh          # once, and after code changes
#   lab/vm-lab.sh up            # the first run downloads the Ubuntu cloud image
#   export FLEET_SERVER=http://127.0.0.1:18081 FLEET_TOKEN=lab-admin-token-0000000001
#   fleetctl reboot --all --batch-size 1 --wait --yes
#   lab/webhook-receiver.py &   # optional: prints alert webhooks (see lab/vm-lab-alerting.toml)
#   lab/vm-lab.sh down          # stop VMs and server (keeps the VMs)
#   lab/vm-lab.sh destroy       # delete the VMs too
#
# Needs Docker (for the server) and Lima (`limactl`). VMs reach the server through
# host.lima.internal. Set VMS="fleet-vm-1 fleet-vm-2 fleet-vm-3" for more hosts.
set -euo pipefail
cd "$(dirname "$0")/.."
arch=$(docker info --format '{{.Architecture}}')
bin="$PWD/target-linux/$arch"
admin=lab-admin-token-0000000001
agent=lab-agent-token-0000000001
port=18081
read -r -a vms <<<"${VMS:-fleet-vm-1 fleet-vm-2}"

vm_status() {
  limactl list --format '{{.Status}}' "$1" 2>/dev/null || true
}

up() {
  [ -x "$bin/fleet-agent" ] || { echo "run lab/build-linux.sh first" >&2; exit 1; }

  if ! docker inspect fleet-vm-server >/dev/null 2>&1; then
    docker run -d --name fleet-vm-server -p 127.0.0.1:$port:8080 \
      --add-host=host.docker.internal:host-gateway \
      -v "$bin":/opt/fleet:ro -v "$PWD/lab/vm-lab-alerting.toml":/etc/fleet-alerting.toml:ro \
      -e FLEET_ADMIN_TOKEN=$admin -e FLEET_AGENT_TOKEN=$agent \
      ubuntu:24.04 bash -c '
        printf "listen = \"0.0.0.0:8080\"\ndatabase = \"/var/lib/fleet/fleet.db\"\npoll_interval_secs = 5\noffline_after_secs = 30\n" > /etc/fleet-server.toml
        cat /etc/fleet-alerting.toml >> /etc/fleet-server.toml
        exec /opt/fleet/fleet-server -c /etc/fleet-server.toml' >/dev/null
  fi

  for vm in "${vms[@]}"; do
    case "$(vm_status "$vm")" in
      Running) ;;
      Stopped) limactl start --tty=false "$vm" ;;
      *) limactl start --name="$vm" --tty=false --cpus=1 --memory=1 --disk=10 template:ubuntu-24.04 ;;
    esac
    # Lima mounts the home directory read-only, so the binary and unit are visible in the VM.
    limactl shell "$vm" sudo bash -euc "
      install -m 0755 '$bin/fleet-agent' /usr/local/bin/fleet-agent
      install -m 0644 '$PWD/deploy/fleet-agent.service' /etc/systemd/system/fleet-agent.service
      mkdir -p /etc/fleet-agent
      printf '%s\n' \
        'server_url = \"http://host.lima.internal:$port\"' \
        'token = \"$agent\"' \
        'heartbeat_interval_secs = 5' \
        'update_check_interval_secs = 300' \
        '[labels]' \
        'env = \"vmlab\"' \
        '' \
        '[[checks]]' \
        'name = \"lab-flag\"' \
        'command = [\"/bin/sh\", \"-c\", \"if [ -e /tmp/fleet-lab-fail ]; then echo CRITICAL: /tmp/fleet-lab-fail exists; exit 2; fi; echo OK: no failure flag\"]' \
        'interval_secs = 10' \
        '' \
        '[[checks]]' \
        'name = \"cron\"' \
        'command = [\"/bin/sh\", \"-c\", \"systemctl is-active --quiet cron && echo OK: cron is active || { echo CRITICAL: cron is not active; exit 2; }\"]' \
        'interval_secs = 10' > /etc/fleet-agent/config.toml
      chmod 600 /etc/fleet-agent/config.toml
      systemctl daemon-reload
      systemctl enable fleet-agent >/dev/null 2>&1
      systemctl restart fleet-agent"
    echo "$vm: agent running"
  done
  echo "lab up: FLEET_SERVER=http://127.0.0.1:$port FLEET_TOKEN=$admin"
}

down() {
  for vm in "${vms[@]}"; do
    if [ "$(vm_status "$vm")" = Running ]; then limactl stop "$vm"; fi
  done
  docker rm -f fleet-vm-server >/dev/null 2>&1 || true
}

destroy() {
  down
  for vm in "${vms[@]}"; do
    if [ -n "$(vm_status "$vm")" ]; then limactl delete -f "$vm"; fi
  done
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  destroy) destroy ;;
  *) echo "usage: $0 up|down|destroy" >&2; exit 2 ;;
esac
