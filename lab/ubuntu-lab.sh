#!/usr/bin/env bash
# Local lab: fleet-server plus Ubuntu 22.04 and 24.04 agents in containers.
#
#   lab/build-linux.sh          # once, and after code changes
#   lab/ubuntu-lab.sh up
#   export FLEET_SERVER=http://127.0.0.1:18080 FLEET_TOKEN=lab-admin-token-0000000001
#   fleetctl hosts list
#   lab/ubuntu-lab.sh down
#
# Containers are not full hosts: no systemd, no real reboots, no /etc/machine-id (host_id is set
# in config). They are good for package management; use VMs for reboot and disk-encryption work.
set -euo pipefail
cd "$(dirname "$0")/.."
arch=$(docker info --format '{{.Architecture}}')
bin="$PWD/target-linux/$arch"
net=fleet-lab
admin=lab-admin-token-0000000001
agent=lab-agent-token-0000000001

up() {
  [ -x "$bin/fleet-agent" ] || { echo "run lab/build-linux.sh first" >&2; exit 1; }
  docker network inspect $net >/dev/null 2>&1 || docker network create $net >/dev/null

  docker run -d --name fleet-lab-server --network $net -p 127.0.0.1:18080:8080 \
    -v "$bin":/opt/fleet:ro -e FLEET_ADMIN_TOKEN=$admin -e FLEET_AGENT_TOKEN=$agent \
    ubuntu:24.04 bash -c '
      printf "listen = \"0.0.0.0:8080\"\ndatabase = \"/var/lib/fleet/fleet.db\"\npoll_interval_secs = 5\noffline_after_secs = 30\n" > /etc/fleet-server.toml
      exec /opt/fleet/fleet-server -c /etc/fleet-server.toml' >/dev/null

  for v in 22.04 24.04; do
    name="u${v/./}"
    hold=""
    [ "$v" = 24.04 ] && hold="apt-mark hold libc-bin"
    docker run -d --name "fleet-lab-$name" --hostname "lab-$name" --network $net \
      -v "$bin":/opt/fleet:ro ubuntu:$v bash -c "
        export DEBIAN_FRONTEND=noninteractive
        apt-get -qq update
        $hold
        printf 'server_url = \"http://fleet-lab-server:8080\"\ntoken = \"$agent\"\nhost_id = \"lab-$name\"\nupdate_check_interval_secs = 60\n[labels]\nenv = \"lab\"\nubuntu = \"$v\"\n' > /etc/fleet-agent.toml
        exec /opt/fleet/fleet-agent -c /etc/fleet-agent.toml run" >/dev/null
  done
  echo "lab up: FLEET_SERVER=http://127.0.0.1:18080 FLEET_TOKEN=$admin"
}

down() {
  docker rm -f fleet-lab-server fleet-lab-u2204 fleet-lab-u2404 >/dev/null 2>&1 || true
  docker network rm $net >/dev/null 2>&1 || true
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 up|down" >&2; exit 2 ;;
esac
