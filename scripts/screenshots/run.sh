#!/usr/bin/env bash
# Takes the README pictures of the real LanAudit, on Linux as root. It runs in its own network namespace with example
# addresses. This machine plays the gateway: it forwards to the internet, so the DNS and HTTPS checks are real, and a real
# lldpd with example names is the LLDP neighbour. The console device is scripted (example-switch.py).
# Usage: run.sh <lanaudit binary> <output folder>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
ns=lanaudit
run=$(mktemp -d); chmod 755 "$run" # lldpd drops to its own user
nat=(-s 198.51.100.0/24 ! -o port12 -j MASQUERADE) # documentation addresses, RFC 5737
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  iptables -t nat -D POSTROUTING "${nat[@]}" 2>/dev/null || true
  iptables -D FORWARD -i port12 -j ACCEPT 2>/dev/null || true
  iptables -D FORWARD -o port12 -j ACCEPT 2>/dev/null || true
  ip link del port12 2>/dev/null || true
  ip link del port13 2>/dev/null || true
  ip netns del $ns 2>/dev/null || true
  rm -rf "$run" /etc/netns/$ns; rm -f /dev/ttyUSB0
}
trap cleanup EXIT
[ ! -e /dev/ttyUSB0 ] || { trap - EXIT; echo "/dev/ttyUSB0 exists: unplug it first" >&2; exit 1; }

ip netns add $ns
ip link add port12 address 02:00:5e:00:53:02 type veth peer name lan0 address 02:00:5e:00:53:01 netns $ns
ip addr add 198.51.100.1/24 dev port12
ip link set port12 up
ip -n $ns link set lo up
ip -n $ns addr add 198.51.100.20/24 dev lan0
ip -n $ns link set lan0 up
ip link add port13 type veth peer name lan1 address 02:00:5e:00:53:03 netns $ns # a second adapter, left down
ip -n $ns route add default via 198.51.100.1
mkdir -p /etc/netns/$ns
echo "nameserver 1.1.1.1" > /etc/netns/$ns/resolv.conf
sysctl -qw net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING "${nat[@]}"
iptables -I FORWARD -i port12 -j ACCEPT
iptables -I FORWARD -o port12 -j ACCEPT

cat > "$run/lldpd.conf" <<'CONF'
configure system hostname example-switch
configure system description "Example access switch (lldpd on a virtual link)"
configure lldp tx-interval 5
configure ports port12 lldp portidsubtype local 1/1/12 description "Desk 12"
CONF
mkdir -p /run/lldpd
lldpd -d -u "$run/lldpd.socket" -O "$run/lldpd.conf" -I port12 -C port12 -m 198.51.100.1 2>"$run/lldpd.log" &
python3 "$here/example-switch.py" /dev/ttyUSB0 &
mkdir -p "$2"
RUN_WITH="ip netns exec $ns" node "$here/capture.js" "$1" "$2" lan0 ${PICTURES:-interface-picker diagnostics lldp-neighbour serial-console}
