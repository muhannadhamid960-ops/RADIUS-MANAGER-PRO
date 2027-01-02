#!/usr/bin/env bash
set -Eeuo pipefail
if [[ "${EUID}" -ne 0 ]]; then echo "Must run as root" >&2; exit 1; fi
# Stop only services created specifically by RADIUS MANAGER PRO.
# Generic VPN services, firewall policy and tunnel configuration are untouched.
UNITS=(
  rmp-vpn-wireguard.socket rmp-vpn-wireguard.service
  rmp-vpn-accel-ppp.socket rmp-vpn-accel-ppp.service
  rmp-accel-ppp-daemon.service
  rmp-remote-port-forward.socket rmp-remote-port-forward.service
  rmp-remote-port-forward-restore.service
)
for unit in "${UNITS[@]}"; do systemctl disable --now "$unit" >/dev/null 2>&1 || true; done
rm -f /etc/systemd/system/rmp-vpn-wireguard.socket \
 /etc/systemd/system/rmp-vpn-wireguard.service \
 /etc/systemd/system/rmp-vpn-accel-ppp.socket \
 /etc/systemd/system/rmp-vpn-accel-ppp.service \
 /etc/systemd/system/rmp-accel-ppp-daemon.service \
 /etc/systemd/system/rmp-remote-port-forward.socket \
 /etc/systemd/system/rmp-remote-port-forward.service \
 /etc/systemd/system/rmp-remote-port-forward-restore.service
rm -f /usr/local/sbin/rmp-vpn-wireguard /usr/local/sbin/rmp-vpn-accel-ppp \
 /usr/local/sbin/rmp-remote-port-forward \
 /usr/local/libexec/rmp-vpn-wireguard.py \
 /usr/local/libexec/rmp-vpn-wireguard-control-server.py \
 /usr/local/libexec/rmp-vpn-accel-ppp-control-server.py \
 /usr/local/libexec/rmp-remote-port-forward-control-server.py \
 /run/rmp-vpn-wireguard.sock /run/rmp-vpn-accel-ppp.sock \
 /run/rmp-remote-port-forward.sock /etc/sudoers.d/rmp-vpn-wireguard
systemctl daemon-reload
systemctl reset-failed
echo "RMP-owned VPN managers and services have been stopped, disabled and removed."
echo "Firewall rules, AWS rules, generic VPN services, tunnel configs and persistent forwarding state were not changed."
