#!/usr/bin/env bash
set -euo pipefail

# AgentTrap VPS bootstrap (idempotent, designed for Debian/Ubuntu 1 vCPU / 1 GB RAM / 15+ GB Disk)
# Run from the deploy/ directory: sudo ./setup-vps.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_ROOT="${SCRIPT_DIR}/data"
SHIPPER_STATE="${SCRIPT_DIR}/shipper-state"
ENV_FILE="${SCRIPT_DIR}/.env"
SSH_PORT="${SSH_PORT:-22}"

echo "[1/5] Checking swap..."
EXISTING_SWAP_MB="$(free -m | awk '/^Swap:/ {print $2}')"
if [[ "${EXISTING_SWAP_MB:-0}" -ge 1024 ]]; then
  echo "  Reusing existing swap (${EXISTING_SWAP_MB} MiB)."
else
  echo "  Creating 1 GiB /swapfile..."
  fallocate -l 1G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=1024
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi
sysctl -w vm.swappiness=10 >/dev/null || true

echo "[2/5] Creating split data directories with least-privilege & SGID permissions..."
mkdir -p \
  "${DATA_ROOT}/private" \
  "${DATA_ROOT}/events" \
  "${DATA_ROOT}/capture" \
  "${DATA_ROOT}/state" \
  "${DATA_ROOT}/archives" \
  "${DATA_ROOT}/alerts" \
  "${SHIPPER_STATE}"

chown 10001:10001 \
  "${DATA_ROOT}/private" \
  "${DATA_ROOT}/events" \
  "${DATA_ROOT}/capture" \
  "${DATA_ROOT}/state" \
  "${DATA_ROOT}/archives"
chmod 0700 \
  "${DATA_ROOT}/private" \
  "${DATA_ROOT}/events" \
  "${DATA_ROOT}/capture" \
  "${DATA_ROOT}/state" \
  "${DATA_ROOT}/archives"

# SGID (2750): new files inside data/alerts inherit group 10002 (alert-shipper)
chown 10001:10002 "${DATA_ROOT}/alerts"
chmod 2750 "${DATA_ROOT}/alerts"

chown 10002:10002 "${SHIPPER_STATE}"
chmod 0700 "${SHIPPER_STATE}"

echo "[3/5] Ensuring .env and random TRAP_EDGE_SECRET..."
if [[ ! -f "${ENV_FILE}" ]]; then
  cp "${SCRIPT_DIR}/../.env.example" "${ENV_FILE}"
  chmod 0600 "${ENV_FILE}"
fi
if ! grep -qE '^TRAP_EDGE_SECRET=.{16,}$' "${ENV_FILE}"; then
  EDGE_SECRET="$(head -c 32 /dev/urandom | base64 | tr -d '=+/\n' | cut -c1-40)"
  if grep -q '^TRAP_EDGE_SECRET=' "${ENV_FILE}"; then
    sed -i "s|^TRAP_EDGE_SECRET=.*|TRAP_EDGE_SECRET=${EDGE_SECRET}|" "${ENV_FILE}"
  else
    printf '\nTRAP_EDGE_SECRET=%s\n' "${EDGE_SECRET}" >> "${ENV_FILE}"
  fi
  chmod 0600 "${ENV_FILE}"
  echo "  Generated fresh TRAP_EDGE_SECRET in ${ENV_FILE}."
fi

echo "[4/5] Applying host firewall & bridge-isolation rules..."
# Note: Docker published ports can bypass UFW INPUT chains via NAT/DOCKER rules.
# Restrict exposure primarily by publishing ONLY required ports in Compose, and
# enforce bridge-to-host blocking directly via iptables INPUT / DOCKER-USER.
if command -v ufw >/dev/null 2>&1; then
  ufw allow "${SSH_PORT}/tcp" >/dev/null || true
  ufw allow 80/tcp >/dev/null || true
  ufw allow 443/tcp >/dev/null || true
  ufw deny 9091/tcp >/dev/null || true
fi

if command -v iptables >/dev/null 2>&1; then
  # Block traffic originating from br-agenttrap (trap_internal) targeting host services.
  iptables -C INPUT -i br-agenttrap -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
    || iptables -I INPUT 1 -i br-agenttrap -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -C INPUT -i br-agenttrap -j DROP 2>/dev/null \
    || iptables -I INPUT 2 -i br-agenttrap -j DROP
  # Guard DOCKER-USER against accidental forwarded egress from br-agenttrap.
  if iptables -L DOCKER-USER >/dev/null 2>&1; then
    iptables -C DOCKER-USER -i br-agenttrap -o eth0 -j DROP 2>/dev/null || true
  fi
fi

echo "[5/5] Done. Next steps:"
echo "  1. Replace __TRAP_EDGE_SECRET__ in deploy/nginx.conf with the value in deploy/.env"
echo "  2. Start base stack: docker compose -f deploy/docker-compose.yml up -d --build"
echo "  3. Optional TCP tarpits: add -f deploy/docker-compose.tcp.yml"
echo "  4. Optional alerts sidecar: add --profile alerts"
