#!/usr/bin/env bash
set -euo pipefail

# Archives current secret/events/state into data/archives/ (capped at 2 archives / 200 MB)
# and removes data/private/secret so the next startup derives a fresh maze world.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_ROOT="${SCRIPT_DIR}/data"
ARCHIVES_DIR="${DATA_ROOT}/archives"
MAX_ARCHIVES=2
MAX_TOTAL_BYTES=$((200 * 1024 * 1024))

mkdir -p "${ARCHIVES_DIR}"
chown 10001:10001 "${ARCHIVES_DIR}" 2>/dev/null || true
chmod 0700 "${ARCHIVES_DIR}"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${ARCHIVES_DIR}/run-${STAMP}.tar.gz"

tar -czf "${OUT}" -C "${DATA_ROOT}" \
  $([[ -f "${DATA_ROOT}/private/secret" ]] && echo "private/secret") \
  $([[ -f "${DATA_ROOT}/private/manifest.json" ]] && echo "private/manifest.json") \
  $([[ -d "${DATA_ROOT}/events" ]] && echo "events") \
  $([[ -d "${DATA_ROOT}/state" ]] && echo "state")
chmod 0600 "${OUT}"
chown 10001:10001 "${OUT}" 2>/dev/null || true

rm -f "${DATA_ROOT}/private/secret" "${DATA_ROOT}/private/epoch"

# Prune archives beyond MAX_ARCHIVES count or MAX_TOTAL_BYTES cap.
mapfile -t FILES < <(ls -1t "${ARCHIVES_DIR}"/run-*.tar.gz 2>/dev/null || true)
TOTAL=0
IDX=0
for f in "${FILES[@]}"; do
  IDX=$((IDX + 1))
  SIZE="$(wc -c < "${f}")"
  if [[ "${IDX}" -gt "${MAX_ARCHIVES}" ]] || [[ $((TOTAL + SIZE)) -gt "${MAX_TOTAL_BYTES}" ]]; then
    rm -f "${f}"
  else
    TOTAL=$((TOTAL + SIZE))
  fi
done

echo "[reset] archived to ${OUT}; removed secret so next startup generates a fresh world."
