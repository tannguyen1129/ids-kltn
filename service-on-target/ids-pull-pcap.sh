#!/usr/bin/env bash
set -euo pipefail

TARGET_HOST="${IDS_TARGET_HOST:-103.151.241.104}"
TARGET_USER="${IDS_TARGET_USER:-root}"
TARGET_RING_DIR="${IDS_TARGET_RING_DIR:-/var/capture/ring}"
SSH_KEY="${IDS_SSH_KEY:-/root/.ssh/id_ed25519}"
BASE_DIR="${IDS_BASE_DIR:-/opt/ids-lab}"
STATE_DIR="${IDS_STATE_DIR:-${BASE_DIR}/state}"
INCOMING_DIR="${IDS_INCOMING_DIR:-${BASE_DIR}/pcap/incoming}"
SCENARIO="${IDS_SCENARIO:-LiveCapture}"
SRC_IP="${IDS_DEFAULT_SRC_IP:-103.151.241.103}"
DST_IP="${IDS_DEFAULT_DST_IP:-103.151.241.104}"
POLL_SECONDS="${IDS_PULL_POLL_SECONDS:-10}"
# Skip freshly-rotated empty captures (a header-only pcap is ~24 bytes); only
# pull a closed file once it actually holds packets, to avoid the rotation race.
MIN_PCAP_BYTES="${IDS_MIN_PCAP_BYTES:-1000}"

mkdir -p "${STATE_DIR}" "${INCOMING_DIR}"
LAST_FILE_STATE="${STATE_DIR}/last_pulled_ring_file.txt"
SSH_OPTS=(-i "${SSH_KEY}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=8)

while true; do
  # Newest CLOSED file (skip line 1 = the file tcpdump is still writing) that is
  # larger than MIN_PCAP_BYTES, i.e. actually contains packets.
  latest_closed="$(ssh "${SSH_OPTS[@]}" "${TARGET_USER}@${TARGET_HOST}" \
    "ls -1t ${TARGET_RING_DIR}/*.pcap 2>/dev/null | tail -n +2 | while read -r f; do sz=\$(stat -c %s \"\$f\" 2>/dev/null || echo 0); if [ \"\$sz\" -gt ${MIN_PCAP_BYTES} ]; then echo \"\$f\"; break; fi; done" || true)"

  if [[ -z "${latest_closed}" ]]; then
    sleep "${POLL_SECONDS}"
    continue
  fi

  last_pulled=""
  if [[ -f "${LAST_FILE_STATE}" ]]; then
    last_pulled="$(cat "${LAST_FILE_STATE}")"
  fi

  if [[ "${latest_closed}" == "${last_pulled}" ]]; then
    sleep "${POLL_SECONDS}"
    continue
  fi

  basename="$(basename "${latest_closed}")"
  run_id="live_${basename%.pcap}"
  dest_pcap="${INCOMING_DIR}/${run_id}.pcap"
  dest_meta="${INCOMING_DIR}/${run_id}.meta.json"
  part_pcap="${dest_pcap}.part"
  part_meta="${dest_meta}.part"

  if ! scp "${SSH_OPTS[@]}" "${TARGET_USER}@${TARGET_HOST}:${latest_closed}" "${part_pcap}"; then
    echo "[WARN] Source file disappeared before copy: ${latest_closed}" >&2
    sleep "${POLL_SECONDS}"
    continue
  fi

  pcap_size="$(stat -c '%s' "${part_pcap}")"
  packet_count="$((tcpdump -nn -r "${part_pcap}" 2>/dev/null || true) | wc -l | tr -d ' ')"
  now_iso="$(date -Iseconds)"

  python3 - "${part_meta}" <<PY
import json
import sys

path = sys.argv[1]
payload = {
    "run_id": "${run_id}",
    "scenario": "${SCENARIO}",
    "src_ip": "${SRC_IP}",
    "dst_ip": "${DST_IP}",
    "pcap_file": "${run_id}.pcap",
    "pcap_size_bytes": int("${pcap_size}"),
    "packet_count": int("${packet_count}"),
    "t_scp_end": "${now_iso}",
}
with open(path, "w", encoding="utf-8") as f:
    json.dump(payload, f, ensure_ascii=False, indent=2)
PY

  mv "${part_meta}" "${dest_meta}"
  mv "${part_pcap}" "${dest_pcap}"

  echo "${latest_closed}" > "${LAST_FILE_STATE}"
  echo "[OK] Pulled and queued ${dest_pcap}"
  sleep "${POLL_SECONDS}"
done
