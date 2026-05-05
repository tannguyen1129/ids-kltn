#!/usr/bin/env bash
set -euo pipefail

RING_DIR="${IDS_CAPTURE_RING_DIR:-/var/capture/ring}"
IFACE="${IDS_CAPTURE_INTERFACE:-any}"
ROTATE_SECONDS="${IDS_CAPTURE_ROTATE_SECONDS:-60}"
MAX_FILES="${IDS_CAPTURE_MAX_FILES:-20}"
FILTER="${IDS_CAPTURE_FILTER:-}"
PRUNE_INTERVAL_SEC="${IDS_CAPTURE_PRUNE_INTERVAL_SEC:-15}"

mkdir -p "${RING_DIR}"
chmod 2775 "${RING_DIR}"

prune_ring() {
  local keep="${MAX_FILES}"
  if ! [[ "${keep}" =~ ^[0-9]+$ ]] || [ "${keep}" -lt 1 ]; then
    keep=20
  fi

  mapfile -t files < <(ls -1t "${RING_DIR}"/*.pcap 2>/dev/null || true)
  local total="${#files[@]}"
  if [ "${total}" -le "${keep}" ]; then
    return 0
  fi

  local i
  for ((i=keep; i<total; i++)); do
    rm -f -- "${files[$i]}" || true
  done
}

start_tcpdump() {
  if [[ -n "${FILTER}" ]]; then
    # shellcheck disable=SC2206
    local filter_parts=( ${FILTER} )
    tcpdump -i "${IFACE}" -s 0 -nn -U \
      -G "${ROTATE_SECONDS}" \
      -w "${RING_DIR}/target-%Y%m%d%H%M%S.pcap" \
      "${filter_parts[@]}" &
  else
    tcpdump -i "${IFACE}" -s 0 -nn -U \
      -G "${ROTATE_SECONDS}" \
      -w "${RING_DIR}/target-%Y%m%d%H%M%S.pcap" &
  fi
  TCPDUMP_PID=$!
}

cleanup() {
  if [ -n "${TCPDUMP_PID:-}" ] && kill -0 "${TCPDUMP_PID}" 2>/dev/null; then
    kill "${TCPDUMP_PID}" 2>/dev/null || true
    wait "${TCPDUMP_PID}" 2>/dev/null || true
  fi
}

trap cleanup INT TERM EXIT

prune_ring || true
start_tcpdump

while kill -0 "${TCPDUMP_PID}" 2>/dev/null; do
  prune_ring || true
  sleep "${PRUNE_INTERVAL_SEC}"
done

wait "${TCPDUMP_PID}"
rc=$?
prune_ring || true
exit "${rc}"
