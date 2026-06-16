#!/usr/bin/env bash
set -euo pipefail

DPU_ACTUATOR_SRC_IP="${DPU_ACTUATOR_SRC_IP:-10.34.20.4}"
DPU_ACTUATOR_DST_IP="${DPU_ACTUATOR_DST_IP:-66.241.125.232}"
DPU_ACTUATOR_DST_PORT="${DPU_ACTUATOR_DST_PORT:-443}"
DPU_ACTUATOR_DURATION_SEC="${DPU_ACTUATOR_DURATION_SEC:-24}"
DPU_ACTUATOR_REQUIRE_HIT="${DPU_ACTUATOR_REQUIRE_HIT:-true}"
DPU_ACTUATOR_ENABLE_CONFIRM="${DPU_ACTUATOR_ENABLE_CONFIRM:-false}"
REP_PCI="${REP_PCI:-0000:af:00.0}"
FILE_PREFIX="${FILE_PREFIX:-secactv2op$(date +%s)}"
REASON="${REASON:-manual-operator-handoff-skeleton}"
MAX_ACTUATOR_DURATION_SEC=120

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

require_ip() {
  local name="$1" value="$2"
  [[ "$value" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || fail "$name must be IPv4: $value"
  IFS=. read -r a b c d <<<"$value"
  for octet in "$a" "$b" "$c" "$d"; do
    (( octet >= 0 && octet <= 255 )) || fail "$name octet out of range: $value"
  done
}

require_int_range() {
  local name="$1" value="$2" min="$3" max="$4"
  [[ "$value" =~ ^[0-9]+$ ]] || fail "$name must be integer: $value"
  (( value >= min && value <= max )) || fail "$name must be in range $min-$max: $value"
}

require_safe_string() {
  local name="$1" value="$2"
  [[ "$value" =~ ^[A-Za-z0-9._:/=@+-]+$ ]] || fail "$name has unsafe characters: $value"
}

[[ "$DPU_ACTUATOR_ENABLE_CONFIRM" == "true" ]] || fail "Set DPU_ACTUATOR_ENABLE_CONFIRM=true to render an enabled actuator patch"
require_ip DPU_ACTUATOR_SRC_IP "$DPU_ACTUATOR_SRC_IP"
require_ip DPU_ACTUATOR_DST_IP "$DPU_ACTUATOR_DST_IP"
require_int_range DPU_ACTUATOR_DST_PORT "$DPU_ACTUATOR_DST_PORT" 1 65535
require_int_range DPU_ACTUATOR_DURATION_SEC "$DPU_ACTUATOR_DURATION_SEC" 1 "$MAX_ACTUATOR_DURATION_SEC"
[[ "$DPU_ACTUATOR_REQUIRE_HIT" == "true" || "$DPU_ACTUATOR_REQUIRE_HIT" == "false" ]] || fail "DPU_ACTUATOR_REQUIRE_HIT must be true or false"
[[ "$REP_PCI" =~ ^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$ ]] || fail "REP_PCI must look like 0000:af:00.0"
require_safe_string FILE_PREFIX "$FILE_PREFIX"
require_safe_string REASON "$REASON"

cat <<PATCH
metadata:
  annotations:
    security.datafacility.io/last-actuation-reason: "${REASON}"
    security.datafacility.io/last-actuation-tuple: "${DPU_ACTUATOR_SRC_IP}:*->${DPU_ACTUATOR_DST_IP}:${DPU_ACTUATOR_DST_PORT}/tcp"
spec:
  helmChart:
    values:
      actuator:
        enabled: true
        srcIP: "${DPU_ACTUATOR_SRC_IP}"
        dstIP: "${DPU_ACTUATOR_DST_IP}"
        dstPort: ${DPU_ACTUATOR_DST_PORT}
        durationSec: ${DPU_ACTUATOR_DURATION_SEC}
        requireHit: ${DPU_ACTUATOR_REQUIRE_HIT}
        repPci: "${REP_PCI}"
        filePrefix: "${FILE_PREFIX}"
PATCH
