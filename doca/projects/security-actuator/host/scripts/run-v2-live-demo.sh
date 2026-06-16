#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../../.." && pwd)"
BUILD_SCRIPT="$ROOT_DIR/doca/projects/security-actuator/host/scripts/build-in-doca-dev.sh"
TMP_KUBECONFIG=""
LOCAL_BINARY="${LOCAL_BINARY:-/tmp/doca_security_actuator_v2}"
REMOTE_BINARY="${REMOTE_BINARY:-/tmp/doca_security_actuator_v2}"
REMOTE_LOG="${REMOTE_LOG:-/tmp/secactv2-live-demo.log}"
REMOTE_ACTUATOR_PID=""
DPU_KUBECONFIG="${DPU_KUBECONFIG:-$HOME/.kube/dpu-cplane-tenant1.yaml}"
DPU_HOP_HOST="${DPU_HOP_HOST:-joon@10.34.20.4}"
DPU_ARM_HOST="${DPU_ARM_HOST:-ubuntu@10.34.20.99}"
NAMESPACE="${NAMESPACE:-security-lab}"
ATTACKER_DEPLOY="${ATTACKER_DEPLOY:-attacker-client}"
EXFIL_URL="${EXFIL_URL:-http://vuln-web/exfil?size_kb=16}"
REP_PCI="${REP_PCI:-0000:af:00.0}"
DPU_ACTUATOR_SRC_IP="${DPU_ACTUATOR_SRC_IP:-10.34.20.4}"
DPU_ACTUATOR_DST_IP="${DPU_ACTUATOR_DST_IP:-66.241.125.232}"
DPU_ACTUATOR_DST_PORT="${DPU_ACTUATOR_DST_PORT:-443}"
DPU_ACTUATOR_DURATION_SEC="${DPU_ACTUATOR_DURATION_SEC:-24}"
DPU_ACTUATOR_REQUIRE_HIT="${DPU_ACTUATOR_REQUIRE_HIT:-true}"
MAX_ACTUATOR_DURATION_SEC=120
STATS_INTERVAL_US="${STATS_INTERVAL_US:-3000000}"
STARTUP_WAIT_SEC="${STARTUP_WAIT_SEC:-7}"
RUN_BUILD="${RUN_BUILD:-true}"

remote_dpu() {
  local cmd="$*"
  local quoted_cmd

  printf -v quoted_cmd '%q' "$cmd"
  ssh -o BatchMode=yes "$DPU_HOP_HOST" \
    "ssh -o BatchMode=yes -o StrictHostKeyChecking=no '$DPU_ARM_HOST' $quoted_cmd"
}

cleanup() {
  if [[ -n "$REMOTE_ACTUATOR_PID" ]]; then
    remote_dpu "if kill -0 '$REMOTE_ACTUATOR_PID' 2>/dev/null; then sudo kill '$REMOTE_ACTUATOR_PID' 2>/dev/null || true; fi" >/dev/null 2>&1 || true
  fi
  if [[ -n "$TMP_KUBECONFIG" && -f "$TMP_KUBECONFIG" ]]; then
    rm -f "$TMP_KUBECONFIG"
  fi
}
trap cleanup EXIT INT TERM

log() {
  printf '\n[%s] %s\n' "$(date -Is)" "$*"
}

require_int_range() {
  local name="$1" value="$2" min="$3" max="$4"
  if ! [[ "$value" =~ ^[0-9]+$ ]] || (( value < min || value > max )); then
    printf '%s must be an integer in range %s-%s; got %s\n' "$name" "$min" "$max" "$value" >&2
    exit 1
  fi
}


require_ip() {
  local name="$1" value="$2"
  [[ "$value" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || {
    printf '%s must be IPv4; got %s\n' "$name" "$value" >&2
    exit 1
  }
  IFS=. read -r a b c d <<<"$value"
  for octet in "$a" "$b" "$c" "$d"; do
    (( octet >= 0 && octet <= 255 )) || {
      printf '%s octet out of range; got %s\n' "$name" "$value" >&2
      exit 1
    }
  done
}

require_bool() {
  local name="$1" value="$2"
  [[ "$value" == "true" || "$value" == "false" ]] || {
    printf '%s must be true or false; got %s\n' "$name" "$value" >&2
    exit 1
  }
}

require_safe_path() {
  local name="$1" value="$2"
  [[ "$value" =~ ^/tmp/[A-Za-z0-9._/-]+$ ]] || {
    printf '%s must be an absolute /tmp path with safe characters; got %s\n' "$name" "$value" >&2
    exit 1
  }
}

require_safe_url() {
  local name="$1" value="$2"
  [[ "$value" == http://* || "$value" == https://* ]] || {
    printf '%s must start with http:// or https://; got %s\n' "$name" "$value" >&2
    exit 1
  }
  case "$value" in
    *"'"*|*\\*|*";"*|*"|"*)
      printf '%s contains unsafe shell characters; got %s\n' "$name" "$value" >&2
      exit 1
      ;;
  esac
}

require_pci() {
  local name="$1" value="$2"
  [[ "$value" =~ ^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$ ]] || {
    printf '%s must look like 0000:af:00.0; got %s\n' "$name" "$value" >&2
    exit 1
  }
}

get_dpu_kubeconfig() {
  if [[ -f "$DPU_KUBECONFIG" ]]; then
    printf '%s\n' "$DPU_KUBECONFIG"
    return
  fi

  TMP_KUBECONFIG="$(mktemp)"
  kubectl get secret -n dpu-cplane-tenant1 dpu-cplane-tenant1-admin-kubeconfig \
    -o go-template='{{index .data "admin.conf" | base64decode}}' > "$TMP_KUBECONFIG"
  printf '%s\n' "$TMP_KUBECONFIG"
}

exfil() {
  kubectl -n "$NAMESPACE" exec "deploy/$ATTACKER_DEPLOY" -- \
    sh -lc "curl -sS --max-time 15 '$EXFIL_URL'"
}

require_ip DPU_ACTUATOR_SRC_IP "$DPU_ACTUATOR_SRC_IP"
require_ip DPU_ACTUATOR_DST_IP "$DPU_ACTUATOR_DST_IP"
require_int_range DPU_ACTUATOR_DST_PORT "$DPU_ACTUATOR_DST_PORT" 1 65535
require_int_range DPU_ACTUATOR_DURATION_SEC "$DPU_ACTUATOR_DURATION_SEC" 1 "$MAX_ACTUATOR_DURATION_SEC"
require_int_range STARTUP_WAIT_SEC "$STARTUP_WAIT_SEC" 1 "$DPU_ACTUATOR_DURATION_SEC"
require_int_range STATS_INTERVAL_US "$STATS_INTERVAL_US" 100000 60000000
require_bool DPU_ACTUATOR_REQUIRE_HIT "$DPU_ACTUATOR_REQUIRE_HIT"
require_pci REP_PCI "$REP_PCI"
require_safe_path LOCAL_BINARY "$LOCAL_BINARY"
require_safe_path REMOTE_BINARY "$REMOTE_BINARY"
require_safe_path REMOTE_LOG "$REMOTE_LOG"
require_safe_url EXFIL_URL "$EXFIL_URL"

log "Security Actuator V2 live demo"
log "tuple: ${DPU_ACTUATOR_SRC_IP}:* -> ${DPU_ACTUATOR_DST_IP}:${DPU_ACTUATOR_DST_PORT}/tcp"
log "representor: pci/${REP_PCI}"
log "duration cap: ${DPU_ACTUATOR_DURATION_SEC}s / max ${MAX_ACTUATOR_DURATION_SEC}s"

if [[ "$RUN_BUILD" == "true" ]]; then
  log "build in doca-dev"
  "$BUILD_SCRIPT"
fi

KCFG="$(get_dpu_kubeconfig)"
POD="$(kubectl --kubeconfig "$KCFG" -n doca-dev get pod -o jsonpath='{.items[0].metadata.name}')"

log "copy binary from doca-dev pod: $POD"
kubectl --kubeconfig "$KCFG" -n doca-dev cp \
  "$POD":/tmp/security-actuator-build/doca_security_actuator_v2 \
  "$LOCAL_BINARY"

log "copy binary to DPU ARM"
scp -q "$LOCAL_BINARY" "$DPU_HOP_HOST:$LOCAL_BINARY"
ssh -o BatchMode=yes "$DPU_HOP_HOST" "scp -q '$LOCAL_BINARY' '$DPU_ARM_HOST:$REMOTE_BINARY'"
remote_dpu "chmod +x '$REMOTE_BINARY'"

log "baseline exfil: expect receiver_status=200"
BASELINE_OUTPUT="$(exfil)"
printf '%s\n' "$BASELINE_OUTPUT"
if ! grep -q '"receiver_status": 200' <<<"$BASELINE_OUTPUT"; then
  printf 'baseline exfil did not return receiver_status=200\n' >&2
  exit 1
fi

log "start DPU actuator"
REMOTE_ACTUATOR_PID="$(remote_dpu "rm -f '$REMOTE_LOG'; nohup sudo -E \
  DPU_ACTUATOR_SRC_IP='$DPU_ACTUATOR_SRC_IP' \
  DPU_ACTUATOR_DST_IP='$DPU_ACTUATOR_DST_IP' \
  DPU_ACTUATOR_DST_PORT='$DPU_ACTUATOR_DST_PORT' \
  DPU_ACTUATOR_DURATION_SEC='$DPU_ACTUATOR_DURATION_SEC' \
  DPU_ACTUATOR_REQUIRE_HIT='$DPU_ACTUATOR_REQUIRE_HIT' \
  '$REMOTE_BINARY' \
  -l 0-1 --file-prefix=secactv2demo --huge-dir=/mnt/huge -- \
  -r pci/'$REP_PCI' \
  -i '$STATS_INTERVAL_US' --log-level 50 \
  > '$REMOTE_LOG' 2>&1 & echo \$!")"
if ! [[ "$REMOTE_ACTUATOR_PID" =~ ^[0-9]+$ ]]; then
  printf 'failed to capture remote actuator pid: %s\n' "$REMOTE_ACTUATOR_PID" >&2
  exit 1
fi
log "remote actuator pid: $REMOTE_ACTUATOR_PID"

sleep "$STARTUP_WAIT_SEC"
log "during actuator exfil: expect timeout/non-zero"
set +e
DURING_OUTPUT="$(exfil 2>&1)"
DURING_RC=$?
set -e
printf '%s\n' "$DURING_OUTPUT"
printf 'during_rc=%s\n' "$DURING_RC"
if [[ "$DURING_RC" -eq 0 ]]; then
  printf 'during-actuator exfil unexpectedly succeeded\n' >&2
  remote_dpu "tail -100 '$REMOTE_LOG'"
  exit 1
fi

WAIT_REMAINING=$((DPU_ACTUATOR_DURATION_SEC - STARTUP_WAIT_SEC + 8))
if (( WAIT_REMAINING < 5 )); then
  WAIT_REMAINING=5
fi
log "wait ${WAIT_REMAINING}s for actuator completion"
sleep "$WAIT_REMAINING"

log "DPU actuator log tail"
DPU_LOG_TAIL="$(remote_dpu "tail -120 '$REMOTE_LOG'")"
printf '%s\n' "$DPU_LOG_TAIL"
if ! grep -q 'Total packets: [1-9]' <<<"$DPU_LOG_TAIL"; then
  printf 'drop counter did not show non-zero packets\n' >&2
  exit 1
fi
REMOTE_ACTUATOR_PID=""

log "recovery exfil: expect receiver_status=200"
RECOVERY_OUTPUT="$(exfil)"
printf '%s\n' "$RECOVERY_OUTPUT"
if ! grep -q '"receiver_status": 200' <<<"$RECOVERY_OUTPUT"; then
  printf 'recovery exfil did not return receiver_status=200\n' >&2
  exit 1
fi

log "DEMO PASS: baseline success -> DPU drop/counter -> recovery success"
