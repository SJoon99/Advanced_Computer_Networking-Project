#!/usr/bin/env bash
set -euo pipefail

DPU_KUBECONFIG="${DPU_KUBECONFIG:-$HOME/.kube/dpu-cplane-tenant1.yaml}"
DPU_NAMESPACE="${DPU_NAMESPACE:-dpf-operator-system}"
DPU_LABEL="${DPU_LABEL:-app.kubernetes.io/name=security-actuator}"
NAMESPACE="${NAMESPACE:-security-lab}"
ATTACKER_DEPLOY="${ATTACKER_DEPLOY:-attacker-client}"
EXFIL_URL="${EXFIL_URL:-http://vuln-web/exfil?size_kb=16}"
SRC_IP="${DPU_ACTUATOR_SRC_IP:-10.34.20.4}"
DST_IP="${DPU_ACTUATOR_DST_IP:-66.241.125.232}"
DST_PORT="${DPU_ACTUATOR_DST_PORT:-443}"
REP_PCI="${REP_PCI:-0000:af:00.0}"
DURATION_SEC="${DPU_ACTUATOR_DURATION_SEC:-60}"
STATS_INTERVAL_US="${STATS_INTERVAL_US:-3000000}"
FILE_PREFIX="${FILE_PREFIX:-secactdpusvcdemo}"
REMOTE_LOG="${REMOTE_LOG:-/tmp/security-actuator-dpuservice-demo.log}"
REMOTE_RC="${REMOTE_RC:-/tmp/security-actuator-dpuservice-demo.rc}"
METRICS_PATH="${METRICS_PATH:-/run/security-actuator/metrics}"
STARTUP_WAIT_SEC="${STARTUP_WAIT_SEC:-8}"
COMPLETION_GRACE_SEC="${COMPLETION_GRACE_SEC:-8}"
PID_FILE="${PID_FILE:-/tmp/security-actuator-dpuservice-demo.pid}"
CURRENT_RUN_RESET_DELAY_SEC="${DPU_ACTUATOR_CURRENT_RUN_RESET_DELAY_SEC:-30}"

log() {
  printf '\n[%s] %s\n' "$(date -Is)" "$*"
}

require_number() {
  local name="$1" value="$2" min="$3" max="$4"
  if ! [[ "$value" =~ ^[0-9]+$ ]] || (( value < min || value > max )); then
    printf '%s must be %s-%s, got %s\n' "$name" "$min" "$max" "$value" >&2
    exit 1
  fi
}

require_ipv4() {
  local name="$1" value="$2" octet a b c d
  if ! [[ "$value" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    printf '%s must be IPv4, got %s\n' "$name" "$value" >&2
    exit 1
  fi
  IFS=. read -r a b c d <<<"$value"
  for octet in "$a" "$b" "$c" "$d"; do
    if (( octet < 0 || octet > 255 )); then
      printf '%s has out-of-range octet, got %s\n' "$name" "$value" >&2
      exit 1
    fi
  done
}

require_dns_label() {
  local name="$1" value="$2"
  if ! [[ "$value" =~ ^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$ ]]; then
    printf '%s has unsafe characters, got %s\n' "$name" "$value" >&2
    exit 1
  fi
}

require_label_selector() {
  local name="$1" value="$2"
  if ! [[ "$value" =~ ^[A-Za-z0-9._/-]+=[A-Za-z0-9._-]+$ ]]; then
    printf '%s must be a simple key=value selector, got %s\n' "$name" "$value" >&2
    exit 1
  fi
}

require_abs_path() {
  local name="$1" value="$2"
  if ! [[ "$value" =~ ^/[A-Za-z0-9._/-]+$ ]]; then
    printf '%s must be an absolute safe path, got %s\n' "$name" "$value" >&2
    exit 1
  fi
}

require_url() {
  local name="$1" value="$2"
  case "$value" in
    http://*|https://*) ;;
    *)
      printf '%s must start with http:// or https://, got %s\n' "$name" "$value" >&2
      exit 1
      ;;
  esac
  case "$value" in
    *[!A-Za-z0-9._~:/?@=%+-]*|*..*)
      printf '%s has unsafe URL syntax, got %s\n' "$name" "$value" >&2
      exit 1
      ;;
  esac
}

require_pci() {
  local name="$1" value="$2"
  if ! [[ "$value" =~ ^[0-9A-Fa-f]{4}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}\.[0-7]$ ]]; then
    printf '%s must look like 0000:af:00.0, got %s\n' "$name" "$value" >&2
    exit 1
  fi
}

validate_inputs() {
  require_number DPU_ACTUATOR_DURATION_SEC "$DURATION_SEC" 15 120
  require_number STARTUP_WAIT_SEC "$STARTUP_WAIT_SEC" 1 "$DURATION_SEC"
  require_number DPU_ACTUATOR_DST_PORT "$DST_PORT" 1 65535
  require_number STATS_INTERVAL_US "$STATS_INTERVAL_US" 100000 60000000
  require_number COMPLETION_GRACE_SEC "$COMPLETION_GRACE_SEC" 0 120
  require_number DPU_ACTUATOR_CURRENT_RUN_RESET_DELAY_SEC "$CURRENT_RUN_RESET_DELAY_SEC" 0 300
  require_ipv4 DPU_ACTUATOR_SRC_IP "$SRC_IP"
  require_ipv4 DPU_ACTUATOR_DST_IP "$DST_IP"
  require_pci REP_PCI "$REP_PCI"
  require_dns_label DPU_NAMESPACE "$DPU_NAMESPACE"
  require_dns_label NAMESPACE "$NAMESPACE"
  require_dns_label ATTACKER_DEPLOY "$ATTACKER_DEPLOY"
  require_label_selector DPU_LABEL "$DPU_LABEL"
  require_dns_label FILE_PREFIX "$FILE_PREFIX"
  require_abs_path REMOTE_LOG "$REMOTE_LOG"
  require_abs_path REMOTE_RC "$REMOTE_RC"
  require_abs_path METRICS_PATH "$METRICS_PATH"
  require_abs_path PID_FILE "$PID_FILE"
  require_url EXFIL_URL "$EXFIL_URL"
}

exfil() {
  kubectl -n "$NAMESPACE" exec "deploy/$ATTACKER_DEPLOY" -- \
    sh -lc 'curl -sS --max-time 12 "$1"' sh "$EXFIL_URL"
}

pod_name() {
  kubectl --kubeconfig "$DPU_KUBECONFIG" -n "$DPU_NAMESPACE" get pod -l "$DPU_LABEL" \
    -o jsonpath='{.items[0].metadata.name}'
}

pod_exec() {
  local pod="$1"
  shift
  kubectl --kubeconfig "$DPU_KUBECONFIG" -n "$DPU_NAMESPACE" exec "$pod" -- "$@"
}

start_actuator_detached() {
  local pod="$1"
  pod_exec "$pod" sh -lc '
    remote_log="$1"
    remote_rc="$2"
    metrics_path="$3"
    src_ip="$4"
    dst_ip="$5"
    dst_port="$6"
    duration_sec="$7"
    rep_pci="$8"
    stats_interval_us="$9"
    file_prefix="${10}"
    current_run_reset_delay_sec="${11}"
    rm -f "$remote_log" "$remote_rc"
    : > "$metrics_path"
    nohup sh -c '\''
      remote_log="$1"
      remote_rc="$2"
      metrics_path="$3"
      src_ip="$4"
      dst_ip="$5"
      dst_port="$6"
      duration_sec="$7"
      rep_pci="$8"
      stats_interval_us="$9"
      file_prefix="${10}"
      current_run_reset_delay_sec="${11}"
      env \
        DPU_ACTUATOR_TEXTFILE_METRICS_PATH="$metrics_path" \
        DPU_ACTUATOR_CURRENT_RUN_RESET_ON_EXIT=true \
        DPU_ACTUATOR_CURRENT_RUN_RESET_DELAY_SEC="$current_run_reset_delay_sec" \
        DPU_ACTUATOR_TELEMETRY_ENABLE=false \
        DPU_ACTUATOR_SRC_IP="$src_ip" \
        DPU_ACTUATOR_DST_IP="$dst_ip" \
        DPU_ACTUATOR_DST_PORT="$dst_port" \
        DPU_ACTUATOR_DURATION_SEC="$duration_sec" \
        DPU_ACTUATOR_REQUIRE_HIT=true \
        /tmp/security-actuator-build/doca_security_actuator_v2 \
          -l 0-1 --file-prefix="$file_prefix" --huge-dir=/mnt/huge -- \
          -r "pci/$rep_pci" -i "$stats_interval_us" --log-level 50
      echo $? > "$remote_rc"
    '\'' sh "$remote_log" "$remote_rc" "$metrics_path" "$src_ip" "$dst_ip" "$dst_port" "$duration_sec" "$rep_pci" "$stats_interval_us" "$file_prefix" "$current_run_reset_delay_sec" \
      > "$remote_log" 2>&1 < /dev/null &
    echo $!
  ' sh "$REMOTE_LOG" "$REMOTE_RC" "$METRICS_PATH" "$SRC_IP" "$DST_IP" "$DST_PORT" "$DURATION_SEC" "$REP_PCI" "$STATS_INTERVAL_US" "$FILE_PREFIX" "$CURRENT_RUN_RESET_DELAY_SEC" >"$PID_FILE"
}

main() {
  validate_inputs

  POD="$(pod_name)"
  log "DPUService pod demo: pod=$POD tuple=${SRC_IP}:* -> ${DST_IP}:${DST_PORT}/tcp rep=pci/${REP_PCI} duration=${DURATION_SEC}s"

  log "baseline exfil: expect receiver_status=200"
  BASELINE="$(exfil)"
  printf '%s\n' "$BASELINE"
  grep -q '"receiver_status": 200' <<<"$BASELINE" || {
    printf 'baseline exfil failed\n' >&2
    exit 1
  }

  log "start actuator detached inside DPUService pod"
  start_actuator_detached "$POD"
  cat "$PID_FILE"

  sleep "$STARTUP_WAIT_SEC"
  log "confirm actuator is active"
  pod_exec "$POD" sh -lc 'pgrep -af doca_security_actuator_v2; tail -n 20 "$1"' sh "$REMOTE_LOG"

  log "during actuator exfil: expect timeout rc!=0"
  set +e
  DURING="$(exfil 2>&1)"
  DURING_RC=$?
  set -e
  printf '%s\n' "$DURING"
  printf 'during_rc=%s\n' "$DURING_RC"
  if [[ "$DURING_RC" -eq 0 ]]; then
    printf 'during-actuator exfil unexpectedly succeeded\n' >&2
    pod_exec "$POD" sh -lc 'tail -n 120 "$1"' sh "$REMOTE_LOG"
    exit 1
  fi

  WAIT_REMAINING=$((DURATION_SEC - STARTUP_WAIT_SEC + COMPLETION_GRACE_SEC + CURRENT_RUN_RESET_DELAY_SEC))
  (( WAIT_REMAINING < 5 )) && WAIT_REMAINING=5
  log "wait ${WAIT_REMAINING}s for actuator completion"
  sleep "$WAIT_REMAINING"

  log "DPU actuator log and metrics"
  RESULT="$(pod_exec "$POD" sh -lc 'echo rc=$(cat "$1" 2>/dev/null); tail -n 140 "$2"; echo ---metrics---; cat "$3"' sh "$REMOTE_RC" "$REMOTE_LOG" "$METRICS_PATH")"
  printf '%s\n' "$RESULT"
  grep -q 'rc=0' <<<"$RESULT" || exit 1
  grep -q 'Total packets: [1-9]' <<<"$RESULT" || {
    printf 'drop counter stayed zero\n' >&2
    exit 1
  }

  log "recovery exfil: expect receiver_status=200"
  RECOVERY="$(exfil)"
  printf '%s\n' "$RECOVERY"
  grep -q '"receiver_status": 200' <<<"$RECOVERY" || {
    printf 'recovery exfil failed\n' >&2
    exit 1
  }

  log "Prometheus should scrape job=dpu-security-actuator from 10.34.20.99:9092"
  log "DEMO PASS: baseline success -> DPUService pod drop/counter -> recovery success"
}

main "$@"
