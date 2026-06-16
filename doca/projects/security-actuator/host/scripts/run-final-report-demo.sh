#!/usr/bin/env bash
set -euo pipefail

# Final report live demo helper.
# It proves:
# 1) scenario baseline and recovery through vuln-web /exfil
# 2) DPUService tenant pod can execute doca_security_actuator_v2
# 3) target tuple is dropped and counted by DOCA Flow
# 4) normal HTTPS egress to a different destination remains reachable

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if ROOT_DIR="$(git -C "$SCRIPT_DIR" rev-parse --show-toplevel 2>/dev/null)"; then
  :
else
  ROOT_DIR="$(cd "$SCRIPT_DIR/../../../../.." && pwd)"
fi
DPU_KUBECONFIG="${DPU_KUBECONFIG:-$HOME/.kube/dpu-cplane-tenant1.yaml}"
SECURITY_NS="${SECURITY_NS:-security-lab}"
DPU_NS="${DPU_NS:-dpf-operator-system}"
DPU_LABEL="${DPU_LABEL:-app.kubernetes.io/name=security-actuator}"
DPU_NODE_SSH="${DPU_NODE_SSH:-joon@10.34.20.4}"
SRC_IP="${DPU_ACTUATOR_SRC_IP:-10.34.20.4}"
DST_IP="${DPU_ACTUATOR_DST_IP:-66.241.125.232}"
DST_PORT="${DPU_ACTUATOR_DST_PORT:-443}"
REP_PCI="${REP_PCI:-0000:af:00.0}"
DURATION_SEC="${DPU_ACTUATOR_DURATION_SEC:-30}"
STARTUP_WAIT_SEC="${STARTUP_WAIT_SEC:-8}"
STATS_INTERVAL_US="${STATS_INTERVAL_US:-1000000}"
RESET_DELAY_SEC="${DPU_ACTUATOR_CURRENT_RUN_RESET_DELAY_SEC:-5}"
TARGET_URL="${TARGET_URL:-https://httpbingo.org/get}"
NONTARGET_URL="${NONTARGET_URL:-https://example.com}"
EXFIL_URL="${EXFIL_URL:-http://vuln-web/exfil?size_kb=16}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/.tmp/final-report-demo/$(date +%Y%m%dT%H%M%S)}"

mkdir -p "$OUT_DIR"

log() {
  printf '\n[%s] %s\n' "$(date -Is)" "$*" | tee -a "$OUT_DIR/demo.log"
}

run() {
  log "RUN: $*"
  "$@" 2>&1 | tee -a "$OUT_DIR/demo.log"
}

capture() {
  local name="$1"
  shift
  log "CAPTURE($name): $*"
  "$@" >"$OUT_DIR/$name" 2>&1
  cat "$OUT_DIR/$name" | tee -a "$OUT_DIR/demo.log"
}

pod_name() {
  kubectl --kubeconfig "$DPU_KUBECONFIG" -n "$DPU_NS" get pod -l "$DPU_LABEL" -o jsonpath='{.items[0].metadata.name}'
}

pod_exec() {
  local pod="$1"
  shift
  kubectl --kubeconfig "$DPU_KUBECONFIG" -n "$DPU_NS" exec "$pod" -- "$@"
}

preflight() {
  log "Preflight: host cluster security-lab resources"
  run kubectl -n "$SECURITY_NS" get deploy,pod,svc -o wide
  run kubectl -n "$SECURITY_NS" get tracingpolicynamespaced security-lab-exfil-runtime -o yaml
  run kubectl -n "$SECURITY_NS" logs deploy/security-actuator-demo-operator --tail=40 || true

  log "Preflight: DPF DPUService state"
  run kubectl -n "$DPU_NS" get dpuservice security-actuator -o wide
  run kubectl -n "$DPU_NS" get dpuservice security-actuator -o jsonpath='{.spec.helmChart.values.actuator.enabled}{"\n"}'

  log "Preflight: DPU tenant pod"
  run kubectl --kubeconfig "$DPU_KUBECONFIG" -n "$DPU_NS" get pod -l "$DPU_LABEL" -o wide

  log "Preflight: external receiver and normal egress from DPU-visible source"
  capture preflight-tempnode-egress.txt ssh -o BatchMode=yes -o ConnectTimeout=5 "$DPU_NODE_SSH" \
    "curl -sS -o /dev/null -w 'target_status=%{http_code} remote_ip=%{remote_ip}\\n' --max-time 8 '$TARGET_URL'; curl -sS -o /dev/null -w 'nontarget_status=%{http_code} remote_ip=%{remote_ip}\\n' --max-time 8 '$NONTARGET_URL'"
}

scenario_demo() {
  log "Scenario proof: DPUService pod baseline -> drop/counter -> recovery"
  DPU_KUBECONFIG="$DPU_KUBECONFIG" \
  DPU_ACTUATOR_DURATION_SEC="$DURATION_SEC" \
  STARTUP_WAIT_SEC="$STARTUP_WAIT_SEC" \
  EXFIL_URL="$EXFIL_URL" \
  "$ROOT_DIR/doca/projects/security-actuator/host/scripts/run-dpuservice-pod-live-demo.sh" \
    2>&1 | tee "$OUT_DIR/scenario-dpuservice-live-demo.log" | tee -a "$OUT_DIR/demo.log"
}

selectivity_demo() {
  local pod remote_log remote_rc metrics_path file_prefix
  pod="$(pod_name)"
  remote_log="/tmp/security-actuator-selectivity.log"
  remote_rc="/tmp/security-actuator-selectivity.rc"
  metrics_path="/run/security-actuator/metrics"
  file_prefix="secactselect$(date +%s)"

  log "Selectivity proof: target tuple drop, different destination pass"
  log "DPU pod=$pod tuple=${SRC_IP}:* -> ${DST_IP}:${DST_PORT}/tcp"

  pod_exec "$pod" sh -lc '
    remote_log="$1"; remote_rc="$2"; metrics_path="$3"; src_ip="$4"; dst_ip="$5"; dst_port="$6"; duration_sec="$7"; rep_pci="$8"; stats_interval_us="$9"; file_prefix="${10}"; reset_delay="${11}"
    rm -f "$remote_log" "$remote_rc"
    : > "$metrics_path"
    nohup sh -c '\''
      remote_log="$1"; remote_rc="$2"; metrics_path="$3"; src_ip="$4"; dst_ip="$5"; dst_port="$6"; duration_sec="$7"; rep_pci="$8"; stats_interval_us="$9"; file_prefix="${10}"; reset_delay="${11}"
      env \
        DPU_ACTUATOR_TEXTFILE_METRICS_PATH="$metrics_path" \
        DPU_ACTUATOR_CURRENT_RUN_RESET_ON_EXIT=true \
        DPU_ACTUATOR_CURRENT_RUN_RESET_DELAY_SEC="$reset_delay" \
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
    '\'' sh "$remote_log" "$remote_rc" "$metrics_path" "$src_ip" "$dst_ip" "$dst_port" "$duration_sec" "$rep_pci" "$stats_interval_us" "$file_prefix" "$reset_delay" \
      > "$remote_log" 2>&1 < /dev/null &
    echo $!
  ' sh "$remote_log" "$remote_rc" "$metrics_path" "$SRC_IP" "$DST_IP" "$DST_PORT" "$DURATION_SEC" "$REP_PCI" "$STATS_INTERVAL_US" "$file_prefix" "$RESET_DELAY_SEC" \
    2>&1 | tee "$OUT_DIR/selectivity-start.log" | tee -a "$OUT_DIR/demo.log"

  sleep "$STARTUP_WAIT_SEC"
  capture selectivity-actuator-active.log kubectl --kubeconfig "$DPU_KUBECONFIG" -n "$DPU_NS" exec "$pod" -- sh -lc 'pgrep -af doca_security_actuator_v2; tail -n 25 "$1"' sh "$remote_log"

  capture selectivity-target-timeout.txt ssh -o BatchMode=yes -o ConnectTimeout=5 "$DPU_NODE_SSH" \
    "curl -sS -o /tmp/dpu-target.out -w 'target_http=%{http_code} target_remote=%{remote_ip}\\n' --max-time 5 '$TARGET_URL'; rc=\$?; echo target_rc=\$rc; cat /tmp/dpu-target.out 2>/dev/null | head -c 120; echo"

  capture selectivity-nontarget-pass.txt ssh -o BatchMode=yes -o ConnectTimeout=5 "$DPU_NODE_SSH" \
    "curl -sS -o /tmp/dpu-nontarget.out -w 'nontarget_http=%{http_code} nontarget_remote=%{remote_ip}\\n' --max-time 10 '$NONTARGET_URL'; rc=\$?; echo nontarget_rc=\$rc; head -c 80 /tmp/dpu-nontarget.out 2>/dev/null; echo"

  sleep $((DURATION_SEC + RESET_DELAY_SEC + 5))
  capture selectivity-dpu-result.log kubectl --kubeconfig "$DPU_KUBECONFIG" -n "$DPU_NS" exec "$pod" -- sh -lc 'echo rc=$(cat "$1" 2>/dev/null); tail -n 120 "$2"; echo ---metrics---; cat "$3"' sh "$remote_rc" "$remote_log" "$metrics_path"

  capture selectivity-target-recovery.txt ssh -o BatchMode=yes -o ConnectTimeout=5 "$DPU_NODE_SSH" \
    "curl -sS -o /dev/null -w 'recovery_http=%{http_code} recovery_remote=%{remote_ip}\\n' --max-time 8 '$TARGET_URL'"
}

summary() {
  log "Demo artifacts written to: $OUT_DIR"
  log "Key checks:"
  grep -E 'receiver_status|during_rc|Total packets|Total bytes|target_http|target_rc|nontarget_http|nontarget_rc|recovery_http|DEMO PASS' "$OUT_DIR"/* 2>/dev/null || true
}

main() {
  preflight
  scenario_demo
  selectivity_demo
  summary
}

main "$@"
