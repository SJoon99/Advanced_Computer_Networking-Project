#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../../.." && pwd)"
TMP_KUBECONFIG="$(mktemp)"
ARCHIVE="$(mktemp --suffix=.tgz)"
trap 'rm -f "$TMP_KUBECONFIG" "$ARCHIVE"' EXIT

kubectl get secret -n dpu-cplane-tenant1 dpu-cplane-tenant1-admin-kubeconfig \
  -o go-template='{{index .data "admin.conf" | base64decode}}' > "$TMP_KUBECONFIG"

POD="$(kubectl --kubeconfig "$TMP_KUBECONFIG" -n doca-dev get pod -o jsonpath='{.items[0].metadata.name}')"

tar -C "$ROOT_DIR/doca/projects/security-actuator" -czf "$ARCHIVE" dpu
kubectl --kubeconfig "$TMP_KUBECONFIG" -n doca-dev cp "$ARCHIVE" "$POD":/tmp/security-actuator-dpu.tgz

kubectl --kubeconfig "$TMP_KUBECONFIG" -n doca-dev exec "$POD" -- bash -lc '
  set -euo pipefail
  rm -rf /tmp/security-actuator-src /tmp/security-actuator-build
  mkdir -p /tmp/security-actuator-src
  tar -C /tmp/security-actuator-src -xzf /tmp/security-actuator-dpu.tgz
  meson setup /tmp/security-actuator-build /tmp/security-actuator-src/dpu
  ninja -C /tmp/security-actuator-build
  ls -l /tmp/security-actuator-build/doca_security_actuator_v2
'
