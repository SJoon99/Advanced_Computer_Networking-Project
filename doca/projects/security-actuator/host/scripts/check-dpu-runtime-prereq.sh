#!/usr/bin/env bash
set -euo pipefail

TMP_KUBECONFIG="$(mktemp)"
trap 'rm -f "$TMP_KUBECONFIG"' EXIT

kubectl get secret -n dpu-cplane-tenant1 dpu-cplane-tenant1-admin-kubeconfig \
  -o go-template='{{index .data "admin.conf" | base64decode}}' > "$TMP_KUBECONFIG"

echo "== DPU Kubernetes node hugepage capacity =="
kubectl --kubeconfig "$TMP_KUBECONFIG" get node tempnode-bf3-mt25476000nu \
  -o jsonpath='{.status.capacity}' | jq '{"hugepages-2Mi": ."hugepages-2Mi", "hugepages-512Mi": ."hugepages-512Mi", "hugepages-16Gi": ."hugepages-16Gi", "bf_sf": ."nvidia.com/bf_sf"}'

echo

echo "== DPU host hugepage state =="
ssh -o BatchMode=yes joon@10.34.20.4 \
  "ssh -o BatchMode=yes -o StrictHostKeyChecking=no ubuntu@10.34.20.99 'grep -R . /sys/kernel/mm/hugepages/hugepages-*/free_hugepages 2>/dev/null || true; mount | grep -E \"hugetlbfs|huge\" || true'"
