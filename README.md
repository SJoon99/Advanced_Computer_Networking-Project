# Advanced Computer Networking Project

Cloud-native DPU security actuator proof-of-concept for EC5209 Advanced Computer Networking.

## Contents

- `argocd/apps/00-infra/cilium/` — Cilium/Hubble, L2 announcement, and egress gateway configuration used to constrain the security-lab traffic path.
- `argocd/apps/04-observability/` — Tetragon, Grafana dashboard, Prometheus/Loki/Vector observability manifests used for evidence collection.
- `argocd/apps/07-Doca-Platform/` — DPF/DPUService GitOps manifests for DOCA development, telemetry, and the security actuator deployment.
- `argocd/apps/08-Security/` — security-lab namespace, vulnerable workload, attacker client, Tetragon policy, and demo operator manifests.
- `doca/projects/security-actuator/` — DOCA Flow actuator source code, Helm chart, host-side demo scripts, and experiment evidence markdown.
- `report/Final_Report_DPU_Security_Actuator_EN.pdf` — final report PDF.

## Notes

- Repository contains project-relevant code/manifests only; broad research notes and draft markdown are intentionally excluded.
- `argocd/apps/04-observability/grafana/values.yaml` uses `adminPassword: "CHANGE_ME"` instead of the local lab password.
