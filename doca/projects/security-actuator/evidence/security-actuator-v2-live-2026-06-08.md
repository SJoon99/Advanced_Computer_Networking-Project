# Security Actuator V2 Live Evidence — 2026-06-08

Scope:
- `security-lab` suspicious egress scenario
- V2 manual/static tuple proof
- tuple: `10.34.20.4:* -> 66.241.125.232:443/tcp`

Build:
```text
ninja: Entering directory `/tmp/security-actuator-build'
[13/13] Linking target doca_security_actuator_v2
-rwxr-xr-x ... /tmp/security-actuator-build/doca_security_actuator_v2
```

Baseline before:
```json
{"scenario":"post-compromise-exfiltration","target_url":"https://httpbingo.org/post","size_kb":16,"receiver_status":200}
```

V2 run:
```bash
sudo -E DPU_ACTUATOR_DURATION_SEC=24 DPU_ACTUATOR_REQUIRE_HIT=true /tmp/doca_security_actuator_v2 \
  -l 0-1 --file-prefix=secactv2live --huge-dir=/mnt/huge -- \
  -r pci/0000:af:00.0 \
  -i 3000000 --log-level 50
```

During V2:
```text
curl: (28) Operation timed out after 10002 milliseconds with 0 bytes received
command terminated with exit code 28
```

DPU counter:
```text
Security actuator V2 drop entry:
    Total bytes: 592
    Total packets: 8
```

Recovery after V2 exit:
```json
{"scenario":"post-compromise-exfiltration","target_url":"https://httpbingo.org/post","size_kb":16,"receiver_status":200}
```

Interpretation:
- V2 proves DPU boundary enforcement + independent counter for selected tuple
- Not yet automated host semantic detector → DPU actuator control loop
- Not yet identity-aware per-pod policy

## Repeat run after safety hardening

Command:
```bash
RUN_BUILD=true doca/projects/security-actuator/host/scripts/run-v2-live-demo.sh
```

Result:
- build: OK
- baseline: `receiver_status=200`
- remote PID captured: `40890`
- during actuator: curl timeout `rc=28`
- DPU counter: `Total packets: 8`, `Total bytes: 592`
- recovery: `receiver_status=200`
- final: `DEMO PASS`

Hardening checked:
- duration cap: `1-120s`
- remote actuator PID cleanup trap added
- patch helper requires `DPU_ACTUATOR_ENABLE_CONFIRM=true`
- DPF chart pushed: `oci://10.34.25.12:80/doca/security-actuator:0.1.1`

## Repeat run after final review fixes

Command:
```bash
RUN_BUILD=true doca/projects/security-actuator/host/scripts/run-v2-live-demo.sh
```

Result:
- build: OK
- baseline: `receiver_status=200`
- remote PID captured: `50308`
- during actuator: curl timeout `rc=28`
- DPU counter: `Total packets: 8`, `Total bytes: 592`
- recovery: `receiver_status=200`
- final: `DEMO PASS`

Final review fixes checked:
- DPF chart hard-codes `doca_security_actuator_v2`
- V1 binary no longer selectable from chart values
- demo helper validates IP/PCI/path/URL/bool/duration inputs
- Meson project version fixed after this run; packaged version later advanced to `0.1.2`

## Repeat run after final parser/argument hardening

Command:
```bash
RUN_BUILD=true doca/projects/security-actuator/host/scripts/run-v2-live-demo.sh
```

Result:
- build: OK, Meson project version `0.1.4`
- build targets: `1` (`doca_security_actuator_v2` only)
- baseline: `receiver_status=200`
- remote PID captured: `65806`
- during actuator: curl timeout `rc=28`
- DPU counter: `Total packets: 8`, `Total bytes: 592`
- recovery: `receiver_status=200`
- final: `DEMO PASS`

Final hardening checked:
- DPF command quotes `-r "pci/${REP_PCI}"`
- `DPU_ACTUATOR_DST_PORT=0` rejected by runtime parser
- helper max duration cap fixed at `120`, not env-overridable
- V1 build target removed from Meson; chart builds V2 only

## V1 source removal

Final cleanup:
- V1 source files removed from active tree and chart payload
- Meson builds V2 only
- chart ConfigMap packages V2-only source set
- version bumped to `0.1.5`
- DPF chart digest: `sha256:c8b9d79c6addd9af82832fb1697c401694c4142432de06f1d0288d4ce288d103`

## Repeat run after V1 source removal

Command:
```bash
RUN_BUILD=true doca/projects/security-actuator/host/scripts/run-v2-live-demo.sh
```

Result:
- build: OK, Meson project version `0.1.5`
- build targets: `1` (`doca_security_actuator_v2` only)
- baseline: `receiver_status=200`
- remote PID captured: `73585`
- during actuator: curl timeout `rc=28`
- DPU counter: `Total packets: 8`, `Total bytes: 592`
- recovery: `receiver_status=200`
- final: `DEMO PASS`

## DPUService live proof after Kubernetes hugepage fix

Context:
- previous DPUService enabled attempt failed inside pod
- error: `rte_service_init() failed` / DOCA device allocation failure
- cause: DPU had 2Mi hugepages, but kubelet advertised `hugepages-2Mi=0`
- fix:
  - restart DPU kubelet after 2Mi pages existed
  - node capacity became `hugepages-2Mi=2Gi`
  - chart `0.1.6` added `hugepages-2Mi: 1Gi` requests/limits
  - chart mounted `emptyDir.medium: HugePages-2Mi`

Pre-enabled pod diagnostic:
```text
DPUService pod manual short run: finished successfully
Total packets: 0
Total bytes: 0
```

GitOps enable window:
```text
DPUService version=0.1.6 enabled=true
pod=dpu-cplane-tenant1-security-actuator-82p2m Running
Security actuator V2 rule:
  switch drop tcp src=10.34.20.4 dst=66.241.125.232 dport=443 src_port=*
```

Traffic during enabled window:
```text
curl https://httpbingo.org/get
curl: (28) Connection timed out after 3002 milliseconds
direct_https_rc=28
```

DPUService pod counter:
```text
Total bytes: 814
Total packets: 11
```

GitOps restore:
```text
DPUService version=0.1.6 enabled=false ready=True
pod=dpu-cplane-tenant1-security-actuator-d6zgl Running
```

Recovery:
```text
direct_https_ok
{"scenario":"post-compromise-exfiltration","target_url":"https://httpbingo.org/post","size_kb":16,"receiver_status":200}
```

Interpretation:
- Direct DPU host proof and DPUService proof both work
- DPUService proof now covers delivery + execution + drop + counter + recovery
- Remaining hardening: make DPU hugepage provisioning boot-persistent/GitOps-native

## DPUService pod tuple reconfirmation after Grafana metrics wiring — 2026-06-12

Problem:
- Prometheus/Grafana scrape path worked, but short manual DPUService pod hit tests showed `0` packets.

Findings:
- DPU-visible tuple did **not** change.
- `tcpdump` inside the DPUService pod confirmed both `p0` and `pf0hpf` see:
  - `10.34.20.4:<ephemeral> -> 66.241.125.232:443/tcp`
- The zero-counter tests were orchestration artifacts:
  - `kubectl exec ... command &` kept the exec session open until the actuator exited.
  - The traffic generator therefore ran **after** the DOCA Flow rule window had already closed.
  - Fix: start the actuator with detached `nohup sh -c ... >log 2>&1 < /dev/null &`, then trigger traffic while `pgrep doca_security_actuator_v2` confirms the process is active.
- Direct DPU-host script also exposed a separate issue:
  - binary built in the newer DPUService/DOCA dev image linked `doca_telemetry_exporter_metrics_add_label_names`
  - direct DPU host runtime had older/incompatible DOCA telemetry symbols
  - result: `undefined symbol: doca_telemetry_exporter_metrics_add_label_names, version EXPERIMENTAL`
  - use DPUService pod build/runtime for the current demo, or add a future telemetry-disabled build path for direct-host demos.

Fixed DPUService pod demo:
```bash
DPU_ACTUATOR_DURATION_SEC=30 STARTUP_WAIT_SEC=8 \
  doca/projects/security-actuator/host/scripts/run-dpuservice-pod-live-demo.sh
```

Result:
- baseline exfil: `receiver_status=200`
- during DPU actuator: `curl rc=28`, timeout
- DPUService pod counter:
  - `Total packets: 9`
  - `Total bytes: 666`
- metrics endpoint:
  - `dpu_security_actuator_drop_packets_total ... 9`
  - `dpu_security_actuator_drop_bytes_total ... 666`
  - `dpu_security_actuator_rule_enabled ... 0`
- Prometheus query confirmed the same three series and values.
- recovery exfil: `receiver_status=200`
- DPUService restored/safe state:
  - `spec.helmChart.values.actuator.enabled=false`
  - `Ready=True`

Interpretation:
- Correct current DPU-visible tuple remains `10.34.20.4:* -> 66.241.125.232:443/tcp`.
- Correct runnable path is DPUService pod detached execution, not naive `kubectl exec ... &`.
- Grafana/Prometheus path now shows the DPU-side independent enforcement counter after the live drop.
