# Security Actuator Selectivity Evidence — 2026-06-15

Purpose:
- Confirm that the DPU actuator drops the selected tuple while unrelated HTTPS traffic to a different destination remains reachable.
- This is a tuple-selectivity proof, separate from the `vuln-web /exfil` scenario proof.

Setup:
```text
DPUService pod:
  namespace: dpf-operator-system
  pod: dpu-cplane-tenant1-security-actuator-x4nxl

DPU rule:
  src      = 10.34.20.4
  src_port = *
  dst      = 66.241.125.232
  dst_port = 443/tcp
  duration = 30s
  mode     = DOCA Flow switch,hws

Traffic source:
  tempnode-bf3 host
  br-dpu IP = 10.34.20.4
```

Baseline connectivity before actuator:
```text
target_status=200 remote_ip=66.241.125.232
nontarget_status=200 remote_ip=104.20.23.154
```

During actuator window:
```text
target: https://httpbingo.org/get
result: curl timeout
observed: target_http=000 target_remote=, target_rc=28

non-target: https://example.com
result: success
observed: nontarget_http=200 nontarget_remote=172.66.147.243, nontarget_rc=0
```

DPU actuator counter:
```text
Total packets: 5
Total bytes: 370

Prometheus textfile metrics:
dpu_security_actuator_drop_packets_total{src_ip="10.34.20.4",dst_ip="66.241.125.232",dst_port="443",proto="tcp",action="drop"} 5
dpu_security_actuator_drop_bytes_total{src_ip="10.34.20.4",dst_ip="66.241.125.232",dst_port="443",proto="tcp",action="drop"} 370
```

Recovery after actuator exit:
```text
recovery_http=200 recovery_remote=66.241.125.232
```

Interpretation:
- The DPU rule dropped the selected target tuple.
- Unrelated HTTPS traffic to a different destination remained reachable during the same actuator window.
- This proves tuple-level selectivity, not semantic benign/malicious classification by the DPU.
