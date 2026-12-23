# Incident investigation through the cspm MCP server

Generated 2026-12-15T14:21:06Z by `scripts/mcpinvestigate` (a fixed playbook acting as the MCP client; no language model).

**Alert:** unexpected restarts and host-level network activity reported for the poor-registry workload in the kind lab (simulated: the deployment was patched to privileged + hostNetwork and its Service to NodePort between two scans).

**Workload:** `kubernetes:cspm-scanner@cspm-lab:default:k8s.workload:Deployment/poor-registry-deployment`

Tools offered by the server: `get_config_changes` (read-only: true), `get_coverage` (read-only: true), `get_potential_paths` (read-only: true), `get_resource_exposure` (read-only: true), `list_findings` (read-only: true). The client never writes: the server has no write tool.

## 1. `get_coverage`

Before trusting any answer: what could the scanner read, and what is unknown?

Arguments: `{"scope":"k8s."}`

```json
{
  "complete": true,
  "entries": [
    {
      "collector": "k8s.namespace",
      "count": 1,
      "pages": 1,
      "region": "big-monolith",
      "required": false,
      "status": "COMPLETE"
    },
    {
      "collector": "k8s.namespace",
      "count": 1,
      "pages": 1,
      "region": "default",
      "required": false,
      "status": "COMPLETE"
    },
    {
      "collector": "k8s.namespace",
      "count": 1,
      "pages": 1,
      "region": "kube-system",
      "required": false,
      "status": "COMPLETE"
    },
    {
      "collector": "k8s.namespace",
      "count": 1,
      "pages": 1,
      "region": "secure-middleware",
      "required": false,
      "status": "COMPLETE"
    },
    {
      "collector": "k8s.network_policy",
      "count": 0,
      "pages": 1,
      "region": "big-monolith",
      "required": false,
      "status": "COMPLETE"
    },
    {
      "collector": "k8s.network_policy",
      "count": 0,
      "pages": 1,
      "region": "default",
      "required": false,
      "status": "COMPLETE"
    },
    {
      "collector": "k8s.network_policy",
      "count": 0,
      "pages": 1,
      "region": "kube-system",
      "required": false,
      "status": "COMPLETE"
    },
    {
      "collector": "k8s.network_policy",
      "count": 0,
      "pages": 1,
      "region": "secure-middleware",
      "required": false,
      "status": "COMPLETE"
    },
    {
      "collector": "k8s.role",
      "count": 1,
      "pages": 1,
      "region": "big-monolith",
      "required": false,
      "status": "COMPLETE"
    },
    {
      "collector": "k8s.role",
      "count": 0,
      "pages": 1,
      "region": "default",
… (173 more lines)
```

## 2. `list_findings`

Which configuration findings are active on the alerted workload, and since when?

Arguments: `{"resource_key":"kubernetes:cspm-scanner@cspm-lab:default:k8s.workload:Deployment/poor-registry-deployment"}`

```json
{
  "findings": [
    {
      "confidence": "HIGH",
      "evidence": {
        "confidence": "HIGH",
        "expected": "No container of the workload runs privileged (securityContext.privileged).",
        "field_paths": [
          "containers"
        ],
        "observed_at": "2026-12-15T14:18:09.556737911Z",
        "source": "kubernetes:apps/v1:deployments",
        "values": {
          "containers": [
            {
              "allow_privilege_escalation": null,
              "capabilities_add": [],
              "capabilities_drop": [],
              "image": "madhuakula/k8s-goat-poor-registry",
              "init": false,
              "limits_cpu": true,
              "limits_memory": true,
              "name": "poor-registry",
              "privileged": true,
              "read_only_root_filesystem": null,
              "run_as_non_root": null,
              "run_as_user": null
            }
          ]
        }
      },
      "lifecycle": "NEW",
      "policy_id": "K8S-01",
      "priority": {
        "factors": {
          "C": {
            "known": false,
            "max": 2,
            "min": 0
          },
          "E": {
            "known": false,
            "max": 1,
            "min": 0
          },
          "G": {
            "known": true,
            "max": 0,
            "min": 0
          },
          "S": {
            "known": true,
            "max": 4,
            "min": 4
          }
        },
        "formula": "P = min(100, 15*S + 10*E + 8*C + 4*G)",
        "max": 86,
        "min": 60,
        "version": "score-v1"
      },
      "reason_code": "PRIVILEGED_CONTAINER",
      "severity": "critical",
      "title": "K8S-01 Fara containere privilegiate"
    },
    {
      "confidence": "HIGH",
      "evidence": {
        "confidence": "HIGH",
        "expected": "Every container sets allowPrivilegeEscalation false. Unset means allowed (API default); privileged containers always escalate.",
        "field_paths": [
          "containers"
        ],
        "observed_at": "2026-12-15T14:18:09.556737911Z",
        "source": "kubernetes:apps/v1:deployments",
        "values": {
          "containers": [
            {
              "allow_privilege_escalation": null,
              "capabilities_add": [],
… (178 more lines)
```

## 3. `get_config_changes`

Did its configuration change between the last two complete scans?

Arguments: `{"resource_key":"kubernetes:cspm-scanner@cspm-lab:default:k8s.workload:Deployment/poor-registry-deployment"}`

```json
{
  "changes": [
    {
      "after": [
        {
          "allow_privilege_escalation": null,
          "capabilities_add": [],
          "capabilities_drop": [],
          "image": "madhuakula/k8s-goat-poor-registry",
          "init": false,
          "limits_cpu": true,
          "limits_memory": true,
          "name": "poor-registry",
          "privileged": true,
          "read_only_root_filesystem": null,
          "run_as_non_root": null,
          "run_as_user": null
        }
      ],
      "before": [
        {
          "allow_privilege_escalation": null,
          "capabilities_add": [],
          "capabilities_drop": [],
          "image": "madhuakula/k8s-goat-poor-registry",
          "init": false,
          "limits_cpu": true,
          "limits_memory": true,
          "name": "poor-registry",
          "privileged": null,
          "read_only_root_filesystem": null,
          "run_as_non_root": null,
          "run_as_user": null
        }
      ],
      "field": "containers",
      "state_after": "KNOWN",
      "state_before": "KNOWN"
    },
    {
      "after": true,
      "before": false,
      "field": "host_network",
      "state_after": "KNOWN",
      "state_before": "KNOWN"
    }
  ],
  "from_snapshot": {
    "partial": false,
    "published_at": "2026-12-15T14:18:06.775854Z",
    "scan_id": "95d23359-ed10-4482-9aae-cff21df50561",
    "snapshot_id": "99d7fb8a-74f5-4eef-8a99-bf93914c6669"
  },
  "resource_key": "kubernetes:cspm-scanner@cspm-lab:default:k8s.workload:Deployment/poor-registry-deployment",
  "status": "changed",
  "to_snapshot": {
    "partial": false,
    "published_at": "2026-12-15T14:18:10.637244Z",
    "scan_id": "882283ec-f7cc-4bf6-8082-ed5dd04aff56",
    "snapshot_id": "003d7b8f-c094-46bf-97e4-f5ccbeb82b34"
  }
}
```

## 4. `get_resource_exposure`

Is it reachable from outside the cluster according to configuration?

Arguments: `{"resource_key":"kubernetes:cspm-scanner@cspm-lab:default:k8s.workload:Deployment/poor-registry-deployment"}`

```json
{
  "evidence": [
    {
      "evidence_ref": "kubernetes:cspm-scanner@cspm-lab:default:k8s.service:Service/poor-registry-service#selector",
      "from_key": "kubernetes:cspm-scanner@cspm-lab:default:k8s.service:Service/poor-registry-service",
      "kind": "EXPOSED_TO",
      "observed_at": "2026-12-15T14:18:10.269046Z",
      "state": "INFERRED",
      "to_key": "kubernetes:cspm-scanner@cspm-lab:default:k8s.workload:Deployment/poor-registry-deployment"
    }
  ],
  "exposed": "unknown",
  "exposure_field_states": {},
  "note": "Exposure is derived from configuration: AWS public address and open ingress or public policy status; Azure public IP and NSG; Kubernetes NodePort/LoadBalancer/external-IP Service selecting the workload (INFERRED). It is not proof of reachability.",
  "resource_key": "kubernetes:cspm-scanner@cspm-lab:default:k8s.workload:Deployment/poor-registry-deployment",
  "snapshot": {
    "partial": false,
    "published_at": "2026-12-15T14:18:10.637244Z",
    "scan_id": "882283ec-f7cc-4bf6-8082-ed5dd04aff56",
    "snapshot_id": "003d7b8f-c094-46bf-97e4-f5ccbeb82b34"
  }
}
```

## 5. `get_potential_paths`

Does it sit on a potential path towards sensitive data?

Arguments: `{"resource_key":"kubernetes:cspm-scanner@cspm-lab:default:k8s.workload:Deployment/poor-registry-deployment"}`

```json
{
  "disclaimer": "Potential path derived from configuration evidence; not effective access and not demonstrated exploitability.",
  "graph_state": "READY",
  "paths": [],
  "snapshot": {
    "partial": false,
    "published_at": "2026-12-15T14:18:10.637244Z",
    "scan_id": "882283ec-f7cc-4bf6-8082-ed5dd04aff56",
    "snapshot_id": "003d7b8f-c094-46bf-97e4-f5ccbeb82b34"
  },
  "truncated": false
}
```

## 6. `list_findings`

Is the namespace isolated (network policy)?

Arguments: `{"resource_key":"kubernetes:cspm-scanner@cspm-lab:global:k8s.namespace:Namespace/default"}`

```json
{
  "findings": [
    {
      "confidence": "HIGH",
      "evidence": {
        "confidence": "HIGH",
        "expected": "A non-system namespace has a NetworkPolicy that selects every pod and allows no ingress (default deny). Unknown when the policy inventory of the namespace is incomplete.",
        "field_paths": [
          "network_policies"
        ],
        "observed_at": "2026-12-15T14:18:09.556737911Z",
        "source": "kubernetes:v1:namespaces",
        "values": {
          "network_policies": []
        }
      },
      "lifecycle": "PERSISTING",
      "policy_id": "K8S-10",
      "priority": {
        "factors": {
          "C": {
            "known": false,
            "max": 2,
            "min": 0
          },
          "E": {
            "known": true,
            "max": 0,
            "min": 0
          },
          "G": {
            "known": true,
            "max": 0,
            "min": 0
          },
          "S": {
            "known": true,
            "max": 2,
            "min": 2
          }
        },
        "formula": "P = min(100, 15*S + 10*E + 8*C + 4*G)",
        "max": 46,
        "min": 30,
        "version": "score-v1"
      },
      "reason_code": "NO_DEFAULT_DENY_INGRESS",
      "severity": "medium",
      "title": "K8S-10 NetworkPolicy default-deny pe ingress"
    }
  ],
  "resource_key": "kubernetes:cspm-scanner@cspm-lab:global:k8s.namespace:Namespace/default",
  "snapshot": {
    "partial": false,
    "published_at": "2026-12-15T14:18:10.637244Z",
    "scan_id": "882283ec-f7cc-4bf6-8082-ed5dd04aff56",
    "snapshot_id": "003d7b8f-c094-46bf-97e4-f5ccbeb82b34"
  },
  "truncated": false
}
```

## What the agent can conclude

- Coverage of the Kubernetes collectors is complete: true (incomplete areas would be unknown, not safe).
- Active findings on `kubernetes:cspm-scanner@cspm-lab:default:k8s.workload:Deployment/poor-registry-deployment`: K8S-01 (critical, NEW, HIGH); K8S-02 (high, PERSISTING, HIGH); K8S-05 (high, NEW, HIGH); K8S-03 (medium, PERSISTING, HIGH).
- Configuration between the last two complete scans: changed; changed fields: containers, host_network.
- Exposure according to configuration: unknown (only OBSERVED evidence gives "yes"); evidence: EXPOSED_TO from `kubernetes:cspm-scanner@cspm-lab:default:k8s.service:Service/poor-registry-service` (INFERRED).
- Potential paths through the workload: 0 (graph READY).
- Active findings on `kubernetes:cspm-scanner@cspm-lab:global:k8s.namespace:Namespace/default`: K8S-10 (medium, PERSISTING, HIGH).

Every statement above comes from configuration evidence with its state; none of it is proof of compromise, effective access or exploitability.

## Lab procedure and follow-up (written by hand, not by the playbook)

1. Baseline: Kubernetes LIVE source `kind-lab` scanned through the API (worker on the `kind` network, scanner
   ServiceAccount with list/get only) — 33 active findings.
2. Simulated incident, applied with the lab admin kubeconfig:
   `kubectl -n default patch deployment poor-registry-deployment --type=json` adding `hostNetwork: true` and
   `securityContext.privileged: true`, and `kubectl -n default patch service poor-registry-service` to `type: NodePort`.
   No pod could start (namespace quota `pods: 0`).
3. Second scan — 36 active findings; the playbook above ran against the MCP server (`docker compose --profile mcp run --rm -T mcp`).
4. The patch was reverted and a third scan ran: K8S-01 and K8S-05 on `poor-registry-deployment` and K8S-07 on
   `poor-registry-service` became `RESOLVED` (complete snapshot, PASS on the same objects), back to 33 active findings.
   The live scan agrees again with all 76 Kubernetes Goat labels (`benchmarks/results/goat-labels-live.md`).

The MCP client here is the fixed playbook in `scripts/mcpinvestigate`.
