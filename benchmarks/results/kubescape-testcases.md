# cspm Kubernetes rules against Kubescape's own test cases

Independent labels: the `expected.json` of each regolibrary test case (commit pinned in scripts/fetch_lab_tools.py).
Overall: 133 test cases, 174 labelled objects, agreement 157/174, TP 104, FP 6, FN 11.

| comparison | cspm | Kubescape rule (control) | cases | objects | agreement | TP | FP | FN | precision | recall |
|---|---|---|---|---|---|---|---|---|---|---|
| K8S-01 | K8S-01 | rule-privileged-container (C-0057) | 10 | 10 | 3/10 | 3 | 0 | 7 | 1.000 | 0.300 |
| K8S-02 | K8S-02 | rule-allow-privilege-escalation (C-0016) | 9 | 13 | 13/13 | 7 | 0 | 0 | 1.000 | 1.000 |
| K8S-03 | K8S-03 | non-root-containers (C-0013) | 12 | 16 | 16/16 | 9 | 0 | 0 | 1.000 | 1.000 |
| K8S-04/cpu | K8S-04 | resources-cpu-limits (C-0270) | 14 | 26 | 26/26 | 16 | 0 | 0 | 1.000 | 1.000 |
| K8S-04/memory | K8S-04 | resources-memory-limits (C-0271) | 15 | 27 | 27/27 | 16 | 0 | 0 | 1.000 | 1.000 |
| K8S-05/pid-ipc | K8S-05 | host-pid-ipc-privileges (C-0038) | 3 | 3 | 3/3 | 3 | 0 | 0 | 1.000 | 1.000 |
| K8S-05/network | K8S-05 | host-network-access (C-0041) | 3 | 3 | 3/3 | 3 | 0 | 0 | 1.000 | 1.000 |
| K8S-06 | K8S-06 | insecure-capabilities (C-0046) | 8 | 8 | 8/8 | 8 | 0 | 0 | 1.000 | 1.000 |
| K8S-07 | K8S-07 | exposure-to-internet (C-0256) | 9 | 9 | 7/9 | 4 | 0 | 2 | 1.000 | 0.667 |
| K8S-08 | K8S-08 | rule-list-all-cluster-admins-v1 (C-0187) | 4 | 4 | 4/4 | 4 | 0 | 0 | 1.000 | 1.000 |
| K8S-09 | K8S-09 | cluster-admin-role (C-0185) | 3 | 3 | 2/3 | 1 | 1 | 0 | 0.500 | 1.000 |
| K8S-10 | K8S-10 | internal-networking (C-0206) | 10 | 10 | 5/10 | 5 | 5 | 0 | 0.500 | 1.000 |
| K8S-11 | K8S-11 | alert-any-hostpath (C-0048) | 7 | 8 | 8/8 | 6 | 0 | 0 | 1.000 | 1.000 |
| K8S-12 | K8S-12 | container-hostPort (C-0044) | 6 | 6 | 6/6 | 6 | 0 | 0 | 1.000 | 1.000 |
| K8S-13 | K8S-13 | set-seccomp-profile-RuntimeDefault (C-0210) | 9 | 13 | 11/13 | 5 | 0 | 2 | 1.000 | 0.714 |
| K8S-14 | K8S-14 | immutable-container-filesystem (C-0017) | 8 | 12 | 12/12 | 6 | 0 | 0 | 1.000 | 1.000 |
| K8S-16 | K8S-16 | ingress-no-tls (C-0263) | 3 | 3 | 3/3 | 2 | 0 | 0 | 1.000 | 1.000 |

Disagreements by category: cspm stricter 2, definition 9, not modelled 6.

## Disagreements

- K8S-01 (C-0057) `cronjob` CronJob/hello: Kubescape FAIL, cspm PASS — **definition**: C-0057 also counts capabilities ALL/SYS_ADMIN as privileged; cspm reports the same container under K8S-06 (FAIL there)
- K8S-01 (C-0057) `cronjob-initcontainer` CronJob/priv-initcontainer-cronjob: Kubescape FAIL, cspm PASS — **definition**: C-0057 also counts capabilities ALL/SYS_ADMIN as privileged; cspm reports the same container under K8S-06 (FAIL there)
- K8S-01 (C-0057) `pod` Pod/audit-pod: Kubescape FAIL, cspm PASS — **definition**: C-0057 also counts capabilities ALL/SYS_ADMIN as privileged; cspm reports the same container under K8S-06 (FAIL there)
- K8S-01 (C-0057) `pod-add-all` Pod/add-all-pod: Kubescape FAIL, cspm PASS — **definition**: C-0057 also counts capabilities ALL/SYS_ADMIN as privileged; cspm reports the same container under K8S-06 (FAIL there)
- K8S-01 (C-0057) `pod-add-all-case` Pod/add-all-case-pod: Kubescape FAIL, cspm PASS — **definition**: C-0057 also counts capabilities ALL/SYS_ADMIN as privileged; cspm reports the same container under K8S-06 (FAIL there)
- K8S-01 (C-0057) `pod-capability-name-case` Pod/audit-pod: Kubescape FAIL, cspm PASS — **definition**: C-0057 also counts capabilities ALL/SYS_ADMIN as privileged; cspm reports the same container under K8S-06 (FAIL there)
- K8S-01 (C-0057) `pod-ephemeralcontainer` Pod/priv-ephemeral-pod: Kubescape FAIL, cspm PASS — **definition**: C-0057 also counts capabilities ALL/SYS_ADMIN as privileged; cspm reports the same container under K8S-06 (FAIL there)
- K8S-07 (C-0256) `detect_with_ingress` Deployment/myapp-api-backend: Kubescape FAIL, cspm PASS — **not modelled**: exposure through an Ingress; cspm models Services only
- K8S-07 (C-0256) `failed_with_ingress` Deployment/my-app: Kubescape FAIL, cspm PASS — **not modelled**: exposure through an Ingress; cspm models Services only
- K8S-09 (C-0185) `clusterrole-rolebinding` RoleBinding/pod: Kubescape PASS, cspm FAIL — **cspm stricter**: a RoleBinding to cluster-admin grants full control of its namespace; C-0185 checks cluster-wide bindings only
- K8S-10 (C-0206) `namespace-ccnp-namespace-scoped-passed` Namespace/my-ns: Kubescape PASS, cspm FAIL — **not modelled**: Cilium network policies (CRDs) are not read; cspm also requires a default-deny policy
- K8S-10 (C-0206) `namespace-ccnp-passed` Namespace/test: Kubescape PASS, cspm FAIL — **not modelled**: Cilium network policies (CRDs) are not read; cspm also requires a default-deny policy
- K8S-10 (C-0206) `namespace-ccnp-specs-passed` Namespace/test: Kubescape PASS, cspm FAIL — **not modelled**: Cilium network policies (CRDs) are not read; cspm also requires a default-deny policy
- K8S-10 (C-0206) `namespace-cnp-passed` Namespace/test: Kubescape PASS, cspm FAIL — **not modelled**: Cilium network policies (CRDs) are not read; cspm also requires a default-deny policy
- K8S-10 (C-0206) `namespace-passed` Namespace/test: Kubescape PASS, cspm FAIL — **cspm stricter**: cspm requires a default-deny ingress policy; C-0206 accepts any NetworkPolicy
- K8S-13 (C-0210) `pod` Pod/audit-pod: Kubescape FAIL, cspm PASS — **definition**: a Localhost seccomp profile: allowed by Pod Security Standards (restricted), which K8S-13 follows; C-0210 (CIS) accepts RuntimeDefault only
- K8S-13 (C-0210) `workloads` Deployment/my-deployment: Kubescape FAIL, cspm PASS — **definition**: a Localhost seccomp profile: allowed by Pod Security Standards (restricted), which K8S-13 follows; C-0210 (CIS) accepts RuntimeDefault only
