# Kubernetes Goat: cspm and Kubescape against the same labels

Labels `goat-labels-v2` (sha256 `04bd6f40fcf2fa07...`; v1 written before both runs, v2 relabels one verdict after K8S-04 v2), Kubernetes Goat commit `723a0db478f0`, Kubescape v4.0.21, cspm `bundle-1edb83ef38a3`. Same 11 manifest files for both tools.

Compared verdicts: 63 (labels without a Kubescape result: 2).

- cspm: agreement 63/63, precision 1.000, recall 1.000
- Kubescape: agreement 61/63, precision 1.000, recall 0.935

| cspm rule | Kubescape control | status | labels | compared | no result | cspm agreement | Kubescape agreement |
|---|---|---|---|---|---|---|---|
| K8S-01 | C-0057 | compared | 10 | 10 | 0 | 10/10 | 10/10 |
| K8S-02 | C-0016 | compared | 10 | 10 | 0 | 10/10 | 10/10 |
| K8S-03 | C-0013 | compared | 10 | 10 | 0 | 10/10 | 10/10 |
| K8S-04 | C-0270+C-0271 | compared | 10 | 10 | 0 | 10/10 | 9/10 |
| K8S-05 | C-0038+C-0041 | compared | 10 | 10 | 0 | 10/10 | 10/10 |
| K8S-06 | C-0046 | compared | 10 | 10 | 0 | 10/10 | 10/10 |
| K8S-07 | C-0256 | N/C | 9 | 0 | 0 | 0/0 | 0/0 |
| K8S-08 | C-0187 | compared | 1 | 1 | 0 | 1/1 | 0/1 |
| K8S-09 | C-0185 | N/C | 2 | 0 | 0 | 0/0 | 0/0 |
| K8S-10 | C-0206 | compared | 4 | 2 | 2 | 2/2 | 2/2 |

## Disagreements with the labels

- goat-022 K8S-04 `default/Deployment/health-check-deployment`: label FAIL, cspm FAIL, Kubescape PASS
- goat-070 K8S-08 `big-monolith/Role/secret-reader`: label FAIL, cspm FAIL, Kubescape PASS
- goat-073 K8S-10 `/Namespace/default`: label FAIL, cspm FAIL, Kubescape NO_RESULT
- goat-076 K8S-10 `/Namespace/kube-system`: label NOT_APPLICABLE, cspm NOT_APPLICABLE, Kubescape NO_RESULT

Same input, labels frozen before both runs, equivalent controls only (benchmarks/mapping.csv). The labels and the cspm rules share an author; Kubescape implements its own rule text, so a disagreement can be a difference of definition rather than an error.

