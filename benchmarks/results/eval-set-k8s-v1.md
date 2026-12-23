# Evaluation eval-set-k8s-v1

Set sha256 `7fc217afabcedf390c1b6ddc65669ad5a1d6ac8e3512e7c8deb41ed785a78c92`, policy bundle `bundle-1edb83ef38a3`.

Overall (coverage rules excluded): cases 30, TP 13, FP 0, FN 0, precision 1.000, recall 1.000, F1 1.000, status agreement 30/30.

## Confusion matrix (rows: expected, columns: detected)

| expected \ detected | PASS | FAIL | UNKNOWN | NOT_APPLICABLE | ERROR |
|---|---|---|---|---|---|
| PASS | 8 | 0 | 0 | 0 | 0 |
| FAIL | 0 | 13 | 0 | 0 | 0 |
| UNKNOWN | 0 | 0 | 4 | 0 | 0 |
| NOT_APPLICABLE | 0 | 0 | 0 | 5 | 0 |
| ERROR | 0 | 0 | 0 | 0 | 0 |

## Per rule

| rule | cases | TP | FP | FN | precision | recall | F1 | agreement |
|---|---|---|---|---|---|---|---|---|
| K8S-01 | 5 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| K8S-03 | 4 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| K8S-05 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| K8S-07 | 7 | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 | 7/7 |
| K8S-09 | 5 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| K8S-10 | 6 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |

Coverage evaluations (excluded from precision/recall): 

Stale cases (labelled for another version of their rule, excluded from the metrics): 14 — k8s1-006 (K8S-02 v1 labelled, v2 evaluated), k8s1-007 (K8S-02 v1 labelled, v2 evaluated), k8s1-008 (K8S-02 v1 labelled, v2 evaluated), k8s1-013 (K8S-04 v1 labelled, v2 evaluated), k8s1-014 (K8S-04 v1 labelled, v2 evaluated), k8s1-015 (K8S-04 v1 labelled, v2 evaluated), k8s1-019 (K8S-06 v1 labelled, v2 evaluated), k8s1-020 (K8S-06 v1 labelled, v2 evaluated), k8s1-021 (K8S-06 v1 labelled, v2 evaluated), k8s1-029 (K8S-08 v1 labelled, v2 evaluated), k8s1-030 (K8S-08 v1 labelled, v2 evaluated), k8s1-031 (K8S-08 v1 labelled, v2 evaluated), k8s1-032 (K8S-08 v1 labelled, v2 evaluated), k8s1-033 (K8S-08 v1 labelled, v2 evaluated).

## Mismatches

None.
