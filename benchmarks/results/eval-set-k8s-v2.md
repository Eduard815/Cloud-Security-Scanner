# Evaluation eval-set-k8s-v2

Set sha256 `02e78808de84ce66f05a99f78a10fce57d1666e4e76eac2dcb28732838cea912`, policy bundle `bundle-e0dd0f2ade8b`.

Overall (coverage rules excluded): cases 54, TP 28, FP 0, FN 0, precision 1.000, recall 1.000, F1 1.000, status agreement 54/54.

## Confusion matrix (rows: expected, columns: detected)

| expected \ detected | PASS | FAIL | UNKNOWN | NOT_APPLICABLE | ERROR |
|---|---|---|---|---|---|
| PASS | 13 | 0 | 0 | 0 | 0 |
| FAIL | 0 | 28 | 0 | 0 | 0 |
| UNKNOWN | 0 | 0 | 5 | 0 | 0 |
| NOT_APPLICABLE | 0 | 0 | 0 | 8 | 0 |
| ERROR | 0 | 0 | 0 | 0 | 0 |

## Per rule

| rule | cases | TP | FP | FN | precision | recall | F1 | agreement |
|---|---|---|---|---|---|---|---|---|
| K8S-01 | 6 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| K8S-02 | 5 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| K8S-03 | 5 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| K8S-04 | 5 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| K8S-05 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| K8S-06 | 6 | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| K8S-07 | 7 | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 | 7/7 |
| K8S-08 | 6 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| K8S-09 | 5 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| K8S-10 | 6 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |

Coverage evaluations (excluded from precision/recall): 

## Mismatches

None.
