# Evaluation eval-set-azure-v1

Set sha256 `4ad2418eaecb8f9be1f7cdd3d1182fd34c0d84b381f3a69027c26cf3a0ff5e85`, policy bundle `bundle-ea7ba6ad79d3`.

Overall (coverage rules excluded): cases 33, TP 13, FP 0, FN 0, precision 1.000, recall 1.000, F1 1.000, status agreement 33/33.

## Confusion matrix (rows: expected, columns: detected)

| expected \ detected | PASS | FAIL | UNKNOWN | NOT_APPLICABLE | ERROR |
|---|---|---|---|---|---|
| PASS | 12 | 0 | 0 | 0 | 0 |
| FAIL | 0 | 13 | 0 | 0 | 0 |
| UNKNOWN | 0 | 0 | 4 | 0 | 0 |
| NOT_APPLICABLE | 0 | 0 | 0 | 4 | 0 |
| ERROR | 0 | 0 | 0 | 0 | 0 |

## Per rule

| rule | cases | TP | FP | FN | precision | recall | F1 | agreement |
|---|---|---|---|---|---|---|---|---|
| AZ-NSG-01 | 6 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| AZ-NSG-02 | 3 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| AZ-STG-01 | 4 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| AZ-STG-02 | 2 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 2/2 |
| AZ-STG-03 | 3 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| AZ-STG-04 | 4 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| AZ-STG-05 | 2 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 2/2 |
| AZ-VM-01 | 4 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| AZ-VM-02 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| AZ-VM-03 | 2 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 2/2 |

Coverage evaluations (excluded from precision/recall): 

## Mismatches

None.
