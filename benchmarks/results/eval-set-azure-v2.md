# Evaluation eval-set-azure-v2

Set sha256 `a54fc1d2869e0090132b535e038c78b9427b9d5b6f2de782ed9577becf72d323`, policy bundle `bundle-e0dd0f2ade8b`.

Overall (coverage rules excluded): cases 53, TP 20, FP 0, FN 0, precision 1.000, recall 1.000, F1 1.000, status agreement 53/53.

## Confusion matrix (rows: expected, columns: detected)

| expected \ detected | PASS | FAIL | UNKNOWN | NOT_APPLICABLE | ERROR |
|---|---|---|---|---|---|
| PASS | 19 | 0 | 0 | 0 | 0 |
| FAIL | 0 | 20 | 0 | 0 | 0 |
| UNKNOWN | 0 | 0 | 8 | 0 | 0 |
| NOT_APPLICABLE | 0 | 0 | 0 | 6 | 0 |
| ERROR | 0 | 0 | 0 | 0 | 0 |

## Per rule

| rule | cases | TP | FP | FN | precision | recall | F1 | agreement |
|---|---|---|---|---|---|---|---|---|
| AZ-APP-01 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| AZ-KV-01 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| AZ-KV-02 | 5 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| AZ-NSG-01 | 6 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| AZ-NSG-02 | 3 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| AZ-SQL-01 | 4 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| AZ-SQL-02 | 5 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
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
