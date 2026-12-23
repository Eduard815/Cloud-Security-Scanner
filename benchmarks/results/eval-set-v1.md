# Evaluation eval-set-v1

Set sha256 `3c8f3aefcc42b03e7be5e31614f045bf29d79605d62896681ac0c308c6f52ccc`, policy bundle `bundle-09ea03ae7059`.

Overall (coverage rules excluded): cases 122, TP 41, FP 0, FN 0, precision 1.000, recall 1.000, F1 1.000, status agreement 122/122.

## Confusion matrix (rows: expected, columns: detected)

| expected \ detected | PASS | FAIL | UNKNOWN | NOT_APPLICABLE | ERROR |
|---|---|---|---|---|---|
| PASS | 36 | 0 | 0 | 0 | 0 |
| FAIL | 0 | 42 | 0 | 0 | 0 |
| UNKNOWN | 0 | 0 | 31 | 0 | 0 |
| NOT_APPLICABLE | 0 | 0 | 0 | 15 | 0 |
| ERROR | 0 | 0 | 0 | 0 | 0 |

## Per rule

| rule | cases | TP | FP | FN | precision | recall | F1 | agreement |
|---|---|---|---|---|---|---|---|---|
| CT-01 | 4 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| CT-02 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| CT-03 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| EC2-01 | 4 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| EC2-02 | 6 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 6/6 |
| EC2-03 | 4 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| EC2-05 | 5 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| EC2-06 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| EC2-07 | 4 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| IAM-01 | 11 | 4 | 0 | 0 | 1.000 | 1.000 | 1.000 | 11/11 |
| IAM-02 | 5 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| IAM-03 | 7 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 7/7 |
| IAM-04 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| IAM-05 | 4 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| RDS-01 | 4 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| RDS-02 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| RDS-03 | 5 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| RDS-04 | 3 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 3/3 |
| RDS-05 | 2 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 2/2 |
| S3-01 | 10 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 10/10 |
| S3-02 | 4 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 4/4 |
| S3-03 | 5 | 1 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| S3-04 | 5 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| S3-05 | 5 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| S3-06 | 5 | 3 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |
| S3-07 | 5 | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 5/5 |

Coverage evaluations (excluded from precision/recall): IAM-06 agreement 2/2. 

Stale cases (labelled for another version of their rule, excluded from the metrics): 8 — ev1-054 (EC2-04 v1 labelled, v2 evaluated), ev1-055 (EC2-04 v1 labelled, v2 evaluated), ev1-056 (EC2-04 v1 labelled, v2 evaluated), ev1-057 (EC2-04 v1 labelled, v2 evaluated), ev1-058 (EC2-04 v1 labelled, v2 evaluated), ev1-059 (EC2-04 v1 labelled, v2 evaluated), ev1-060 (EC2-04 v1 labelled, v2 evaluated), ev1-061 (EC2-04 v1 labelled, v2 evaluated).

## Mismatches

None.
