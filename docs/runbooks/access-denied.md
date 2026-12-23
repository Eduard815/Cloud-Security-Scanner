# Runbook: Acces refuzat (AccessDenied / PARTIAL coverage)

Symptoms: scan status PARTIAL, coverage entries DENIED or PARTIAL with `error_code` AccessDenied / UnauthorizedOperation, COVER-01 findings, fields in ERROR state, IAM-06 failures.

AccessDenied is never read as "absent" or "safe": affected fields are ERROR, rules return UNKNOWN, and findings in those areas are NOT_REASSESSED rather than RESOLVED.

1. Read the coverage table of the scan (UI "Scans" or `GET /api/v1/scans/{id}`): collector, region, error code.
2. Compare the role's policy with docs/aws-coverage.md (the exact read-only operations).
3. Check for SCPs/permission boundaries denying `Describe*`/`Get*`/`List*` on the account.
4. Re-scan. Do not grant AdministratorAccess or any write permission.
