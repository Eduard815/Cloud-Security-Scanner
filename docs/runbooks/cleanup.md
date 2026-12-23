# Runbook: Cleanup (retenție, lab, sandbox)

Data retention: the worker deletes scans, snapshots, findings and imports older than `CSPM_RETENTION_DAYS` (30) every hour, plus audit events after 90 days. Snapshots referenced by a drift comparison are kept until the comparison expires.

Local stack: `make down` keeps volumes; `docker compose -f infra/compose/docker-compose.yml down -v` deletes PostgreSQL and Neo4j data (irreversible). Remove `infra/compose/.env` and `infra/compose/secrets/` to rotate every local secret.

Sandbox (L2): inventory before and after each session (`cspm scan` against the sandbox source), delete lab resources manually with your own credentials (the scanner never deletes or applies anything), check the budget alert, and record the cleanup in PROGRESS.md.
