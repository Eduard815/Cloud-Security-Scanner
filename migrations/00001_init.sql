-- +goose Up
-- PostgreSQL is the source of truth and the job queue (ADR-0001, ADR-0002).

CREATE TABLE workspaces (
    id         UUID PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO workspaces (id, name) VALUES ('00000000-0000-0000-0000-000000000001', 'default');

CREATE TABLE api_tokens (
    id           UUID PRIMARY KEY,
    workspace_id UUID NOT NULL REFERENCES workspaces(id),
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    role         TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'mcp')),
    expires_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sources (
    id            UUID PRIMARY KEY,
    workspace_id  UUID NOT NULL REFERENCES workspaces(id),
    name          TEXT NOT NULL,
    provider      TEXT NOT NULL CHECK (provider IN ('aws', 'terraform')),
    mode          TEXT NOT NULL CHECK (mode IN ('DEMO', 'OFFLINE', 'LIVE')),
    allowed_scope JSONB NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, name)
);

CREATE TABLE imports (
    id             UUID PRIMARY KEY,
    workspace_id   UUID NOT NULL REFERENCES workspaces(id),
    repository     TEXT NOT NULL,
    tf_workspace   TEXT NOT NULL,
    plan_hash      TEXT NOT NULL,
    format_version TEXT NOT NULL,
    summary        JSONB NOT NULL,
    records        JSONB NOT NULL, -- canonical, allow-listed records only; never the raw plan
    coverage       JSONB NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE scans (
    id               UUID PRIMARY KEY,
    workspace_id     UUID NOT NULL REFERENCES workspaces(id),
    source_id        UUID NOT NULL REFERENCES sources(id),
    import_id        UUID REFERENCES imports(id),
    status           TEXT NOT NULL CHECK (status IN ('QUEUED','COLLECTING','NORMALIZING','EVALUATING','PUBLISHING','COMPLETED','PARTIAL','FAILED','CANCELLED')),
    phase            TEXT NOT NULL,
    scope            JSONB NOT NULL,
    scope_hash       TEXT NOT NULL,
    request_hash     TEXT NOT NULL,
    policy_version   TEXT NOT NULL DEFAULT '',
    idempotency_key  TEXT NOT NULL,
    cancel_requested BOOLEAN NOT NULL DEFAULT false,
    error_code       TEXT NOT NULL DEFAULT '',
    error_message    TEXT NOT NULL DEFAULT '',
    snapshot_id      UUID,
    graph_state      TEXT NOT NULL DEFAULT 'PENDING' CHECK (graph_state IN ('PENDING', 'READY', 'ERROR')),
    counts           JSONB NOT NULL DEFAULT '{}',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ,
    UNIQUE (workspace_id, idempotency_key)
);
CREATE INDEX scans_ws_created ON scans (workspace_id, created_at DESC, id);

CREATE TABLE coverage (
    scan_id    UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    collector  TEXT NOT NULL,
    region     TEXT NOT NULL,
    status     TEXT NOT NULL,
    pages      INT NOT NULL DEFAULT 0,
    count      INT NOT NULL DEFAULT 0,
    error_code TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT '',
    required   BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (scan_id, collector, region)
);

CREATE TABLE snapshots (
    id             UUID PRIMARY KEY,
    workspace_id   UUID NOT NULL REFERENCES workspaces(id),
    scan_id        UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source_id      UUID NOT NULL REFERENCES sources(id),
    attempt        INT NOT NULL,
    fencing_token  BIGINT NOT NULL,
    state          TEXT NOT NULL CHECK (state IN ('STAGING', 'PUBLISHED')),
    complete       BOOLEAN NOT NULL,
    provider       TEXT NOT NULL,
    scope          TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    score_version  TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at   TIMESTAMPTZ
);
CREATE INDEX snapshots_source ON snapshots (source_id, state, published_at DESC);

CREATE TABLE resources (
    snapshot_id     UUID NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    resource_key    TEXT NOT NULL,
    type            TEXT NOT NULL,
    region          TEXT NOT NULL,
    name            TEXT NOT NULL,
    provider        TEXT NOT NULL,
    safe_attributes JSONB NOT NULL,
    field_states    JSONB NOT NULL,
    tags            JSONB NOT NULL,
    derived_fields  JSONB NOT NULL,
    provenance      JSONB NOT NULL,
    terraform       JSONB,
    observed_at     TIMESTAMPTZ NOT NULL,
    hash            TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, resource_key)
);
CREATE INDEX resources_type ON resources (snapshot_id, type, region);

CREATE TABLE relations (
    snapshot_id  UUID NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    from_key     TEXT NOT NULL,
    to_key       TEXT NOT NULL,
    kind         TEXT NOT NULL,
    state        TEXT NOT NULL CHECK (state IN ('OBSERVED', 'INFERRED', 'UNKNOWN')),
    evidence_ref TEXT NOT NULL,
    observed_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (snapshot_id, from_key, to_key, kind)
);

CREATE TABLE graph_nodes (
    snapshot_id    UUID NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    key            TEXT NOT NULL,
    kind           TEXT NOT NULL,
    type           TEXT NOT NULL,
    name           TEXT NOT NULL,
    classification TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (snapshot_id, key)
);

CREATE TABLE policy_catalog (
    policy_id        TEXT NOT NULL,
    version          INT NOT NULL,
    severity         TEXT NOT NULL,
    title            TEXT NOT NULL,
    level            TEXT NOT NULL,
    applicable_types TEXT[] NOT NULL,
    checksum         TEXT NOT NULL,
    PRIMARY KEY (policy_id, version, checksum)
);

CREATE TABLE evaluations (
    snapshot_id    UUID NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    resource_key   TEXT NOT NULL,
    policy_id      TEXT NOT NULL,
    policy_version INT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL', 'UNKNOWN', 'NOT_APPLICABLE', 'ERROR')),
    reason_code    TEXT NOT NULL,
    evidence       JSONB NOT NULL DEFAULT '{}',
    fields         JSONB NOT NULL DEFAULT '[]',
    coverage_rule  BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (snapshot_id, resource_key, policy_id)
);
CREATE INDEX evaluations_status ON evaluations (snapshot_id, status);

CREATE TABLE findings (
    id                      UUID PRIMARY KEY,
    snapshot_id             UUID NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    workspace_id            UUID NOT NULL REFERENCES workspaces(id),
    fingerprint             TEXT NOT NULL,
    resource_key            TEXT NOT NULL,
    resource_type           TEXT NOT NULL,
    resource_name           TEXT NOT NULL,
    policy_id               TEXT NOT NULL,
    policy_version          INT NOT NULL,
    title                   TEXT NOT NULL,
    severity                TEXT NOT NULL,
    priority                JSONB NOT NULL,
    priority_max            INT NOT NULL,
    confidence              TEXT NOT NULL,
    lifecycle               TEXT NOT NULL CHECK (lifecycle IN ('NEW', 'PERSISTING', 'RESOLVED', 'NOT_REASSESSED')),
    reason_code             TEXT NOT NULL,
    evidence                JSONB NOT NULL,
    remediation_template_id TEXT NOT NULL DEFAULT '',
    recommendation          TEXT NOT NULL DEFAULT '',
    first_seen              TIMESTAMPTZ NOT NULL,
    last_seen               TIMESTAMPTZ NOT NULL,
    UNIQUE (snapshot_id, fingerprint)
);
CREATE INDEX findings_order ON findings (snapshot_id, priority_max DESC, id);
CREATE INDEX findings_resource ON findings (workspace_id, resource_key);

CREATE TABLE graph_projections (
    snapshot_id    UUID PRIMARY KEY REFERENCES snapshots(id) ON DELETE CASCADE,
    state          TEXT NOT NULL CHECK (state IN ('PENDING', 'READY', 'ERROR')),
    backend        TEXT NOT NULL,
    version        INT NOT NULL DEFAULT 1,
    node_count     INT NOT NULL DEFAULT 0,
    relation_count INT NOT NULL DEFAULT 0,
    paths_truncated BOOLEAN NOT NULL DEFAULT false,
    truncate_reason TEXT NOT NULL DEFAULT '',
    error_code     TEXT NOT NULL DEFAULT '',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE potential_paths (
    snapshot_id    UUID NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    path_id        TEXT NOT NULL,
    node_keys      TEXT[] NOT NULL,
    relation_kinds TEXT[] NOT NULL,
    states         TEXT[] NOT NULL,
    steps          JSONB NOT NULL,
    confidence     TEXT NOT NULL,
    priority       JSONB NOT NULL,
    priority_max   INT NOT NULL,
    destination    TEXT NOT NULL,
    PRIMARY KEY (snapshot_id, path_id)
);

CREATE TABLE choke_points (
    snapshot_id UUID NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
    node_key    TEXT NOT NULL,
    paths_cut   INT NOT NULL,
    path_ids    TEXT[] NOT NULL,
    PRIMARY KEY (snapshot_id, node_key)
);

CREATE TABLE mappings (
    workspace_id UUID NOT NULL REFERENCES workspaces(id),
    tf_address   TEXT NOT NULL,
    live_key     TEXT NOT NULL,
    verified_by  TEXT NOT NULL CHECK (verified_by IN ('identifier', 'operator')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, tf_address, live_key)
);

CREATE TABLE drift_comparisons (
    id                   UUID PRIMARY KEY,
    workspace_id         UUID NOT NULL REFERENCES workspaces(id),
    baseline_snapshot_id UUID NOT NULL REFERENCES snapshots(id),
    observed_snapshot_id UUID NOT NULL REFERENCES snapshots(id),
    confirmation         JSONB,
    operator_mappings    JSONB NOT NULL DEFAULT '[]',
    mode                 TEXT NOT NULL DEFAULT '',
    status               TEXT NOT NULL CHECK (status IN ('QUEUED', 'COMPLETED', 'FAILED')),
    error_code           TEXT NOT NULL DEFAULT '',
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at          TIMESTAMPTZ
);

CREATE TABLE drift_results (
    comparison_id     UUID NOT NULL REFERENCES drift_comparisons(id) ON DELETE CASCADE,
    seq               INT NOT NULL,
    tf_address        TEXT NOT NULL,
    live_key          TEXT NOT NULL,
    resource_type     TEXT NOT NULL,
    field_path        TEXT NOT NULL,
    state             TEXT NOT NULL,
    baseline_value    JSONB,
    observed_value    JSONB,
    security_relevant BOOLEAN NOT NULL,
    verified_by       TEXT NOT NULL,
    replace           BOOLEAN NOT NULL,
    reason            TEXT NOT NULL,
    drift_rule_status TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (comparison_id, seq)
);

CREATE TABLE proposals (
    id                  TEXT PRIMARY KEY,
    workspace_id        UUID NOT NULL REFERENCES workspaces(id),
    finding_id          UUID NOT NULL,
    document            JSONB NOT NULL, -- remediate.Proposal without file contents of untouched files
    state               TEXT NOT NULL,
    patch_hash          TEXT NOT NULL,
    base_sha            TEXT NOT NULL,
    repository          TEXT NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_events (
    id           BIGSERIAL PRIMARY KEY,
    workspace_id UUID NOT NULL REFERENCES workspaces(id),
    actor        TEXT NOT NULL,
    action       TEXT NOT NULL,
    target       TEXT NOT NULL,
    details      JSONB NOT NULL DEFAULT '{}',
    request_id   TEXT NOT NULL DEFAULT '',
    at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX audit_ws_at ON audit_events (workspace_id, at DESC);

CREATE SEQUENCE fencing_seq;

CREATE TABLE jobs (
    id            UUID PRIMARY KEY,
    workspace_id  UUID NOT NULL REFERENCES workspaces(id),
    kind          TEXT NOT NULL CHECK (kind IN ('scan', 'graph', 'drift', 'proposal')),
    ref_id        TEXT NOT NULL,
    source_id     UUID,
    state         TEXT NOT NULL CHECK (state IN ('queued', 'running', 'done', 'failed', 'cancelled')),
    attempt       INT NOT NULL DEFAULT 0,
    max_attempts  INT NOT NULL DEFAULT 3,
    lease_owner   TEXT NOT NULL DEFAULT '',
    lease_until   TIMESTAMPTZ,
    heartbeat_at  TIMESTAMPTZ,
    fencing_token BIGINT NOT NULL DEFAULT 0,
    next_run_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    deadline_s    INT NOT NULL DEFAULT 600,
    last_error    TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX jobs_ready ON jobs (next_run_at) WHERE state IN ('queued', 'running');
-- One live scan per source (SPEC §6).
CREATE UNIQUE INDEX jobs_one_scan_per_source ON jobs (source_id) WHERE kind = 'scan' AND state IN ('queued', 'running');

-- The graph outbox: graph jobs are inserted in the same transaction that publishes a snapshot.
CREATE VIEW graph_outbox AS
    SELECT id, workspace_id, ref_id AS snapshot_id, state, attempt, next_run_at, created_at FROM jobs WHERE kind = 'graph';

-- Published snapshots are immutable. Retention deletes set cspm.retention = 'on'.
-- +goose StatementBegin
CREATE FUNCTION forbid_published_mutation() RETURNS trigger AS $$
DECLARE sid UUID;
BEGIN
    IF current_setting('cspm.retention', true) = 'on' THEN
        RETURN COALESCE(NEW, OLD);
    END IF;
    IF TG_OP = 'DELETE' THEN sid := OLD.snapshot_id; ELSE sid := NEW.snapshot_id; END IF;
    IF EXISTS (SELECT 1 FROM snapshots s WHERE s.id = sid AND s.state = 'PUBLISHED') THEN
        RAISE EXCEPTION 'snapshot % is published and immutable', sid USING ERRCODE = 'check_violation';
    END IF;
    RETURN COALESCE(NEW, OLD);
END
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER resources_immutable BEFORE INSERT OR UPDATE OR DELETE ON resources FOR EACH ROW EXECUTE FUNCTION forbid_published_mutation();
CREATE TRIGGER evaluations_immutable BEFORE INSERT OR UPDATE OR DELETE ON evaluations FOR EACH ROW EXECUTE FUNCTION forbid_published_mutation();
CREATE TRIGGER relations_immutable BEFORE INSERT OR UPDATE OR DELETE ON relations FOR EACH ROW EXECUTE FUNCTION forbid_published_mutation();
CREATE TRIGGER findings_immutable BEFORE INSERT OR UPDATE OR DELETE ON findings FOR EACH ROW EXECUTE FUNCTION forbid_published_mutation();
CREATE TRIGGER graph_nodes_immutable BEFORE INSERT OR UPDATE OR DELETE ON graph_nodes FOR EACH ROW EXECUTE FUNCTION forbid_published_mutation();

-- +goose StatementBegin
CREATE FUNCTION forbid_unpublish() RETURNS trigger AS $$
BEGIN
    IF OLD.state = 'PUBLISHED' AND (NEW.state <> 'PUBLISHED' OR NEW.complete <> OLD.complete) THEN
        RAISE EXCEPTION 'published snapshot % cannot change', OLD.id USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
CREATE TRIGGER snapshots_no_unpublish BEFORE UPDATE ON snapshots FOR EACH ROW EXECUTE FUNCTION forbid_unpublish();

-- +goose Down
DROP VIEW IF EXISTS graph_outbox;
DROP TABLE IF EXISTS jobs, audit_events, proposals, drift_results, drift_comparisons, mappings, choke_points,
    potential_paths, graph_projections, findings, evaluations, policy_catalog, graph_nodes, relations, resources,
    snapshots, coverage, scans, imports, sources, api_tokens, workspaces CASCADE;
DROP SEQUENCE IF EXISTS fencing_seq;
DROP FUNCTION IF EXISTS forbid_published_mutation();
DROP FUNCTION IF EXISTS forbid_unpublish();
