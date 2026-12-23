-- +goose Up
-- E1/E2 (ADR-0010): Kubernetes and Azure sources. Kubernetes manifest imports reuse the
-- imports table (format_version 'kubernetes-manifests/1', plan_hash = hash of the manifests).
ALTER TABLE sources DROP CONSTRAINT sources_provider_check;
ALTER TABLE sources ADD CONSTRAINT sources_provider_check CHECK (provider IN ('aws', 'terraform', 'kubernetes', 'azure'));

-- MCP and read tools look a resource up across snapshots to find its own source.
CREATE INDEX resources_key ON resources (resource_key, snapshot_id);

-- +goose Down
DROP INDEX resources_key;
ALTER TABLE sources DROP CONSTRAINT sources_provider_check;
ALTER TABLE sources ADD CONSTRAINT sources_provider_check CHECK (provider IN ('aws', 'terraform'));
