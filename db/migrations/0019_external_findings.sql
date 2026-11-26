-- External/non-exploration-graph findings (SaaS extension: OSS-tool
-- integration batch, tickets/0001-0009). A lightweight sibling to
-- findings/exploration_nodes for results from external scanners (Trivy,
-- Grype, Nuclei, sqlmap, ...) that run standalone, outside a live pentest
-- task/exploration graph: unlike db.RecordFindingTx (db/finding_traffic.go),
-- which requires a real exploration_id/task_id and writes into
-- exploration_nodes, these scanners have no live AI-driven exploration
-- behind them, so forcing their results through that model would mean
-- fabricating a synthetic exploration for every scan. Mirrors the
-- 'code_finding' precedent migration 0015 already reserved: a ticket
-- source_type that doesn't require tickets.finding_id.
CREATE TABLE IF NOT EXISTS external_findings (
    id          BIGSERIAL PRIMARY KEY,
    worker      TEXT NOT NULL, -- e.g. 'trivy', 'grype', 'nuclei', 'sqlmap', 'checkov', 'dockle', 'testssl', 'schemathesis', 'trufflehog'
    vuln_class  TEXT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    summary     TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '',
    repo_url    TEXT NOT NULL DEFAULT '',
    commit_sha  TEXT NOT NULL DEFAULT '',
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_external_findings_worker ON external_findings(worker);
CREATE INDEX IF NOT EXISTS idx_external_findings_created_at ON external_findings(created_at);

-- Widen the source_type check (originally unnamed/auto-named by Postgres as
-- <table>_<column>_check on an inline column CHECK -- same situation
-- migration 0014 already handled for llm_profiles.format_check).
ALTER TABLE tickets DROP CONSTRAINT IF EXISTS tickets_source_type_check;
ALTER TABLE tickets ADD CONSTRAINT tickets_source_type_check
    CHECK (source_type IN ('pentest_finding', 'code_finding', 'external_scanner'));

ALTER TABLE tickets ADD COLUMN IF NOT EXISTS external_finding_id BIGINT
    REFERENCES external_findings(id) ON DELETE CASCADE;
CREATE UNIQUE INDEX IF NOT EXISTS idx_tickets_external_finding_id
    ON tickets(external_finding_id) WHERE external_finding_id IS NOT NULL;

-- Same idempotency shape as tickets_pentest_requires_finding (migration 0015):
-- this source_type must carry the finding it's idempotent on.
ALTER TABLE tickets DROP CONSTRAINT IF EXISTS tickets_external_requires_finding;
ALTER TABLE tickets ADD CONSTRAINT tickets_external_requires_finding CHECK (
    source_type <> 'external_scanner' OR external_finding_id IS NOT NULL
);
