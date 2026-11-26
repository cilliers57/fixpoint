-- Deploy monitoring + rollback (SaaS extension, phase 3): after a remediation
-- PR merges and deploys, watch it for a bounded window and roll back
-- automatically on a bad signal. No existing ARTEX precedent for any of this
-- (confirmed in docs/saas-plan/EXTENSION_POINTS.md) -- it is designed fresh
-- here, deliberately pluggable (provider/executor interfaces in Go, not
-- vendor-specific columns) since the monitoring backend (Datadog, AWS
-- CloudWatch, a generic webhook) and the deploy mechanism are both the
-- operator's choice, not ARTEX's.
CREATE TABLE IF NOT EXISTS dm_deployments (
    id                 BIGSERIAL PRIMARY KEY,
    pr_tracking_id     BIGINT REFERENCES pr_tracking(id) ON DELETE SET NULL,
    repo_url           TEXT NOT NULL,
    commit_sha         TEXT NOT NULL,
    environment        TEXT NOT NULL DEFAULT 'staging',
    status             TEXT NOT NULL DEFAULT 'monitoring'
                           CHECK (status IN ('monitoring', 'healthy', 'rolled_back', 'failed')),
    monitor_until      TIMESTAMPTZ NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_dm_deployments_status ON dm_deployments(status);
DROP TRIGGER IF EXISTS trg_dm_deployments_upd ON dm_deployments;
CREATE TRIGGER trg_dm_deployments_upd BEFORE UPDATE ON dm_deployments
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Append-only: every sample taken during a deployment's monitoring window,
-- whichever provider produced it (mock/datadog/aws_cloudwatch/...).
CREATE TABLE IF NOT EXISTS dm_health_checks (
    id             BIGSERIAL PRIMARY KEY,
    deployment_id  BIGINT NOT NULL REFERENCES dm_deployments(id) ON DELETE CASCADE,
    provider       TEXT NOT NULL,
    metric         TEXT NOT NULL,
    value          DOUBLE PRECISION,
    outcome        TEXT NOT NULL CHECK (outcome IN ('healthy', 'degraded', 'critical')),
    detail         TEXT NOT NULL DEFAULT '',
    checked_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_dm_health_checks_deployment ON dm_health_checks(deployment_id, checked_at);

-- Append-only: one row per rollback attempt (there should only ever be one
-- per deployment in practice, but this is a log, not a singleton).
CREATE TABLE IF NOT EXISTS dm_rollback_events (
    id               BIGSERIAL PRIMARY KEY,
    deployment_id    BIGINT NOT NULL REFERENCES dm_deployments(id) ON DELETE CASCADE,
    reason           TEXT NOT NULL,
    reverted_commit  TEXT NOT NULL DEFAULT '',
    revert_pr_url    TEXT NOT NULL DEFAULT '',
    outcome          TEXT NOT NULL DEFAULT 'pending' CHECK (outcome IN ('pending', 'succeeded', 'failed')),
    error            TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_dm_rollback_events_deployment ON dm_rollback_events(deployment_id, created_at);
