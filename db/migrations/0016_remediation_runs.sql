-- Remediation pipeline (SaaS extension, phase 2): given a ticket, an AI agent
-- checks out the target repo, fixes the vulnerability, and a PR gets opened.
-- One remediation_runs row per attempt (a ticket can be retried), one
-- pr_tracking row per PR that attempt opened.
CREATE TABLE IF NOT EXISTS remediation_runs (
    id            BIGSERIAL PRIMARY KEY,
    ticket_id     BIGINT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    status        TEXT NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending', 'running', 'completed', 'failed', 'stopped')),
    repo_url      TEXT NOT NULL,
    base_branch   TEXT NOT NULL DEFAULT 'main',
    branch_name   TEXT NOT NULL DEFAULT '',
    -- The agent's own explanation of what it changed and why, written before
    -- the commit so the PR body and this row always agree on the rationale.
    summary       TEXT NOT NULL DEFAULT '',
    error         TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ
);
-- Same shape as finding_retests: at most one active run per ticket, so a
-- second "remediate this" click while one is already in flight is deduped
-- rather than starting a competing checkout of the same repo/branch.
CREATE UNIQUE INDEX IF NOT EXISTS idx_remediation_runs_active_ticket
    ON remediation_runs(ticket_id) WHERE status IN ('pending', 'running');
CREATE INDEX IF NOT EXISTS idx_remediation_runs_ticket ON remediation_runs(ticket_id, created_at DESC);

CREATE TABLE IF NOT EXISTS pr_tracking (
    id                   BIGSERIAL PRIMARY KEY,
    remediation_run_id   BIGINT NOT NULL REFERENCES remediation_runs(id) ON DELETE CASCADE,
    pr_number            INTEGER,
    pr_url               TEXT NOT NULL DEFAULT '',
    status               TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'merged', 'closed')),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_pr_tracking_run ON pr_tracking(remediation_run_id);
DROP TRIGGER IF EXISTS trg_pr_tracking_upd ON pr_tracking;
CREATE TRIGGER trg_pr_tracking_upd BEFORE UPDATE ON pr_tracking
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
