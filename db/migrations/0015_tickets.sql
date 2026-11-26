-- Ticketing layer (SaaS extension, phase 1): one auditable ticket per
-- vulnerability, regardless of source, with an append-only event trail.
--
-- source_type distinguishes where a ticket came from. Today the only source
-- is 'pentest_finding' (a row in findings); 'code_finding' is reserved for
-- the codereview/ package's cr_findings table, added in a later migration
-- once that table exists — finding_id stays NULL for that source_type.
-- A single nullable FK (rather than two FKs behind a discriminator) keeps
-- this migration self-contained: cr_findings doesn't exist yet to reference.
--
-- assignee is free text, not a user FK: ARTEX has exactly one operator
-- account (server/auth.go) and no multi-user model. Expected values here are
-- 'unassigned', 'operator', or an agent key such as 'remediation' (see
-- agent/toolcatalog.go's builtinToolsByAgent for the agent-key convention) —
-- enforced at the application layer, not the database, since the set of
-- agent keys grows as new agent roles are added.
CREATE TABLE IF NOT EXISTS tickets (
    id               BIGSERIAL PRIMARY KEY,
    source_type      TEXT NOT NULL DEFAULT 'pentest_finding'
                         CHECK (source_type IN ('pentest_finding', 'code_finding')),
    finding_id       BIGINT REFERENCES findings(id) ON DELETE CASCADE,
    title            TEXT NOT NULL,
    severity         TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    status           TEXT NOT NULL DEFAULT 'open'
                         CHECK (status IN ('open', 'in_progress', 'in_review', 'resolved', 'wont_fix', 'duplicate')),
    assignee         TEXT NOT NULL DEFAULT 'unassigned',
    -- Mirrors findings.evidence_version / report_evidence_version (db/finding_traffic.go):
    -- bump evidence_version when the underlying finding/evidence changes, bump
    -- report_version when the ticket's own remediation plan was last written,
    -- so a mismatch flags "the finding changed since this plan was made".
    evidence_version INTEGER NOT NULL DEFAULT 0,
    report_version   INTEGER NOT NULL DEFAULT 0,
    notes            TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT tickets_pentest_requires_finding CHECK (
        source_type <> 'pentest_finding' OR finding_id IS NOT NULL
    )
);
-- At most one ticket per finding: a re-run of the finding->ticket sync is
-- idempotent (ON CONFLICT DO NOTHING against this index) rather than piling
-- up duplicate tickets every time a scan completes.
CREATE UNIQUE INDEX IF NOT EXISTS idx_tickets_finding_id ON tickets(finding_id) WHERE finding_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tickets_status ON tickets(status);
CREATE INDEX IF NOT EXISTS idx_tickets_severity ON tickets(severity);
DROP TRIGGER IF EXISTS trg_tickets_upd ON tickets;
CREATE TRIGGER trg_tickets_upd BEFORE UPDATE ON tickets
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Append-only audit trail (same current+history shape as coverage_ledger /
-- coverage_ledger_history in db/coverage_ledger.go): every status change,
-- assignment, or note is one row here, never updated or deleted, so a
-- ticket's full history can always be reconstructed and audited.
CREATE TABLE IF NOT EXISTS ticket_events (
    id          BIGSERIAL PRIMARY KEY,
    ticket_id   BIGINT NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    event_type  TEXT NOT NULL,
    actor       TEXT NOT NULL,
    from_status TEXT,
    to_status   TEXT,
    detail      TEXT NOT NULL DEFAULT '',
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ticket_events_ticket_id ON ticket_events(ticket_id, created_at);
