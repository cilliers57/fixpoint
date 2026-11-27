-- External-scanner run tracking (SaaS extension: makes tickets/0001-0009's
-- scanner packages triggerable and pollable from the UI, not just callable
-- from Go). One row per invocation of trivy/grype/trufflehog/checkov/dockle/
-- nuclei/sqlmap/testssl/schemathesis. Mirrors remediation_runs' shape
-- (migration 0016): status machine, started_at/finished_at, a background
-- goroutine launched from the HTTP handler owns the transition from
-- pending -> running -> completed/failed (server/scanners.go's RunScannerJob,
-- same fire-and-forget pattern as server/fixer.go's RunFixerJob).
--
-- Unlike remediation_runs, there is no "one active run per X" partial unique
-- index: re-scanning the same repo/target with the same tool (e.g. after a
-- fix) is a normal, expected action, not a duplicate to dedupe.
CREATE TABLE IF NOT EXISTS scanner_runs (
    id             BIGSERIAL PRIMARY KEY,
    tool           TEXT NOT NULL CHECK (tool IN (
                       'trivy', 'grype', 'trufflehog', 'checkov', 'dockle',
                       'nuclei', 'sqlmap', 'testssl', 'schemathesis'
                   )),
    status         TEXT NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    -- Only the fields relevant to the chosen tool are populated; the rest
    -- stay '' (see server/scanners.go's per-tool input validation).
    repo_url       TEXT NOT NULL DEFAULT '',
    branch         TEXT NOT NULL DEFAULT '',
    target_url     TEXT NOT NULL DEFAULT '',
    image          TEXT NOT NULL DEFAULT '',
    schema_url     TEXT NOT NULL DEFAULT '',
    findings_count INTEGER NOT NULL DEFAULT 0,
    error          TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at     TIMESTAMPTZ,
    finished_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_scanner_runs_tool_created ON scanner_runs(tool, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scanner_runs_created ON scanner_runs(created_at DESC);
