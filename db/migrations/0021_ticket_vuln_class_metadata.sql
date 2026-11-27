-- Carries external_findings.vuln_class/metadata (migration 0019) through to
-- the ticket a person actually reads. Until now, server.TicketSync's query
-- (db.ListExternalFindingsMissingTickets) only ever selected
-- title/severity/worker/summary/evidence, so the structured per-scanner
-- detail every worker already writes to external_findings.metadata (CVE id,
-- package/fixed-version, file/line, CVSS, ...) sat in that table forever,
-- unreachable from any ticket, API response, or UI page — tickets read as
-- just a prose blob. Empty for 'pentest_finding' tickets (ARTEX's own
-- findings have no equivalent structured side-channel today).
ALTER TABLE tickets ADD COLUMN IF NOT EXISTS vuln_class TEXT NOT NULL DEFAULT '';
ALTER TABLE tickets ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb;
