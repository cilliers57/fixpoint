package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ExternalFinding is a result from a scanner that runs standalone, outside a
// live pentest task/exploration graph (Trivy, Grype, Nuclei, sqlmap, ...) —
// see db/migrations/0019_external_findings.sql for why this is a separate,
// lighter table rather than routing these through db.RecordFindingTx.
type ExternalFinding struct {
	ID        int64           `json:"id"`
	Worker    string          `json:"worker"`
	VulnClass string          `json:"vuln_class"`
	Title     string          `json:"title"`
	Severity  string          `json:"severity"`
	Summary   string          `json:"summary"`
	Evidence  string          `json:"evidence"`
	RepoURL   string          `json:"repo_url"`
	CommitSHA string          `json:"commit_sha"`
	Metadata  json.RawMessage `json:"metadata,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

const externalFindingCols = `id, worker, vuln_class, title, severity, summary, evidence, repo_url, commit_sha, metadata, created_at`

func scanExternalFinding(row interface{ Scan(...any) error }) (*ExternalFinding, error) {
	f := &ExternalFinding{}
	err := row.Scan(&f.ID, &f.Worker, &f.VulnClass, &f.Title, &f.Severity, &f.Summary, &f.Evidence,
		&f.RepoURL, &f.CommitSHA, &f.Metadata, &f.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return f, err
}

var ErrExternalFindingInvalidSeverity = errors.New("invalid external finding severity")

// RecordExternalFindingInput is the shape every external-scanner worker
// (ticket 0001's Trivy, 0002's Grype, 0003's TruffleHog, ...) reports a
// result in. Unlike db.RecordFindingInput (db/finding_traffic.go), there is
// no TaskID/ExplorationID/IntentID: these scanners have no live AI-driven
// exploration behind them to attach to.
type RecordExternalFindingInput struct {
	Worker, VulnClass, Title, Severity, Summary, Evidence string
	RepoURL, CommitSHA                                    string
	Metadata                                              json.RawMessage // optional; nil = "{}"
}

// RecordExternalFinding is a plain insert, not a transaction: unlike
// RecordFindingTx there's no exploration-graph consistency to maintain, so
// no caller-managed *sql.Tx is needed.
func (d *DB) RecordExternalFinding(ctx context.Context, in RecordExternalFindingInput) (*ExternalFinding, error) {
	if !validTicketSeverity(in.Severity) {
		return nil, fmt.Errorf("%w: %q", ErrExternalFindingInvalidSeverity, in.Severity)
	}
	worker := strings.TrimSpace(in.Worker)
	if worker == "" {
		return nil, errors.New("external finding: worker is required")
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = "Untitled finding"
	}
	meta := in.Metadata
	if len(meta) == 0 {
		meta = json.RawMessage(`{}`)
	}
	return scanExternalFinding(d.QueryRowContext(ctx, `INSERT INTO external_findings
		(worker, vuln_class, title, severity, summary, evidence, repo_url, commit_sha, metadata)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		RETURNING `+externalFindingCols,
		worker, in.VulnClass, title, in.Severity, in.Summary, in.Evidence, in.RepoURL, in.CommitSHA, meta))
}

func (d *DB) GetExternalFinding(ctx context.Context, id int64) (*ExternalFinding, error) {
	return scanExternalFinding(d.QueryRowContext(ctx, `SELECT `+externalFindingCols+` FROM external_findings WHERE id=$1`, id))
}

// ExternalFindingForTicketSync mirrors FindingForTicketSync (db/tickets.go)
// for the external_findings sibling table. Worker/Summary/Evidence ride
// along so server.TicketSync can fold them into the new ticket's notes, and
// VulnClass/Metadata ride along so the ticket gets its own copy of them
// (db.CreateTicketForExternalFinding) — otherwise a scanner's structured
// detail (which CVE, which file, the sqlmap payload that confirmed an
// injection, ...) would exist only in this table, with no ticket-side trace
// of any of it.
type ExternalFindingForTicketSync struct {
	ID        int64
	Title     string
	Severity  string
	Worker    string
	Summary   string
	Evidence  string
	VulnClass string
	Metadata  json.RawMessage
}

// ListExternalFindingsMissingTickets is server.TicketSync's second source
// (alongside ListFindingsMissingTickets), turned into tickets via
// CreateTicketForExternalFinding (db/tickets.go).
func (d *DB) ListExternalFindingsMissingTickets(ctx context.Context) ([]ExternalFindingForTicketSync, error) {
	rows, err := d.QueryContext(ctx, `SELECT f.id, f.title, f.severity, f.worker, f.summary, f.evidence, f.vuln_class, f.metadata
		FROM external_findings f
		WHERE NOT EXISTS (SELECT 1 FROM tickets t WHERE t.external_finding_id = f.id)
		ORDER BY f.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExternalFindingForTicketSync{}
	for rows.Next() {
		var f ExternalFindingForTicketSync
		if err := rows.Scan(&f.ID, &f.Title, &f.Severity, &f.Worker, &f.Summary, &f.Evidence, &f.VulnClass, &f.Metadata); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ExternalFindingNotes formats one external finding's summary/evidence into
// the plain-text ticket.notes a newly created ticket gets — the only place
// this detail becomes visible anywhere in the UI, since nothing exposes
// external_findings rows directly (see db/migrations/0019's doc comment on
// why this table is separate from the AI-pentest finding model findings
// already render against).
func ExternalFindingNotes(f ExternalFindingForTicketSync) string {
	notes := fmt.Sprintf("Found by %s.", f.Worker)
	if f.Summary != "" {
		notes += "\n\n" + f.Summary
	}
	if f.Evidence != "" {
		notes += "\n\nEvidence: " + f.Evidence
	}
	return notes
}
