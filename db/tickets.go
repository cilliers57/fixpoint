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

// Ticket status values. Enforced by a CHECK constraint in
// db/migrations/0015_tickets.sql (unlike findings.status, which has none —
// tickets is a brand-new table with no pre-existing rows to risk breaking,
// so the stricter DB-level check is safe here).
const (
	TicketOpen       = "open"
	TicketInProgress = "in_progress"
	TicketInReview   = "in_review"
	TicketResolved   = "resolved"
	TicketWontFix    = "wont_fix"
	TicketDuplicate  = "duplicate"
)

func validTicketStatus(s string) bool {
	switch s {
	case TicketOpen, TicketInProgress, TicketInReview, TicketResolved, TicketWontFix, TicketDuplicate:
		return true
	}
	return false
}

func validTicketSeverity(s string) bool {
	switch s {
	case "critical", "high", "medium", "low", "info":
		return true
	}
	return false
}

var ErrTicketNotFound = errors.New("ticket not found")
var ErrTicketInvalidStatus = errors.New("invalid ticket status")
var ErrTicketInvalidSeverity = errors.New("invalid ticket severity")

// Ticket is one auditable unit of remediation work, regardless of whether it
// originated from FIXPOINT's own pentest findings, an external scanner's
// standalone results (source_type='external_scanner', db/external_findings.go),
// or (in a later phase) the codereview/ package's code-level findings.
// FindingID is nil for both of those other source types.
type Ticket struct {
	ID                int64           `json:"id"`
	SourceType        string          `json:"source_type"`
	FindingID         *int64          `json:"finding_id"`
	ExternalFindingID *int64          `json:"external_finding_id"`
	Title             string          `json:"title"`
	Severity          string          `json:"severity"`
	Status            string          `json:"status"`
	Assignee          string          `json:"assignee"`
	EvidenceVersion   int             `json:"evidence_version"`
	ReportVersion     int             `json:"report_version"`
	Notes             string          `json:"notes"`
	VulnClass         string          `json:"vuln_class"`
	Metadata          json.RawMessage `json:"metadata"`
	CreatedAt         time.Time       `json:"created_at"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

const ticketCols = `id, source_type, finding_id, external_finding_id, title, severity, status, assignee, evidence_version, report_version, notes, vuln_class, metadata, created_at, updated_at`

func scanTicket(row interface{ Scan(...any) error }) (*Ticket, error) {
	t := &Ticket{}
	err := row.Scan(&t.ID, &t.SourceType, &t.FindingID, &t.ExternalFindingID, &t.Title, &t.Severity, &t.Status, &t.Assignee,
		&t.EvidenceVersion, &t.ReportVersion, &t.Notes, &t.VulnClass, &t.Metadata, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return t, err
}

// TicketEvent is one append-only row in a ticket's audit trail (status
// change, assignment, or a free-form note) — never updated or deleted, so a
// ticket's full history can always be reconstructed. Mirrors the
// coverage_ledger / coverage_ledger_history current+history shape in
// db/coverage_ledger.go.
type TicketEvent struct {
	ID         int64           `json:"id"`
	TicketID   int64           `json:"ticket_id"`
	EventType  string          `json:"event_type"`
	Actor      string          `json:"actor"`
	FromStatus *string         `json:"from_status"`
	ToStatus   *string         `json:"to_status"`
	Detail     string          `json:"detail"`
	Metadata   json.RawMessage `json:"metadata,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}

const ticketEventCols = `id, ticket_id, event_type, actor, from_status, to_status, detail, metadata, created_at`

func scanTicketEvent(row interface{ Scan(...any) error }) (*TicketEvent, error) {
	e := &TicketEvent{}
	err := row.Scan(&e.ID, &e.TicketID, &e.EventType, &e.Actor, &e.FromStatus, &e.ToStatus, &e.Detail, &e.Metadata, &e.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return e, err
}

// CreateTicketForFinding is idempotent by finding ID: a re-run of the
// finding->ticket sync job (one pass per completed scan) never creates a
// duplicate ticket for the same finding. The bool return reports whether
// this call created the row (false means it already existed and was
// fetched instead).
func (d *DB) CreateTicketForFinding(ctx context.Context, findingID int64, title, severity string) (*Ticket, bool, error) {
	if !validTicketSeverity(severity) {
		return nil, false, fmt.Errorf("%w: %q", ErrTicketInvalidSeverity, severity)
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = "Untitled finding"
	}
	t, err := scanTicket(d.QueryRowContext(ctx, `INSERT INTO tickets (source_type, finding_id, title, severity)
		VALUES ('pentest_finding', $1, $2, $3)
		ON CONFLICT (finding_id) WHERE finding_id IS NOT NULL DO NOTHING
		RETURNING `+ticketCols, findingID, title, severity))
	if err != nil {
		return nil, false, err
	}
	if t != nil {
		return t, true, nil
	}
	t, err = d.GetTicketByFindingID(ctx, findingID)
	return t, false, err
}

func (d *DB) GetTicket(ctx context.Context, id int64) (*Ticket, error) {
	return scanTicket(d.QueryRowContext(ctx, `SELECT `+ticketCols+` FROM tickets WHERE id=$1`, id))
}

func (d *DB) GetTicketByFindingID(ctx context.Context, findingID int64) (*Ticket, error) {
	return scanTicket(d.QueryRowContext(ctx, `SELECT `+ticketCols+` FROM tickets WHERE finding_id=$1`, findingID))
}

// CreateTicketForExternalFinding is CreateTicketForFinding's counterpart for
// source_type='external_scanner' (db/external_findings.go): same
// idempotent-by-finding-ID shape, against external_finding_id instead of
// finding_id. notes is typically db.ExternalFindingNotes's output — the
// scanner's summary/evidence, since nothing else surfaces that detail.
// vulnClass/metadata carry the same-named external_findings columns through
// verbatim, so the structured per-scanner detail (CVE id, package/fixed
// version, file/line, ...) that used to dead-end in that table is reachable
// from the ticket itself; metadata of "" or nil is stored as "{}", mirroring
// db.RecordExternalFinding's own defaulting.
func (d *DB) CreateTicketForExternalFinding(ctx context.Context, externalFindingID int64, title, severity, notes, vulnClass string, metadata json.RawMessage) (*Ticket, bool, error) {
	if !validTicketSeverity(severity) {
		return nil, false, fmt.Errorf("%w: %q", ErrTicketInvalidSeverity, severity)
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = "Untitled finding"
	}
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	t, err := scanTicket(d.QueryRowContext(ctx, `INSERT INTO tickets (source_type, external_finding_id, title, severity, notes, vuln_class, metadata)
		VALUES ('external_scanner', $1, $2, $3, $4, $5, $6)
		ON CONFLICT (external_finding_id) WHERE external_finding_id IS NOT NULL DO NOTHING
		RETURNING `+ticketCols, externalFindingID, title, severity, notes, vulnClass, metadata))
	if err != nil {
		return nil, false, err
	}
	if t != nil {
		return t, true, nil
	}
	t, err = d.GetTicketByExternalFindingID(ctx, externalFindingID)
	return t, false, err
}

func (d *DB) GetTicketByExternalFindingID(ctx context.Context, externalFindingID int64) (*Ticket, error) {
	return scanTicket(d.QueryRowContext(ctx, `SELECT `+ticketCols+` FROM tickets WHERE external_finding_id=$1`, externalFindingID))
}

// TicketFilter narrows ListTickets; a zero-value field is not filtered on.
type TicketFilter struct {
	Status   string
	Severity string
	Assignee string
}

func (d *DB) ListTickets(ctx context.Context, f TicketFilter) ([]*Ticket, error) {
	q := `SELECT ` + ticketCols + ` FROM tickets WHERE 1=1`
	var args []any
	if f.Status != "" {
		args = append(args, f.Status)
		q += fmt.Sprintf(" AND status=$%d", len(args))
	}
	if f.Severity != "" {
		args = append(args, f.Severity)
		q += fmt.Sprintf(" AND severity=$%d", len(args))
	}
	if f.Assignee != "" {
		args = append(args, f.Assignee)
		q += fmt.Sprintf(" AND assignee=$%d", len(args))
	}
	q += " ORDER BY id DESC"
	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Ticket{}
	for rows.Next() {
		t, err := scanTicket(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// UpdateTicketStatus locks the row, applies the new status, and writes the
// transition to ticket_events in the same transaction — the status and its
// audit row are never allowed to diverge.
func (d *DB) UpdateTicketStatus(ctx context.Context, id int64, newStatus, actor, detail string) (*Ticket, error) {
	if !validTicketStatus(newStatus) {
		return nil, fmt.Errorf("%w: %q", ErrTicketInvalidStatus, newStatus)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var oldStatus string
	err = tx.QueryRowContext(ctx, `SELECT status FROM tickets WHERE id=$1 FOR UPDATE`, id).Scan(&oldStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTicketNotFound
	}
	if err != nil {
		return nil, err
	}
	t, err := scanTicket(tx.QueryRowContext(ctx, `UPDATE tickets SET status=$2 WHERE id=$1 RETURNING `+ticketCols, id, newStatus))
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ticket_events (ticket_id, event_type, actor, from_status, to_status, detail)
		VALUES ($1, 'status_change', $2, $3, $4, $5)`, id, actor, oldStatus, newStatus, detail); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return t, nil
}

// AssignTicket is the same lock-update-audit shape as UpdateTicketStatus,
// for the other mutable field operators change directly.
func (d *DB) AssignTicket(ctx context.Context, id int64, assignee, actor string) (*Ticket, error) {
	assignee = strings.TrimSpace(assignee)
	if assignee == "" {
		assignee = "unassigned"
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	var oldAssignee string
	err = tx.QueryRowContext(ctx, `SELECT assignee FROM tickets WHERE id=$1 FOR UPDATE`, id).Scan(&oldAssignee)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTicketNotFound
	}
	if err != nil {
		return nil, err
	}
	t, err := scanTicket(tx.QueryRowContext(ctx, `UPDATE tickets SET assignee=$2 WHERE id=$1 RETURNING `+ticketCols, id, assignee))
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ticket_events (ticket_id, event_type, actor, detail)
		VALUES ($1, 'assignment', $2, $3)`, id, actor, fmt.Sprintf("%s -> %s", oldAssignee, assignee)); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return t, nil
}

// FindingForTicketSync is the minimal finding projection server.TicketSync
// needs to create a ticket. Title uses the same name/vulnclass fallback as
// CreateFindingRetest's conversation title. Severity falls back to "medium"
// for a finding whose severity hasn't been classified yet (findings.severity
// defaults to ” and is validated by a server-side whitelist, not a CHECK —
// see the comment on findings.severity in db/schema.sql) so an unclassified
// finding still gets a visible ticket instead of failing validation forever.
type FindingForTicketSync struct {
	ID       int64
	Title    string
	Severity string
}

// ListFindingsMissingTickets returns every finding with no ticket yet, for
// server.TicketSync's poller to turn into one via CreateTicketForFinding.
func (d *DB) ListFindingsMissingTickets(ctx context.Context) ([]FindingForTicketSync, error) {
	rows, err := d.QueryContext(ctx, `SELECT f.id,
		COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
		COALESCE(NULLIF(f.severity,''), 'medium')
		FROM findings f
		WHERE NOT EXISTS (SELECT 1 FROM tickets t WHERE t.finding_id = f.id)
		ORDER BY f.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingForTicketSync{}
	for rows.Next() {
		var f FindingForTicketSync
		if err := rows.Scan(&f.ID, &f.Title, &f.Severity); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (d *DB) ListTicketEvents(ctx context.Context, ticketID int64) ([]*TicketEvent, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+ticketEventCols+` FROM ticket_events WHERE ticket_id=$1 ORDER BY id ASC`, ticketID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TicketEvent{}
	for rows.Next() {
		e, err := scanTicketEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
