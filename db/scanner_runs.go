package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	ScannerPending   = "pending"
	ScannerRunning   = "running"
	ScannerCompleted = "completed"
	ScannerFailed    = "failed"
)

const (
	ScannerTrivy        = "trivy"
	ScannerGrype        = "grype"
	ScannerTruffleHog   = "trufflehog"
	ScannerCheckov      = "checkov"
	ScannerDockle       = "dockle"
	ScannerNuclei       = "nuclei"
	ScannerSqlmap       = "sqlmap"
	ScannerTestssl      = "testssl"
	ScannerSchemathesis = "schemathesis"
)

// ValidScannerTool reports whether tool is one of the nine external scanners
// wired up in server/scanners.go — the same set scanner_runs.tool's CHECK
// constraint (migration 0020) enforces at the database level.
func ValidScannerTool(tool string) bool {
	switch tool {
	case ScannerTrivy, ScannerGrype, ScannerTruffleHog, ScannerCheckov, ScannerDockle,
		ScannerNuclei, ScannerSqlmap, ScannerTestssl, ScannerSchemathesis:
		return true
	}
	return false
}

var ErrScannerInvalidTool = errors.New("invalid scanner tool")

// ScannerRun is one invocation of an external scanner (ticket 0001-0009's
// trivy/grype/trufflehog/checkov/dockle/nuclei/sqlmap/testssl/schemathesis
// packages). Only the input fields relevant to Tool are populated; the rest
// stay "". Findings this run records land in external_findings
// (db/external_findings.go) and ride the existing TicketSync poller into
// tickets — ScannerRun only tracks the run itself (status, count, error),
// same division of concerns as RemediationRun vs. the ticket it fixes.
type ScannerRun struct {
	ID            int64      `json:"id"`
	Tool          string     `json:"tool"`
	Status        string     `json:"status"`
	RepoURL       string     `json:"repo_url"`
	Branch        string     `json:"branch"`
	TargetURL     string     `json:"target_url"`
	Image         string     `json:"image"`
	SchemaURL     string     `json:"schema_url"`
	FindingsCount int        `json:"findings_count"`
	Error         string     `json:"error"`
	CreatedAt     time.Time  `json:"created_at"`
	StartedAt     *time.Time `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at"`
}

const scannerRunCols = `id, tool, status, repo_url, branch, target_url, image, schema_url, findings_count, error, created_at, started_at, finished_at`

func scanScannerRun(row interface{ Scan(...any) error }) (*ScannerRun, error) {
	r := &ScannerRun{}
	err := row.Scan(&r.ID, &r.Tool, &r.Status, &r.RepoURL, &r.Branch, &r.TargetURL, &r.Image, &r.SchemaURL,
		&r.FindingsCount, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// ScannerRunInput is what the HTTP layer (server/scanners.go) collects from
// the request body before creating a run; which fields matter depends on
// Tool (e.g. RepoURL/Branch for trivy, TargetURL for nuclei).
type ScannerRunInput struct {
	Tool      string
	RepoURL   string
	Branch    string
	TargetURL string
	Image     string
	SchemaURL string
}

func (d *DB) CreateScannerRun(ctx context.Context, in ScannerRunInput) (*ScannerRun, error) {
	if !ValidScannerTool(in.Tool) {
		return nil, errors.New(ErrScannerInvalidTool.Error() + ": " + in.Tool)
	}
	return scanScannerRun(d.QueryRowContext(ctx, `INSERT INTO scanner_runs (tool, repo_url, branch, target_url, image, schema_url)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING `+scannerRunCols,
		in.Tool, in.RepoURL, in.Branch, in.TargetURL, in.Image, in.SchemaURL))
}

func (d *DB) GetScannerRun(ctx context.Context, id int64) (*ScannerRun, error) {
	return scanScannerRun(d.QueryRowContext(ctx, `SELECT `+scannerRunCols+` FROM scanner_runs WHERE id=$1`, id))
}

// ListScannerRuns returns the most recent runs, newest first, optionally
// filtered to one tool ("" lists every tool). limit <= 0 defaults to 50.
func (d *DB) ListScannerRuns(ctx context.Context, tool string, limit int) ([]*ScannerRun, error) {
	if limit <= 0 {
		limit = 50
	}
	var rows *sql.Rows
	var err error
	if tool == "" {
		rows, err = d.QueryContext(ctx, `SELECT `+scannerRunCols+` FROM scanner_runs ORDER BY id DESC LIMIT $1`, limit)
	} else {
		rows, err = d.QueryContext(ctx, `SELECT `+scannerRunCols+` FROM scanner_runs WHERE tool=$1 ORDER BY id DESC LIMIT $2`, tool, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ScannerRun{}
	for rows.Next() {
		r, err := scanScannerRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) StartScannerRun(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `UPDATE scanner_runs SET status='running', started_at=now()
		WHERE id=$1 AND status='pending'`, id)
	return err
}

func (d *DB) FinishScannerRun(ctx context.Context, id int64, status string, findingsCount int, errMsg string) error {
	if status != ScannerCompleted && status != ScannerFailed {
		return errors.New("invalid terminal scanner run status")
	}
	_, err := d.ExecContext(ctx, `UPDATE scanner_runs SET status=$2, findings_count=$3, error=$4, finished_at=now()
		WHERE id=$1 AND status IN ('pending','running')`, id, status, findingsCount, errMsg)
	return err
}

// RecoverScannerRuns mirrors RecoverRemediationRuns: on server restart, any
// run left pending/running was driving a clone/subprocess in a process that
// no longer exists.
func (d *DB) RecoverScannerRuns(ctx context.Context) error {
	_, err := d.ExecContext(ctx, `UPDATE scanner_runs SET status='failed',
		error='Server restarted; the scan was interrupted, please retry', finished_at=now()
		WHERE status IN ('pending','running')`)
	return err
}
