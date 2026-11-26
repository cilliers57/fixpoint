package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	RemediationPending   = "pending"
	RemediationRunning   = "running"
	RemediationCompleted = "completed"
	RemediationFailed    = "failed"
	RemediationStopped   = "stopped"
)

// RemediationRun is one attempt at an AI agent fixing a ticket: checkout,
// agent-driven edit, commit, push, PR. A ticket can be retried, so this is a
// history, not a singleton — see pr_tracking.go for the PR each run opened.
type RemediationRun struct {
	ID         int64      `json:"id"`
	TicketID   int64      `json:"ticket_id"`
	Status     string     `json:"status"`
	RepoURL    string     `json:"repo_url"`
	BaseBranch string     `json:"base_branch"`
	BranchName string     `json:"branch_name"`
	Summary    string     `json:"summary"`
	Error      string     `json:"error"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
}

const remediationRunCols = `id, ticket_id, status, repo_url, base_branch, branch_name, summary, error, created_at, started_at, finished_at`

func scanRemediationRun(row interface{ Scan(...any) error }) (*RemediationRun, error) {
	r := &RemediationRun{}
	err := row.Scan(&r.ID, &r.TicketID, &r.Status, &r.RepoURL, &r.BaseBranch, &r.BranchName,
		&r.Summary, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// CreateRemediationRun is idempotent while a run is already active for this
// ticket: the partial unique index in 0016_remediation_runs.sql (status IN
// pending/running) rejects a second concurrent attempt at the database level,
// and this call falls back to returning that existing run instead of erroring
// — the same "ON CONFLICT DO NOTHING, then fetch" shape as
// CreateTicketForFinding. The bool reports whether this call created the row.
func (d *DB) CreateRemediationRun(ctx context.Context, ticketID int64, repoURL, baseBranch string) (*RemediationRun, bool, error) {
	if baseBranch == "" {
		baseBranch = "main"
	}
	r, err := scanRemediationRun(d.QueryRowContext(ctx, `INSERT INTO remediation_runs (ticket_id, repo_url, base_branch)
		VALUES ($1, $2, $3)
		ON CONFLICT (ticket_id) WHERE status IN ('pending','running') DO NOTHING
		RETURNING `+remediationRunCols, ticketID, repoURL, baseBranch))
	if err != nil {
		return nil, false, err
	}
	if r != nil {
		return r, true, nil
	}
	r, err = d.ActiveRemediationRunForTicket(ctx, ticketID)
	return r, false, err
}

func (d *DB) ActiveRemediationRunForTicket(ctx context.Context, ticketID int64) (*RemediationRun, error) {
	return scanRemediationRun(d.QueryRowContext(ctx, `SELECT `+remediationRunCols+` FROM remediation_runs
		WHERE ticket_id=$1 AND status IN ('pending','running') ORDER BY id DESC LIMIT 1`, ticketID))
}

func (d *DB) GetRemediationRun(ctx context.Context, id int64) (*RemediationRun, error) {
	return scanRemediationRun(d.QueryRowContext(ctx, `SELECT `+remediationRunCols+` FROM remediation_runs WHERE id=$1`, id))
}

func (d *DB) ListRemediationRunsForTicket(ctx context.Context, ticketID int64) ([]*RemediationRun, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+remediationRunCols+` FROM remediation_runs WHERE ticket_id=$1 ORDER BY id DESC`, ticketID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RemediationRun{}
	for rows.Next() {
		r, err := scanRemediationRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) StartRemediationRun(ctx context.Context, id int64, branchName string) error {
	_, err := d.ExecContext(ctx, `UPDATE remediation_runs SET status='running', branch_name=$2, started_at=now()
		WHERE id=$1 AND status='pending'`, id, branchName)
	return err
}

func (d *DB) FinishRemediationRun(ctx context.Context, id int64, status, summary, errMsg string) error {
	if status != RemediationCompleted && status != RemediationFailed && status != RemediationStopped {
		return errors.New("invalid terminal remediation status")
	}
	_, err := d.ExecContext(ctx, `UPDATE remediation_runs SET status=$2, summary=$3, error=$4, finished_at=now()
		WHERE id=$1 AND status IN ('pending','running')`, id, status, summary, errMsg)
	return err
}

// RecoverRemediationRuns mirrors db.RecoverFindingRetests: on server restart,
// any run left pending/running was driving a checkout/agent/push in a process
// that no longer exists, and must be sealed, or it would hold that ticket's
// one-active-run slot forever.
func (d *DB) RecoverRemediationRuns(ctx context.Context) error {
	_, err := d.ExecContext(ctx, `UPDATE remediation_runs SET status='stopped',
		error='Server restarted; the remediation run was interrupted, please retry', finished_at=now()
		WHERE status IN ('pending','running')`)
	return err
}
