package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	PRStatusOpen   = "open"
	PRStatusMerged = "merged"
	PRStatusClosed = "closed"
)

// PRTracking is the pull request a RemediationRun opened. One run opens at
// most one PR (the unique index below), tracked separately from the run so
// "did the fix compile and commit" and "did the PR get merged" can change
// independently without overloading one row's status column.
type PRTracking struct {
	ID               int64     `json:"id"`
	RemediationRunID int64     `json:"remediation_run_id"`
	PRNumber         *int      `json:"pr_number"`
	PRURL            string    `json:"pr_url"`
	Status           string    `json:"status"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

const prTrackingCols = `id, remediation_run_id, pr_number, pr_url, status, created_at, updated_at`

func scanPRTracking(row interface{ Scan(...any) error }) (*PRTracking, error) {
	p := &PRTracking{}
	err := row.Scan(&p.ID, &p.RemediationRunID, &p.PRNumber, &p.PRURL, &p.Status, &p.CreatedAt, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return p, err
}

func (d *DB) CreatePRTracking(ctx context.Context, remediationRunID int64, prNumber int, prURL string) (*PRTracking, error) {
	return scanPRTracking(d.QueryRowContext(ctx, `INSERT INTO pr_tracking (remediation_run_id, pr_number, pr_url)
		VALUES ($1, $2, $3) RETURNING `+prTrackingCols, remediationRunID, prNumber, prURL))
}

func (d *DB) GetPRTrackingForRun(ctx context.Context, remediationRunID int64) (*PRTracking, error) {
	return scanPRTracking(d.QueryRowContext(ctx, `SELECT `+prTrackingCols+` FROM pr_tracking WHERE remediation_run_id=$1`, remediationRunID))
}

// TicketIDForPRTracking resolves the ticket behind a PR's remediation run,
// so a later rollback (deploymon) can reopen that ticket.
func (d *DB) TicketIDForPRTracking(ctx context.Context, prTrackingID int64) (int64, error) {
	var ticketID int64
	err := d.QueryRowContext(ctx, `SELECT rr.ticket_id FROM pr_tracking pt
		JOIN remediation_runs rr ON rr.id = pt.remediation_run_id WHERE pt.id=$1`, prTrackingID).Scan(&ticketID)
	return ticketID, err
}

func (d *DB) SetPRStatus(ctx context.Context, id int64, status string) error {
	if status != PRStatusOpen && status != PRStatusMerged && status != PRStatusClosed {
		return errors.New("invalid PR status")
	}
	_, err := d.ExecContext(ctx, `UPDATE pr_tracking SET status=$2 WHERE id=$1`, id, status)
	return err
}
