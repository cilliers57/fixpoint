package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

const (
	DeploymentMonitoring = "monitoring"
	DeploymentHealthy    = "healthy"
	DeploymentRolledBack = "rolled_back"
	DeploymentFailed     = "failed"
)

const (
	HealthOutcomeHealthy  = "healthy"
	HealthOutcomeDegraded = "degraded"
	HealthOutcomeCritical = "critical"
)

const (
	RollbackPending   = "pending"
	RollbackSucceeded = "succeeded"
	RollbackFailed    = "failed"
)

var ErrDeploymentNotFound = errors.New("deployment not found")

// Deployment is one merged-PR-to-environment rollout, watched for a bounded
// window (MonitorUntil) before being declared healthy or rolled back. See
// docs/saas-plan/EXTENSION_POINTS.md: there is no existing FIXPOINT precedent
// for any of this, so the schema/Go layer here is deliberately pluggable
// (deploymon.MonitoringProvider / RollbackExecutor) rather than tied to one
// vendor.
type Deployment struct {
	ID           int64     `json:"id"`
	PRTrackingID *int64    `json:"pr_tracking_id"`
	RepoURL      string    `json:"repo_url"`
	CommitSHA    string    `json:"commit_sha"`
	Branch       string    `json:"branch"`
	Environment  string    `json:"environment"`
	Status       string    `json:"status"`
	MonitorUntil time.Time `json:"monitor_until"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

const deploymentCols = `id, pr_tracking_id, repo_url, commit_sha, branch, environment, status, monitor_until, created_at, updated_at`

func scanDeployment(row interface{ Scan(...any) error }) (*Deployment, error) {
	d := &Deployment{}
	err := row.Scan(&d.ID, &d.PRTrackingID, &d.RepoURL, &d.CommitSHA, &d.Branch, &d.Environment, &d.Status, &d.MonitorUntil, &d.CreatedAt, &d.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return d, err
}

// CreateDeployment records one watched rollout. branch is the base branch
// the deployed commit actually lives on (needed to clone/checkout the right
// starting point for a revert — a plain clone checks out the repo's default
// branch, which is not necessarily where commitSHA is); it defaults to
// "main" when empty, matching remediation_runs.base_branch's own default.
func (d *DB) CreateDeployment(ctx context.Context, prTrackingID *int64, repoURL, commitSHA, branch, environment string, monitorFor time.Duration) (*Deployment, error) {
	if branch == "" {
		branch = "main"
	}
	if environment == "" {
		environment = "staging"
	}
	return scanDeployment(d.QueryRowContext(ctx, `INSERT INTO dm_deployments (pr_tracking_id, repo_url, commit_sha, branch, environment, monitor_until)
		VALUES ($1, $2, $3, $4, $5, now() + $6::interval) RETURNING `+deploymentCols,
		prTrackingID, repoURL, commitSHA, branch, environment, monitorFor.String()))
}

func (d *DB) GetDeployment(ctx context.Context, id int64) (*Deployment, error) {
	return scanDeployment(d.QueryRowContext(ctx, `SELECT `+deploymentCols+` FROM dm_deployments WHERE id=$1`, id))
}

// ListActiveDeployments returns every deployment still being watched (status
// still 'monitoring'), for the poller to check on each tick.
func (d *DB) ListActiveDeployments(ctx context.Context) ([]*Deployment, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+deploymentCols+` FROM dm_deployments WHERE status='monitoring' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Deployment{}
	for rows.Next() {
		dep, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, dep)
	}
	return out, rows.Err()
}

// ListAllDeployments returns every deployment, most recent first, for the
// dashboard — unlike ListActiveDeployments (the poller's own worklist,
// status='monitoring' only), this includes healthy/rolled_back/failed ones
// too, since "every watched rollout" is the whole point of the page.
func (d *DB) ListAllDeployments(ctx context.Context) ([]*Deployment, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+deploymentCols+` FROM dm_deployments ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Deployment{}
	for rows.Next() {
		dep, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, dep)
	}
	return out, rows.Err()
}

// SetDeploymentStatus moves a deployment to a terminal state (healthy or
// rolled_back/failed); returns false without error if it was already
// terminal, so a poller racing itself across ticks can't double-process one.
func (d *DB) SetDeploymentStatus(ctx context.Context, id int64, status string) (bool, error) {
	if status != DeploymentHealthy && status != DeploymentRolledBack && status != DeploymentFailed {
		return false, errors.New("invalid deployment status")
	}
	res, err := d.ExecContext(ctx, `UPDATE dm_deployments SET status=$2 WHERE id=$1 AND status='monitoring'`, id, status)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// HealthCheck is one sample recorded against a deployment during its
// monitoring window.
type HealthCheck struct {
	ID           int64     `json:"id"`
	DeploymentID int64     `json:"deployment_id"`
	Provider     string    `json:"provider"`
	Metric       string    `json:"metric"`
	Value        *float64  `json:"value"`
	Outcome      string    `json:"outcome"`
	Detail       string    `json:"detail"`
	CheckedAt    time.Time `json:"checked_at"`
}

const healthCheckCols = `id, deployment_id, provider, metric, value, outcome, detail, checked_at`

func scanHealthCheck(row interface{ Scan(...any) error }) (*HealthCheck, error) {
	h := &HealthCheck{}
	err := row.Scan(&h.ID, &h.DeploymentID, &h.Provider, &h.Metric, &h.Value, &h.Outcome, &h.Detail, &h.CheckedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return h, err
}

func (d *DB) RecordHealthCheck(ctx context.Context, deploymentID int64, provider, metric string, value *float64, outcome, detail string) (*HealthCheck, error) {
	if outcome != HealthOutcomeHealthy && outcome != HealthOutcomeDegraded && outcome != HealthOutcomeCritical {
		return nil, errors.New("invalid health check outcome")
	}
	return scanHealthCheck(d.QueryRowContext(ctx, `INSERT INTO dm_health_checks (deployment_id, provider, metric, value, outcome, detail)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING `+healthCheckCols,
		deploymentID, provider, metric, value, outcome, detail))
}

func (d *DB) ListHealthChecks(ctx context.Context, deploymentID int64) ([]*HealthCheck, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+healthCheckCols+` FROM dm_health_checks WHERE deployment_id=$1 ORDER BY checked_at`, deploymentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*HealthCheck{}
	for rows.Next() {
		h, err := scanHealthCheck(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// RollbackEvent is one rollback attempt against a deployment.
type RollbackEvent struct {
	ID             int64     `json:"id"`
	DeploymentID   int64     `json:"deployment_id"`
	Reason         string    `json:"reason"`
	RevertedCommit string    `json:"reverted_commit"`
	RevertPRURL    string    `json:"revert_pr_url"`
	Outcome        string    `json:"outcome"`
	Error          string    `json:"error"`
	CreatedAt      time.Time `json:"created_at"`
}

const rollbackEventCols = `id, deployment_id, reason, reverted_commit, revert_pr_url, outcome, error, created_at`

func scanRollbackEvent(row interface{ Scan(...any) error }) (*RollbackEvent, error) {
	r := &RollbackEvent{}
	err := row.Scan(&r.ID, &r.DeploymentID, &r.Reason, &r.RevertedCommit, &r.RevertPRURL, &r.Outcome, &r.Error, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

func (d *DB) CreateRollbackEvent(ctx context.Context, deploymentID int64, reason string) (*RollbackEvent, error) {
	return scanRollbackEvent(d.QueryRowContext(ctx, `INSERT INTO dm_rollback_events (deployment_id, reason)
		VALUES ($1, $2) RETURNING `+rollbackEventCols, deploymentID, reason))
}

func (d *DB) FinishRollbackEvent(ctx context.Context, id int64, outcome, revertedCommit, revertPRURL, errMsg string) error {
	if outcome != RollbackSucceeded && outcome != RollbackFailed {
		return errors.New("invalid rollback outcome")
	}
	_, err := d.ExecContext(ctx, `UPDATE dm_rollback_events SET outcome=$2, reverted_commit=$3, revert_pr_url=$4, error=$5
		WHERE id=$1`, id, outcome, revertedCommit, revertPRURL, errMsg)
	return err
}

func (d *DB) ListRollbackEvents(ctx context.Context, deploymentID int64) ([]*RollbackEvent, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+rollbackEventCols+` FROM dm_rollback_events WHERE deployment_id=$1 ORDER BY created_at`, deploymentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*RollbackEvent{}
	for rows.Next() {
		r, err := scanRollbackEvent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
