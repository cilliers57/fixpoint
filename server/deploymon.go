package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/cilliers57/fixpoint/db"
	"github.com/cilliers57/fixpoint/deploymon"
)

const deployMonitorTick = 15 * time.Second

// DeployMonitor polls every active deployment, records a health sample from
// its configured MonitoringProvider, and triggers a rollback the first time
// Decide() returns critical — the safety net that makes auto-merging a
// remediation fix reasonable (see docs/saas-plan/ARCHITECTURE.md §7). Same
// ticker-poller shape as Scheduler/Notifier (server/scheduler.go,
// server/notifier.go), registered once from server.New.
type DeployMonitor struct {
	s        *Server
	pg       *db.DB
	provider deploymon.MonitoringProvider
	rollback deploymon.RollbackExecutor
	tick     time.Duration
}

func newDeployMonitor(s *Server) *DeployMonitor {
	return &DeployMonitor{
		s:        s,
		pg:       s.m.pg,
		provider: &deploymon.MockProvider{}, // swap for a real Datadog/AWS provider once one is configured
		rollback: &GitRevertExecutor{DataDir: s.m.dir},
		tick:     deployMonitorTick,
	}
}

// Run loops until ctx is done, ticking the monitor. Started once from server.New.
func (dm *DeployMonitor) Run(ctx context.Context) {
	if dm.pg == nil {
		return
	}
	ticker := time.NewTicker(dm.tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			dm.step(ctx)
		}
	}
}

func (dm *DeployMonitor) step(ctx context.Context) {
	deployments, err := dm.pg.ListActiveDeployments(ctx)
	if err != nil {
		log.Printf("[deploy-monitor] list active deployments: %v", err)
		return
	}
	for _, d := range deployments {
		if ctx.Err() != nil {
			return
		}
		dm.checkOne(ctx, d)
	}
}

func (dm *DeployMonitor) checkOne(ctx context.Context, d *db.Deployment) {
	target := deploymon.Target{RepoURL: d.RepoURL, CommitSHA: d.CommitSHA, Branch: d.Branch, Environment: d.Environment}
	samples, err := dm.provider.CheckHealth(ctx, target)
	if err != nil {
		log.Printf("[deploy-monitor] deployment %d: check health: %v", d.ID, err)
		return
	}
	for _, s := range samples {
		if _, err := dm.pg.RecordHealthCheck(ctx, d.ID, dm.provider.Name(), s.Metric, s.Value, s.Outcome, s.Detail); err != nil {
			log.Printf("[deploy-monitor] deployment %d: record health check: %v", d.ID, err)
		}
	}
	if deploymon.Decide(samples) == deploymon.OutcomeCritical {
		dm.triggerRollback(ctx, d, samples)
		return
	}
	if time.Now().After(d.MonitorUntil) {
		if ok, err := dm.pg.SetDeploymentStatus(ctx, d.ID, db.DeploymentHealthy); err != nil {
			log.Printf("[deploy-monitor] deployment %d: mark healthy: %v", d.ID, err)
		} else if ok {
			log.Printf("[deploy-monitor] deployment %d: monitoring window elapsed, healthy", d.ID)
		}
	}
}

func (dm *DeployMonitor) ticketForDeployment(ctx context.Context, d *db.Deployment) (int64, bool) {
	if d.PRTrackingID == nil {
		return 0, false
	}
	id, err := dm.pg.TicketIDForPRTracking(ctx, *d.PRTrackingID)
	if err != nil {
		return 0, false
	}
	return id, true
}

func (dm *DeployMonitor) triggerRollback(ctx context.Context, d *db.Deployment, samples []deploymon.HealthSample) {
	// SetDeploymentStatus only succeeds from 'monitoring', so a concurrent
	// tick (or a rollback already in flight) can't double-trigger this.
	ok, err := dm.pg.SetDeploymentStatus(ctx, d.ID, db.DeploymentRolledBack)
	if err != nil {
		log.Printf("[deploy-monitor] deployment %d: mark rolled_back: %v", d.ID, err)
		return
	}
	if !ok {
		return
	}
	reason := "critical health signal"
	for _, s := range samples {
		if s.Outcome == deploymon.OutcomeCritical {
			reason = fmt.Sprintf("%s: %s", s.Metric, s.Detail)
			break
		}
	}
	event, err := dm.pg.CreateRollbackEvent(ctx, d.ID, reason)
	if err != nil {
		log.Printf("[deploy-monitor] deployment %d: create rollback event: %v", d.ID, err)
		return
	}
	target := deploymon.Target{RepoURL: d.RepoURL, CommitSHA: d.CommitSHA, Branch: d.Branch, Environment: d.Environment}
	result, err := dm.rollback.Rollback(ctx, target, reason)
	if err != nil {
		log.Printf("[deploy-monitor] deployment %d: rollback failed: %v", d.ID, err)
		if ferr := dm.pg.FinishRollbackEvent(ctx, event.ID, db.RollbackFailed, "", "", err.Error()); ferr != nil {
			log.Printf("[deploy-monitor] deployment %d: also failed to record rollback failure: %v", d.ID, ferr)
		}
		return
	}
	if err := dm.pg.FinishRollbackEvent(ctx, event.ID, db.RollbackSucceeded, result.RevertedCommit, result.RevertPRURL, ""); err != nil {
		log.Printf("[deploy-monitor] deployment %d: record rollback success: %v", d.ID, err)
	}
	log.Printf("[deploy-monitor] deployment %d: rolled back (%s), revert PR %s", d.ID, reason, result.RevertPRURL)

	// The ticket behind this deployment's PR goes back to in_progress with
	// the rollback noted, so it reappears as unresolved work instead of
	// silently staying "in review" after the fix that was merged got reverted.
	if ticketID, ok2 := dm.ticketForDeployment(ctx, d); ok2 {
		if _, err := dm.pg.UpdateTicketStatus(ctx, ticketID, db.TicketInProgress, "deploymon",
			fmt.Sprintf("Rolled back after a failed deploy: %s. Revert PR: %s", reason, result.RevertPRURL)); err != nil {
			log.Printf("[deploy-monitor] deployment %d: reopen ticket: %v", d.ID, err)
		}
	}
}

// ---------- HTTP surface ----------

const maxDeploymentRequestBytes = 4 << 10
const defaultMonitorWindow = 10 * time.Minute

type startDeploymentRequest struct {
	PRTrackingID   *int64 `json:"pr_tracking_id"`
	RepoURL        string `json:"repo_url"`
	CommitSHA      string `json:"commit_sha"`
	Branch         string `json:"branch"`
	Environment    string `json:"environment"`
	MonitorMinutes int    `json:"monitor_minutes"`
}

// pgStartDeployment records a deployment and begins watching it. There is no
// real CD webhook wired in yet (see docs/saas-plan/ARCHITECTURE.md's open
// decisions): this is the manual trigger an operator (or, later, a CD
// pipeline's own webhook) calls right after deploying. branch is the base
// branch commit_sha actually lives on (defaults to "main") — needed so a
// rollback clones/checks out the right starting point, not just the repo's
// default branch (caught live, see db/migrations/0018_deployment_branch.sql).
// POST /api/deploy {repo_url, commit_sha, branch?, environment?, pr_tracking_id?, monitor_minutes?}
func (s *Server) pgStartDeployment(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDeploymentRequestBytes)
	var request startDeploymentRequest
	if err := decode(w, r, &request); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if request.RepoURL == "" || request.CommitSHA == "" {
		writeErr(w, http.StatusBadRequest, "repo_url and commit_sha are required")
		return
	}
	window := defaultMonitorWindow
	if request.MonitorMinutes > 0 {
		window = time.Duration(request.MonitorMinutes) * time.Minute
	}
	dep, err := pg.CreateDeployment(r.Context(), request.PRTrackingID, request.RepoURL, request.CommitSHA, request.Branch, request.Environment, window)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, deploymentDTO(dep))
}

func (s *Server) pgGetDeployment(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad deployment id")
		return
	}
	dep, err := pg.GetDeployment(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if dep == nil {
		writeErr(w, http.StatusNotFound, db.ErrDeploymentNotFound.Error())
		return
	}
	checks, err := pg.ListHealthChecks(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	rollbacks, err := pg.ListRollbackEvents(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deployment":      deploymentDTO(dep),
		"health_checks":   healthCheckDTOs(checks),
		"rollback_events": rollbackEventDTOs(rollbacks),
	})
}

func (s *Server) pgListDeployments(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	deps, err := pg.ListAllDeployments(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	dtos := make([]DeploymentDTO, len(deps))
	for i, d := range deps {
		dtos[i] = deploymentDTO(d)
	}
	writeJSON(w, http.StatusOK, map[string]any{"deployments": dtos})
}

type DeploymentDTO struct {
	ID           string `json:"id"`
	PRTrackingID string `json:"pr_tracking_id,omitempty"`
	RepoURL      string `json:"repo_url"`
	CommitSHA    string `json:"commit_sha"`
	Branch       string `json:"branch"`
	Environment  string `json:"environment"`
	Status       string `json:"status"`
	MonitorUntil string `json:"monitor_until"`
	CreatedAt    string `json:"created_at"`
}

func deploymentDTO(d *db.Deployment) DeploymentDTO {
	dto := DeploymentDTO{
		ID:           i64s(d.ID),
		RepoURL:      d.RepoURL,
		CommitSHA:    d.CommitSHA,
		Branch:       d.Branch,
		Environment:  d.Environment,
		Status:       d.Status,
		MonitorUntil: rfc3339(d.MonitorUntil),
		CreatedAt:    rfc3339(d.CreatedAt),
	}
	if d.PRTrackingID != nil {
		dto.PRTrackingID = i64s(*d.PRTrackingID)
	}
	return dto
}

type HealthCheckDTO struct {
	ID        string   `json:"id"`
	Provider  string   `json:"provider"`
	Metric    string   `json:"metric"`
	Value     *float64 `json:"value,omitempty"`
	Outcome   string   `json:"outcome"`
	Detail    string   `json:"detail,omitempty"`
	CheckedAt string   `json:"checked_at"`
}

func healthCheckDTOs(hs []*db.HealthCheck) []HealthCheckDTO {
	out := make([]HealthCheckDTO, len(hs))
	for i, h := range hs {
		out[i] = HealthCheckDTO{
			ID: i64s(h.ID), Provider: h.Provider, Metric: h.Metric,
			Value: h.Value, Outcome: h.Outcome, Detail: h.Detail, CheckedAt: rfc3339(h.CheckedAt),
		}
	}
	return out
}

type RollbackEventDTO struct {
	ID             string `json:"id"`
	Reason         string `json:"reason"`
	RevertedCommit string `json:"reverted_commit,omitempty"`
	RevertPRURL    string `json:"revert_pr_url,omitempty"`
	Outcome        string `json:"outcome"`
	Error          string `json:"error,omitempty"`
	CreatedAt      string `json:"created_at"`
}

func rollbackEventDTOs(rs []*db.RollbackEvent) []RollbackEventDTO {
	out := make([]RollbackEventDTO, len(rs))
	for i, r := range rs {
		out[i] = RollbackEventDTO{
			ID: i64s(r.ID), Reason: r.Reason, RevertedCommit: r.RevertedCommit,
			RevertPRURL: r.RevertPRURL, Outcome: r.Outcome, Error: r.Error, CreatedAt: rfc3339(r.CreatedAt),
		}
	}
	return out
}
