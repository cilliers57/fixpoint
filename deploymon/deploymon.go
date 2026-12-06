// Package deploymon watches a deployment for a bounded window after merge
// and decides whether it's healthy or needs a rollback. There is no existing
// FIXPOINT precedent for any of this (confirmed in
// docs/saas-plan/EXTENSION_POINTS.md), so both the monitoring backend and the
// rollback mechanism are pluggable interfaces here, not tied to one vendor:
// a real MonitoringProvider (Datadog, AWS CloudWatch, a generic webhook)
// plugs in without touching the decision logic in this package, and a real
// RollbackExecutor (infra-specific, e.g. rolling back an ECS service) plugs
// in alongside the git-revert one every environment has by construction.
//
// This package is pure policy: interfaces, the health-outcome decision rule,
// and a Mock provider for testing/demos with no external account. The
// concrete git-revert executor (which shells out to git/gh) lives in
// server/rollback.go, next to the Server it needs for LLM-free, purely
// mechanical git operations — see agent/fixer.go + server/fixer.go for the
// same split applied to the remediation agent.
package deploymon

import "context"

const (
	OutcomeHealthy  = "healthy"
	OutcomeDegraded = "degraded"
	OutcomeCritical = "critical"
)

// Target is the deployment a MonitoringProvider checks or a RollbackExecutor
// reverts. Branch is the base branch CommitSHA actually lives on — a plain
// git clone checks out a repo's default branch, which isn't necessarily
// that one, so a RollbackExecutor needs it to clone/checkout the right
// starting point before attempting a revert.
type Target struct {
	RepoURL     string
	CommitSHA   string
	Branch      string
	Environment string
}

// HealthSample is one data point a MonitoringProvider reports: a named
// metric, its value if numeric, and this provider's own judgment of whether
// that value is healthy, degraded, or critical (one of the Outcome* consts).
type HealthSample struct {
	Metric  string
	Value   *float64
	Outcome string
	Detail  string
}

// MonitoringProvider samples a deployment's health. A real implementation
// queries that backend's own API/metrics for the deployed environment.
type MonitoringProvider interface {
	Name() string
	CheckHealth(ctx context.Context, target Target) ([]HealthSample, error)
}

// Decide folds one round of samples into a single verdict: critical if ANY
// sample is critical, degraded if any is degraded (and none critical),
// healthy only if every sample is. A monitoring pass is a search for the
// worst signal, not an average — one bad metric is enough to flag a
// deployment. An empty sample set is healthy: nothing was observed to be
// wrong, which is the same convention FIXPOINT's own findings use (absence of
// a finding is not itself evidence of vulnerability).
func Decide(samples []HealthSample) string {
	outcome := OutcomeHealthy
	for _, s := range samples {
		if s.Outcome == OutcomeCritical {
			return OutcomeCritical
		}
		if s.Outcome == OutcomeDegraded {
			outcome = OutcomeDegraded
		}
	}
	return outcome
}

// RollbackResult is what a RollbackExecutor produced.
type RollbackResult struct {
	RevertedCommit string
	RevertPRURL    string
}

// RollbackExecutor performs the actual rollback for a deployment. The only
// universally-meaningful action possible without knowing the operator's
// specific deploy mechanism (Kubernetes, ECS, bare metal, a PaaS, ...) is a
// git-level revert: whatever CD system watches the repo redeploys from the
// reverted state on its own. server.GitRevertExecutor is that
// implementation; an infra-specific executor (e.g. rolling back an ECS
// service to its previous task definition) is a second implementation of
// this same interface, chosen per environment by whoever wires the poller.
type RollbackExecutor interface {
	Rollback(ctx context.Context, target Target, reason string) (RollbackResult, error)
}
