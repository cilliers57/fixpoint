package deploymon

import "context"

// MockProvider reports a configured outcome for every check, for local
// testing and demos with no real Datadog/AWS account. Outcomes maps a commit
// SHA to the outcome it should report, so a demo can seed one specific
// deployment to look unhealthy (exercising the rollback path) while every
// other commit reports Default (healthy if Default is empty) — the same
// "most specific match wins, otherwise a safe default" shape used elsewhere
// in FIXPOINT (e.g. repo config overriding org config in the codereview
// blueprint, docs/saas-plan/EXTENSION_POINTS.md §1).
type MockProvider struct {
	Outcomes map[string]string
	Default  string
}

func (m *MockProvider) Name() string { return "mock" }

func (m *MockProvider) CheckHealth(_ context.Context, target Target) ([]HealthSample, error) {
	outcome := m.Default
	if outcome == "" {
		outcome = OutcomeHealthy
	}
	detail := "mock provider: no real monitoring backend configured; reporting the default outcome"
	if o, ok := m.Outcomes[target.CommitSHA]; ok {
		outcome = o
		detail = "mock provider: forced outcome for commit " + target.CommitSHA
	}
	return []HealthSample{{Metric: "mock.status", Outcome: outcome, Detail: detail}}, nil
}
