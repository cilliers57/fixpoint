package deploymon

import (
	"context"
	"testing"
)

func TestDecideWorstSignalWins(t *testing.T) {
	cases := []struct {
		name    string
		samples []HealthSample
		want    string
	}{
		{"empty is healthy", nil, OutcomeHealthy},
		{"all healthy", []HealthSample{{Outcome: OutcomeHealthy}, {Outcome: OutcomeHealthy}}, OutcomeHealthy},
		{"one degraded wins over healthy", []HealthSample{{Outcome: OutcomeHealthy}, {Outcome: OutcomeDegraded}}, OutcomeDegraded},
		{"one critical wins over everything", []HealthSample{{Outcome: OutcomeHealthy}, {Outcome: OutcomeDegraded}, {Outcome: OutcomeCritical}}, OutcomeCritical},
		{"critical first still wins", []HealthSample{{Outcome: OutcomeCritical}, {Outcome: OutcomeHealthy}}, OutcomeCritical},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Decide(c.samples); got != c.want {
				t.Errorf("Decide(%+v) = %q, want %q", c.samples, got, c.want)
			}
		})
	}
}

func TestMockProviderDefaultAndOverride(t *testing.T) {
	m := &MockProvider{Outcomes: map[string]string{"bad-sha": OutcomeCritical}}
	healthy, err := m.CheckHealth(context.Background(), Target{CommitSHA: "good-sha"})
	if err != nil {
		t.Fatal(err)
	}
	if Decide(healthy) != OutcomeHealthy {
		t.Errorf("good-sha decided %q, want healthy (no override, empty Default)", Decide(healthy))
	}

	bad, err := m.CheckHealth(context.Background(), Target{CommitSHA: "bad-sha"})
	if err != nil {
		t.Fatal(err)
	}
	if Decide(bad) != OutcomeCritical {
		t.Errorf("bad-sha decided %q, want critical (overridden)", Decide(bad))
	}

	defaulted := &MockProvider{Default: OutcomeDegraded}
	samples, err := defaulted.CheckHealth(context.Background(), Target{CommitSHA: "anything"})
	if err != nil {
		t.Fatal(err)
	}
	if Decide(samples) != OutcomeDegraded {
		t.Errorf("Default=degraded decided %q, want degraded", Decide(samples))
	}
}

func TestMockProviderName(t *testing.T) {
	if (&MockProvider{}).Name() != "mock" {
		t.Error(`Name() != "mock"`)
	}
}
