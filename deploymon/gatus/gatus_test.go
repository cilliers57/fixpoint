package gatus

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/deploymon"
)

// fakeResult/fakeStatusResponse mirror the JSON shape Gatus's own
// config/endpoint.Result and .Status types produce (field names and the
// plain-nanoseconds-int encoding of Duration), built independently here so
// the test fixtures double-check the assumption gatus.go's doc comment
// makes about that wire format.
type fakeResult struct {
	Status   int      `json:"status,omitempty"`
	Duration int64    `json:"duration"`
	Success  bool     `json:"success"`
	Errors   []string `json:"errors,omitempty"`
}

type fakeStatusResponse struct {
	Key     string       `json:"key"`
	Results []fakeResult `json:"results"`
}

func writeStatuses(t *testing.T, w http.ResponseWriter, httpStatus int, results []fakeResult) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	if err := json.NewEncoder(w).Encode(fakeStatusResponse{Key: "test_key", Results: results}); err != nil {
		t.Fatalf("encode fake response: %v", err)
	}
}

func startFakeGatus(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv.URL
}

// ---------- pure outcome-mapping tests (no HTTP at all) ----------

func TestSampleFromResult_FixedInputs(t *testing.T) {
	const budget = 1 * time.Second
	cases := []struct {
		name        string
		result      gatusResult
		wantOutcome string
		wantSubstr  string
	}{
		{
			name:        "success under budget is healthy",
			result:      gatusResult{HTTPStatus: 200, Duration: 150 * time.Millisecond, Success: true},
			wantOutcome: deploymon.OutcomeHealthy,
			wantSubstr:  "HTTP 200",
		},
		{
			name:        "success exactly at budget is healthy, not degraded",
			result:      gatusResult{HTTPStatus: 200, Duration: budget, Success: true},
			wantOutcome: deploymon.OutcomeHealthy,
		},
		{
			name:        "success over budget is degraded",
			result:      gatusResult{HTTPStatus: 200, Duration: 2 * time.Second, Success: true},
			wantOutcome: deploymon.OutcomeDegraded,
			wantSubstr:  "slow",
		},
		{
			name:        "failure under budget is still critical",
			result:      gatusResult{HTTPStatus: 503, Duration: 10 * time.Millisecond, Success: false, Errors: []string{"connection refused"}},
			wantOutcome: deploymon.OutcomeCritical,
			wantSubstr:  "connection refused",
		},
		{
			name:        "failure over budget is critical, not degraded",
			result:      gatusResult{HTTPStatus: 500, Duration: 5 * time.Second, Success: false},
			wantOutcome: deploymon.OutcomeCritical,
		},
		{
			name:        "zero HTTP status (non-HTTP check) formats without a status code",
			result:      gatusResult{HTTPStatus: 0, Duration: 10 * time.Millisecond, Success: true},
			wantOutcome: deploymon.OutcomeHealthy,
			wantSubstr:  "no HTTP status",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sample := sampleFromResult(c.result, budget)
			if sample.Metric != metricName {
				t.Errorf("Metric = %q, want %q", sample.Metric, metricName)
			}
			if sample.Outcome != c.wantOutcome {
				t.Errorf("Outcome = %q, want %q (detail: %s)", sample.Outcome, c.wantOutcome, sample.Detail)
			}
			if sample.Value == nil {
				t.Fatal("Value is nil, want the duration in seconds")
			}
			if want := c.result.Duration.Seconds(); *sample.Value != want {
				t.Errorf("Value = %v, want %v", *sample.Value, want)
			}
			if c.wantSubstr != "" && !contains(sample.Detail, c.wantSubstr) {
				t.Errorf("Detail = %q, want it to contain %q", sample.Detail, c.wantSubstr)
			}
		})
	}
}

func contains(s, substr string) bool {
	return len(substr) == 0 || indexOf(s, substr) >= 0
}

func indexOf(s, substr string) int {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}

// ---------- EndpointKey / RepoSlug ----------

func TestEndpointKey(t *testing.T) {
	cases := []struct {
		name   string
		target deploymon.Target
		want   string
	}{
		{
			name:   "https URL with .git suffix",
			target: deploymon.Target{RepoURL: "https://github.com/acme/widgets.git", Environment: "production"},
			want:   "github-com-acme-widgets_production",
		},
		{
			name:   "https URL without .git suffix or trailing slash",
			target: deploymon.Target{RepoURL: "https://github.com/Autumn-27/artex", Environment: "staging"},
			want:   "github-com-autumn-27-artex_staging",
		},
		{
			name:   "https URL with trailing slash",
			target: deploymon.Target{RepoURL: "https://github.com/acme/widgets/", Environment: "prod"},
			want:   "github-com-acme-widgets_prod",
		},
		{
			name:   "scp-like git@ URL",
			target: deploymon.Target{RepoURL: "git@github.com:Autumn-27/artex.git", Environment: "Production"},
			want:   "github-com-autumn-27-artex_production",
		},
		{
			name:   "host with explicit port",
			target: deploymon.Target{RepoURL: "https://git.internal:8443/owner/repo", Environment: "qa"},
			want:   "git-internal-8443-owner-repo_qa",
		},
		{
			name:   "environment with space and underscore",
			target: deploymon.Target{RepoURL: "https://github.com/acme/widgets", Environment: "prod_eu west"},
			want:   "github-com-acme-widgets_prod-eu-west",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := EndpointKey(c.target); got != c.want {
				t.Errorf("EndpointKey(%+v) = %q, want %q", c.target, got, c.want)
			}
		})
	}
}

// ---------- CheckHealth / HTTP layer ----------

func TestCheckHealth_Healthy(t *testing.T) {
	url := startFakeGatus(t, func(w http.ResponseWriter, r *http.Request) {
		writeStatuses(t, w, http.StatusOK, []fakeResult{{Status: 200, Duration: int64(120 * time.Millisecond), Success: true}})
	})
	p := &Provider{BaseURL: url}
	samples, err := p.CheckHealth(context.Background(), deploymon.Target{RepoURL: "https://github.com/acme/widgets", Environment: "prod"})
	if err != nil {
		t.Fatalf("CheckHealth: %v", err)
	}
	if len(samples) != 1 {
		t.Fatalf("got %d samples, want 1", len(samples))
	}
	if deploymon.Decide(samples) != deploymon.OutcomeHealthy {
		t.Errorf("Decide = %q, want healthy", deploymon.Decide(samples))
	}
}

func TestCheckHealth_Degraded(t *testing.T) {
	url := startFakeGatus(t, func(w http.ResponseWriter, r *http.Request) {
		writeStatuses(t, w, http.StatusOK, []fakeResult{{Status: 200, Duration: int64(3 * time.Second), Success: true}})
	})
	p := &Provider{BaseURL: url}
	samples, err := p.CheckHealth(context.Background(), deploymon.Target{RepoURL: "https://github.com/acme/widgets", Environment: "prod"})
	if err != nil {
		t.Fatalf("CheckHealth: %v", err)
	}
	if deploymon.Decide(samples) != deploymon.OutcomeDegraded {
		t.Errorf("Decide = %q, want degraded (detail: %s)", deploymon.Decide(samples), samples[0].Detail)
	}
}

func TestCheckHealth_Critical(t *testing.T) {
	url := startFakeGatus(t, func(w http.ResponseWriter, r *http.Request) {
		writeStatuses(t, w, http.StatusOK, []fakeResult{{Status: 500, Duration: int64(50 * time.Millisecond), Success: false, Errors: []string{"HTTP status 500 is not 2xx"}}})
	})
	p := &Provider{BaseURL: url}
	samples, err := p.CheckHealth(context.Background(), deploymon.Target{RepoURL: "https://github.com/acme/widgets", Environment: "prod"})
	if err != nil {
		t.Fatalf("CheckHealth: %v", err)
	}
	if deploymon.Decide(samples) != deploymon.OutcomeCritical {
		t.Errorf("Decide = %q, want critical", deploymon.Decide(samples))
	}
	if !contains(samples[0].Detail, "HTTP status 500 is not 2xx") {
		t.Errorf("Detail = %q, want it to include the gatus error", samples[0].Detail)
	}
}

// TestCheckHealth_TakesNewestResult makes sure CheckHealth reads the LAST
// element of the results array (the newest, per Gatus's append-only
// storage order) rather than the first, even when a server ignores the
// pageSize=1 request and returns everything.
func TestCheckHealth_TakesNewestResult(t *testing.T) {
	url := startFakeGatus(t, func(w http.ResponseWriter, r *http.Request) {
		writeStatuses(t, w, http.StatusOK, []fakeResult{
			{Status: 200, Duration: int64(10 * time.Millisecond), Success: true}, // oldest
			{Status: 200, Duration: int64(10 * time.Millisecond), Success: true},
			{Status: 500, Duration: int64(10 * time.Millisecond), Success: false}, // newest
		})
	})
	p := &Provider{BaseURL: url}
	samples, err := p.CheckHealth(context.Background(), deploymon.Target{RepoURL: "https://github.com/acme/widgets", Environment: "prod"})
	if err != nil {
		t.Fatalf("CheckHealth: %v", err)
	}
	if deploymon.Decide(samples) != deploymon.OutcomeCritical {
		t.Errorf("Decide = %q, want critical (the newest/last result failed)", deploymon.Decide(samples))
	}
}

func TestCheckHealth_EndpointNotConfigured(t *testing.T) {
	url := startFakeGatus(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	})
	p := &Provider{BaseURL: url}
	_, err := p.CheckHealth(context.Background(), deploymon.Target{RepoURL: "https://github.com/acme/widgets", Environment: "prod"})
	if !errors.Is(err, errEndpointNotConfigured) {
		t.Errorf("err = %v, want it to wrap errEndpointNotConfigured", err)
	}
}

func TestCheckHealth_NoResultsYet(t *testing.T) {
	url := startFakeGatus(t, func(w http.ResponseWriter, r *http.Request) {
		writeStatuses(t, w, http.StatusOK, nil)
	})
	p := &Provider{BaseURL: url}
	_, err := p.CheckHealth(context.Background(), deploymon.Target{RepoURL: "https://github.com/acme/widgets", Environment: "prod"})
	if !errors.Is(err, errNoResultsYet) {
		t.Errorf("err = %v, want it to wrap errNoResultsYet", err)
	}
}

func TestCheckHealth_ServerError(t *testing.T) {
	url := startFakeGatus(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "internal error", http.StatusInternalServerError)
	})
	p := &Provider{BaseURL: url}
	_, err := p.CheckHealth(context.Background(), deploymon.Target{RepoURL: "https://github.com/acme/widgets", Environment: "prod"})
	if err == nil {
		t.Fatal("want an error for a 500 response")
	}
	if errors.Is(err, errEndpointNotConfigured) || errors.Is(err, errNoResultsYet) {
		t.Errorf("err = %v, want a generic error, not one of the specific sentinels", err)
	}
}

func TestCheckHealth_BaseURLRequired(t *testing.T) {
	p := &Provider{}
	_, err := p.CheckHealth(context.Background(), deploymon.Target{RepoURL: "https://github.com/acme/widgets", Environment: "prod"})
	if !errors.Is(err, errBaseURLRequired) {
		t.Errorf("err = %v, want errBaseURLRequired", err)
	}
}

func TestCheckHealth_ContextCanceled(t *testing.T) {
	url := startFakeGatus(t, func(w http.ResponseWriter, r *http.Request) {
		writeStatuses(t, w, http.StatusOK, []fakeResult{{Status: 200, Duration: 1, Success: true}})
	})
	p := &Provider{BaseURL: url}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.CheckHealth(ctx, deploymon.Target{RepoURL: "https://github.com/acme/widgets", Environment: "prod"})
	if err == nil {
		t.Fatal("want an error when the context is already canceled")
	}
}

// TestCheckHealth_RequestShape checks the exact path/query this package
// sends, that a trailing slash on BaseURL doesn't produce a double slash,
// and that configured Headers reach the request.
func TestCheckHealth_RequestShape(t *testing.T) {
	var gotPath, gotQuery, gotAuth string
	url := startFakeGatus(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		gotAuth = r.Header.Get("Authorization")
		writeStatuses(t, w, http.StatusOK, []fakeResult{{Status: 200, Duration: int64(time.Millisecond), Success: true}})
	})
	p := &Provider{BaseURL: url + "/", Headers: map[string]string{"Authorization": "Bearer test-token"}}
	target := deploymon.Target{RepoURL: "https://github.com/acme/widgets.git", Environment: "production"}
	if _, err := p.CheckHealth(context.Background(), target); err != nil {
		t.Fatalf("CheckHealth: %v", err)
	}
	wantPath := "/api/v1/endpoints/" + EndpointKey(target) + "/statuses"
	if gotPath != wantPath {
		t.Errorf("path = %q, want %q", gotPath, wantPath)
	}
	if gotQuery != "page=1&pageSize=1" {
		t.Errorf("query = %q, want %q", gotQuery, "page=1&pageSize=1")
	}
	if gotAuth != "Bearer test-token" {
		t.Errorf("Authorization header = %q, want %q", gotAuth, "Bearer test-token")
	}
}

func TestCheckHealth_CustomLatencyBudget(t *testing.T) {
	url := startFakeGatus(t, func(w http.ResponseWriter, r *http.Request) {
		writeStatuses(t, w, http.StatusOK, []fakeResult{{Status: 200, Duration: int64(50 * time.Millisecond), Success: true}})
	})
	// A 10ms budget makes the same 50ms result degraded, where the
	// DefaultLatencyBudget (1s) would call it healthy — proving the
	// override is actually used, not silently ignored.
	p := &Provider{BaseURL: url, LatencyBudget: 10 * time.Millisecond}
	samples, err := p.CheckHealth(context.Background(), deploymon.Target{RepoURL: "https://github.com/acme/widgets", Environment: "prod"})
	if err != nil {
		t.Fatalf("CheckHealth: %v", err)
	}
	if deploymon.Decide(samples) != deploymon.OutcomeDegraded {
		t.Errorf("Decide = %q, want degraded under a 10ms budget", deploymon.Decide(samples))
	}
}

func TestName(t *testing.T) {
	if (&Provider{}).Name() != "gatus" {
		t.Errorf("Name() = %q, want %q", (&Provider{}).Name(), "gatus")
	}
}

// TestProviderSatisfiesInterface fails to compile if Provider ever drifts
// from deploymon.MonitoringProvider.
var _ deploymon.MonitoringProvider = (*Provider)(nil)
