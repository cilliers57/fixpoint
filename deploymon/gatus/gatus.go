// Package gatus implements deploymon.MonitoringProvider against Gatus
// (github.com/TwiN/gatus, Apache-2.0) — a small, self-hosted health
// dashboard that runs declarative synthetic checks against named endpoints.
//
// # Why this talks to Gatus over HTTP instead of vendoring it in-process
//
// The ticket behind this package asked for Gatus's check engine to be
// vendored in-process (as a Go library) if practical, since Gatus is itself
// just a Go module. It turns out not to be: running `go get
// github.com/TwiN/gatus/v5` pulls in on the order of ninety transitive
// dependencies — the gofiber web framework and its own UI, a Prometheus
// client, OpenTelemetry, the AWS SES / Google Cloud / GitHub / Gitea SDKs
// (for its alerting integrations), an embedded sqlite driver, image/freetype
// (for badge rendering), and more — none of which this package needs, for a
// check-execution engine that was never factored out as an independently
// embeddable piece. The "core" package the ticket expected to vendor
// doesn't even exist in the current major version: endpoint types now live
// under config/endpoint, having moved at least once across Gatus's major
// versions already, which is a second reason not to couple this codebase to
// that internal surface.
//
// Gatus is designed to run as the small standalone service its own docs
// describe, with a stable, documented REST API. That's what this package
// talks to: GET {BaseURL}/api/v1/endpoints/{key}/statuses. This is also the
// same shape every other option surveyed for this slot would have taken
// (Uptime Kuma, Netdata, Prometheus+Alertmanager — see tickets/DEFERRED.md),
// and it adds zero new entries to this project's go.mod.
//
// # Endpoint identity
//
// Gatus identifies an endpoint by a "key" of the form "<group>_<name>",
// built by lowercasing and replacing a fixed set of punctuation with "-" in
// each of the group and name (see EndpointKey and RepoSlug). A Gatus
// instance monitoring Fixpoint's deployments should therefore configure one
// endpoint per (repo, environment) pair, with:
//
//	group: RepoSlug(target.RepoURL)   e.g. "github.com/acme/widgets"
//	name:  target.Environment          e.g. "production"
//
// so that the key this package requests matches the key Gatus assigns.
package gatus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cilliers57/fixpoint/deploymon"
)

const (
	// DefaultLatencyBudget is the duration above which an otherwise-passing
	// synthetic check is reported as degraded rather than healthy, when
	// Provider.LatencyBudget is left at zero. Gatus's own default check
	// interval is a minute and a healthy synthetic HTTP check typically
	// completes in the low hundreds of milliseconds; one second gives real
	// latency regressions room to be caught without the false positives a
	// sub-second budget would produce on an ordinary network blip.
	DefaultLatencyBudget = 1 * time.Second

	// defaultRequestTimeout bounds one call to Gatus's API. Gatus is an
	// internal service this status read should be fast against; a peer
	// slower than this is effectively down for this purpose.
	defaultRequestTimeout = 10 * time.Second

	// maxResponseBytes caps how much of Gatus's response body is read. The
	// request already asks for a single result (pageSize=1), so a
	// well-behaved server's response is tiny; this is just a backstop
	// against an abnormal peer.
	maxResponseBytes = 1 << 20 // 1 MiB

	// metricName is the HealthSample.Metric this provider always reports —
	// one synthetic check per CheckHealth call, as the ticket specifies.
	metricName = "synthetic_check"
)

// errEndpointNotConfigured means Gatus has no endpoint registered under the
// key this provider derived from the target — returned (404) when nobody
// has set up a Gatus endpoint (group=RepoSlug(target.RepoURL),
// name=target.Environment) for this deployment yet.
var errEndpointNotConfigured = errors.New("gatus: no endpoint configured for this key")

// errNoResultsYet means Gatus knows the endpoint but hasn't recorded a
// check result for it yet (e.g. it was just configured and hasn't reached
// its first check interval).
var errNoResultsYet = errors.New("gatus: endpoint has no recorded results yet")

// errBaseURLRequired means Provider.BaseURL was left empty.
var errBaseURLRequired = errors.New("gatus: BaseURL is required")

// Provider implements deploymon.MonitoringProvider by reading the latest
// synthetic-check result for a target from a Gatus instance's HTTP API. The
// zero value is not ready to use — BaseURL must be set.
type Provider struct {
	// BaseURL is the Gatus instance's base address, e.g.
	// "http://gatus.internal:8080" (a trailing slash is fine either way).
	BaseURL string

	// HTTPClient performs the request. Defaults to a client with
	// defaultRequestTimeout when nil.
	HTTPClient *http.Client

	// LatencyBudget is the duration above which a passing check is
	// reported degraded rather than healthy. Defaults to
	// DefaultLatencyBudget when zero.
	LatencyBudget time.Duration

	// Headers, if set, are added to every request to Gatus — e.g.
	// {"Authorization": "Bearer ..."} for a Gatus instance with its own
	// "security" config enabled. Nil means no extra headers.
	Headers map[string]string
}

// Name identifies this provider in recorded health checks (db.HealthCheck.Provider).
func (p *Provider) Name() string { return "gatus" }

// CheckHealth reads the latest Gatus check result for the endpoint derived
// from target (see EndpointKey) and maps it to a single HealthSample.
func (p *Provider) CheckHealth(ctx context.Context, target deploymon.Target) ([]deploymon.HealthSample, error) {
	if strings.TrimSpace(p.BaseURL) == "" {
		return nil, errBaseURLRequired
	}
	key := EndpointKey(target)
	result, err := p.fetchLatestResult(ctx, key)
	if err != nil {
		return nil, fmt.Errorf("gatus provider: endpoint %q: %w", key, err)
	}
	return []deploymon.HealthSample{sampleFromResult(result, p.latencyBudget())}, nil
}

func (p *Provider) httpClient() *http.Client {
	if p.HTTPClient != nil {
		return p.HTTPClient
	}
	return defaultHTTPClient
}

var defaultHTTPClient = &http.Client{Timeout: defaultRequestTimeout}

func (p *Provider) latencyBudget() time.Duration {
	if p.LatencyBudget > 0 {
		return p.LatencyBudget
	}
	return DefaultLatencyBudget
}

// gatusResult mirrors the fields this package needs from Gatus's
// config/endpoint.Result JSON shape (confirmed against
// github.com/TwiN/gatus/v5@v5.38.0's source: Duration marshals as a plain
// int64 of nanoseconds, there's no custom MarshalJSON on the type). Only
// the fields CheckHealth's outcome mapping needs are declared.
type gatusResult struct {
	HTTPStatus int           `json:"status,omitempty"`
	Duration   time.Duration `json:"duration"`
	Success    bool          `json:"success"`
	Errors     []string      `json:"errors,omitempty"`
}

// endpointStatusResponse mirrors the body of GET
// /api/v1/endpoints/{key}/statuses — a config/endpoint.Status.
type endpointStatusResponse struct {
	Results []gatusResult `json:"results"`
}

// fetchLatestResult GETs Gatus's endpoint-status API for key and returns the
// most recent result.
//
// The request asks for page=1&pageSize=1, which — per Gatus's own paging
// math (storage/store/memory: start = len(results) - page*pageSize, end =
// len(results) - (page-1)*pageSize) — is the *last* element of the stored
// results slice, i.e. the newest one, since AddResult appends. This
// function still takes the last element of whatever comes back rather than
// assuming the server honored pageSize to exactly 1, so it's correct even
// against a Gatus build or proxy that ignores paging and returns everything.
func (p *Provider) fetchLatestResult(ctx context.Context, key string) (gatusResult, error) {
	reqURL := strings.TrimRight(p.BaseURL, "/") + "/api/v1/endpoints/" + url.PathEscape(key) + "/statuses?page=1&pageSize=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return gatusResult{}, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range p.Headers {
		req.Header.Set(k, v)
	}
	resp, err := p.httpClient().Do(req)
	if err != nil {
		return gatusResult{}, fmt.Errorf("request to gatus failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return gatusResult{}, fmt.Errorf("read gatus response: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return gatusResult{}, errEndpointNotConfigured
	}
	if resp.StatusCode != http.StatusOK {
		return gatusResult{}, fmt.Errorf("gatus returned HTTP %d: %s", resp.StatusCode, oneLine(body, 200))
	}
	var status endpointStatusResponse
	if err := json.Unmarshal(body, &status); err != nil {
		return gatusResult{}, fmt.Errorf("decode gatus response: %w", err)
	}
	if len(status.Results) == 0 {
		return gatusResult{}, errNoResultsYet
	}
	return status.Results[len(status.Results)-1], nil
}

// sampleFromResult maps one Gatus check result to the single HealthSample
// CheckHealth returns: critical if the check failed (regardless of
// duration — a failed check is never merely "slow"), degraded if it passed
// but took longer than latencyBudget, healthy otherwise. Value carries the
// check duration in seconds, and Detail is a one-line summary of the HTTP
// status and duration.
func sampleFromResult(r gatusResult, latencyBudget time.Duration) deploymon.HealthSample {
	seconds := r.Duration.Seconds()
	statusPart := "no HTTP status"
	if r.HTTPStatus > 0 {
		statusPart = fmt.Sprintf("HTTP %d", r.HTTPStatus)
	}
	duration := r.Duration.Round(time.Millisecond)

	if !r.Success {
		detail := fmt.Sprintf("gatus: check failed (%s, %s)", statusPart, duration)
		if len(r.Errors) > 0 {
			detail += ": " + strings.Join(r.Errors, "; ")
		}
		return deploymon.HealthSample{Metric: metricName, Value: &seconds, Outcome: deploymon.OutcomeCritical, Detail: detail}
	}
	if r.Duration > latencyBudget {
		detail := fmt.Sprintf("gatus: check passed but slow (%s, %s > budget %s)", statusPart, duration, latencyBudget)
		return deploymon.HealthSample{Metric: metricName, Value: &seconds, Outcome: deploymon.OutcomeDegraded, Detail: detail}
	}
	detail := fmt.Sprintf("gatus: check passed (%s, %s)", statusPart, duration)
	return deploymon.HealthSample{Metric: metricName, Value: &seconds, Outcome: deploymon.OutcomeHealthy, Detail: detail}
}

// EndpointKey derives the Gatus endpoint key CheckHealth looks up for
// target: the same "<group>_<name>" key Gatus itself assigns (see the
// package doc) to an endpoint configured with group RepoSlug(target.RepoURL)
// and name target.Environment.
func EndpointKey(target deploymon.Target) string {
	return sanitizeKeyPart(RepoSlug(target.RepoURL)) + "_" + sanitizeKeyPart(target.Environment)
}

// RepoSlug turns a repo URL into the stable, human-recognizable form an
// operator would name a Gatus endpoint group after: scheme, any userinfo,
// and a trailing ".git" are stripped, and an scp-like "git@host:owner/repo"
// remote is rewritten to "host/owner/repo". It does not need to handle
// every git remote syntax in existence — just produce a deterministic,
// readable slug for the common https:// and git@ forms.
func RepoSlug(repoURL string) string {
	s := strings.TrimSpace(repoURL)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:] // drop scheme
		if at := strings.LastIndex(s, "@"); at >= 0 && at < strings.IndexByte(s, '/') {
			s = s[at+1:] // drop "user:pass@" or "user@"
		}
	} else if at := strings.Index(s, "@"); at >= 0 && strings.Contains(s[at:], ":") {
		// scp-like "git@host:owner/repo.git" -> "host/owner/repo.git"
		s = s[at+1:]
		s = strings.Replace(s, ":", "/", 1)
	}
	s = strings.TrimSuffix(s, ".git")
	s = strings.TrimSuffix(s, "/")
	return s
}

// sanitizeKeyPart mirrors Gatus's own config/key.ConvertGroupAndNameToKey
// sanitize step (lowercase, then a fixed set of punctuation replaced with
// "-"), plus ":" — which Gatus's sanitize leaves alone but which RepoSlug
// can still produce for a URL with an explicit port — so the derived key
// stays a clean single path segment.
func sanitizeKeyPart(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	for _, old := range []string{"/", "_", ".", ",", " ", "#", "+", "&", ":"} {
		s = strings.ReplaceAll(s, old, "-")
	}
	return s
}

// oneLine compresses b into a single-line, length-capped string for error
// messages (response bodies can carry newlines that would otherwise wreck
// a log line or wrapped error's formatting).
func oneLine(b []byte, max int) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}
