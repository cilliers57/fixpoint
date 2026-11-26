# 0010 — Gatus: real `MonitoringProvider` implementation

**Status:** Ready
**Priority:** P1
**Category:** Observability / deploy-monitor
**Effort:** Low
**License:** Apache-2.0
**Upstream:** https://github.com/TwiN/gatus

## Description

`deploymon.MonitoringProvider` (`deploymon/deploymon.go`) is a clean interface —
`CheckHealth(ctx, target Target) ([]HealthSample, error)` — but `server/deploymon.go`
hardcodes `&deploymon.MockProvider{}` with the comment "swap for a real Datadog/AWS
provider once one is configured" (line 34). This ticket is that swap-in, using
Gatus: a small, self-hosted Go health-dashboard running declarative synthetic checks
against named endpoints.

This is the direct answer to "have you added the Datadog integration yet" — not
Datadog itself (needs an account/API key nobody has provided), but a real,
non-mock health signal.

## Why this tool

Of the six observability options researched (Prometheus+Alertmanager, Grafana,
SigNoz, Netdata, Uptime Kuma, Gatus), Gatus is the only one that is itself a single
Go module — vendorable and run in-process, no new standalone service to deploy and
operate. Lowest-effort real option; the others are in `DEFERRED.md` if deeper
metrics/tracing turn out to be worth the added operational cost later.

## Acceptance criteria

- [ ] New `deploymon/gatus` package implementing `deploymon.MonitoringProvider`
      against Gatus's `core`/`watchdog` packages (vendored as a Go library, not a
      separate process) — OR, if the implementer judges an external Gatus instance
      is a better fit, against its `/api/v1/endpoints/{group}_{key}/statuses` HTTP
      API. Document whichever is chosen and why in the PR description.
- [ ] `CheckHealth(ctx, target)` reads the latest check result for an endpoint
      derived from `target.RepoURL` + `target.Environment`, returning
      `HealthSample{Metric: "synthetic_check", Outcome: OutcomeCritical if the
      check failed, OutcomeDegraded if it passed but over a latency budget, else
      OutcomeHealthy, Detail: a one-line summary (status code, duration)}`.
- [ ] `server/deploymon.go:34` swaps `&deploymon.MockProvider{}` for the new
      provider — but only behind a config flag/env var that defaults to the mock,
      so this doesn't silently change already-tested rollback behavior for anyone
      who hasn't configured a real target endpoint yet.
- [ ] Existing `deploymon_test.go` and `server/rollback.go`-adjacent tests
      continue to pass unmodified against the mock; new tests added for the Gatus
      provider specifically (hermetic — no live network check).
- [ ] `go build ./...` and the full relevant test packages pass.

## Integration notes

This is the highest-priority ticket in the batch: it's the literal gap flagged in
the architecture doc and the one the user asked about directly. Keep the interface
contract exactly as `deploymon/deploymon.go` already defines it — no changes to
`MonitoringProvider`, `HealthSample`, or `Target` themselves.
