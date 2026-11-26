# 0001 — Trivy: SCA + IaC + secrets scanner integration

**Status:** Ready
**Priority:** P1
**Category:** Supply-chain / IaC / Secrets
**Effort:** Low
**License:** Apache-2.0 (fully permissive; no copyleft interaction with Fixpoint's AGPL-3.0)
**Upstream:** https://github.com/aquasecurity/trivy

## Description

Trivy is a single Go binary that scans a filesystem/git checkout for vulnerable
dependencies (SCA), Infrastructure-as-Code misconfigurations (Terraform, Kubernetes,
Dockerfile, Helm), and hardcoded secrets, and can emit an SBOM — in one invocation.
It's the broadest, lowest-effort entry point into feeding real findings into the
ticket pipeline, and unlike anything LLM-driven in this project, it needs no API key
to start working today.

## Why this tool

Deterministic, rule-based scanning — doesn't need the LLM key that's blocking
Phases 2/3/6. Single static binary, no runtime to add to the deploy image. Covers
three of the six researched categories at once.

## Acceptance criteria

- [ ] `trivy` runs as a subprocess against the same checkout `server/fixer.go`
      already clones for a ticket's target repo (same `exec.CommandContext` pattern
      used there for git/gh — deterministic Go code, not an LLM tool call).
- [ ] Runs in three modes against that checkout: `trivy fs --scanners vuln`,
      `trivy config` (IaC), and `trivy fs --scanners secret`.
- [ ] Each result maps to `db.RecordFindingInput` (`Worker: "trivy"`,
      `VulnClass` set per mode: `vulnerable_dependency` / `iac_misconfiguration` /
      `hardcoded_secret`) and is written via `db.RecordFindingTx`
      (`db/finding_traffic.go`) — the same function pentest workers already call.
- [ ] No changes needed to `server/ticket_sync.go` or the `tickets` schema: new rows
      ride the existing `source_type='pentest_finding'` default
      (`db/migrations/0015_tickets.sql`) and get picked up by the existing poller.
- [ ] A hermetic test (no real network/repo) verifying the Trivy-output → `Finding`
      mapping, following the pattern in `server/remediation_test.go`.
- [ ] `go build ./...` and the full relevant test packages pass.

## Integration notes

Install/vendor the `trivy` binary (or run `trivy server` and call it over HTTP if a
long-lived service fits the deploy better than a subprocess per scan — leave this
choice to the implementer, subprocess is the simpler default). Keep the binary
invocation and JSON parsing in plain Go, not behind an agent/LLM tool call.
