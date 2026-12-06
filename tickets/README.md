# Open-source tool integration — tickets

Source: discovery research (6-category OSS survey, 2026-11-26) into tools that extend
Fixpoint beyond Fixpoint's own AI-driven pentest engine, requested after confirming the
deploy-monitor's `MonitoringProvider` interface (`deploymon/deploymon.go`) still only
ships a `MockProvider` — no real Datadog/AWS backend exists yet
(`server/deploymon.go:34`).

## Scope decision

The research turned up ~31 candidate tools. Several solve the *same* problem as each
other (six different options for the one `MonitoringProvider` interface slot) or need
infrastructure this session can't confirm exists (a Kubernetes cluster) or can't
responsibly stand up unattended (a new standalone service like Dependency-Track,
SigNoz, Greenbone/OpenVAS, Shuffle, DefectDojo, DFIR-IRIS — each of those is itself a
multi-container platform to deploy and operate, not a library to import).

This folder splits that list into two tiers:

- **Active tickets (`0001`–`0010`)** — code-only changes: a Go library import or a
  CLI subprocess call, wired into the existing finding → ticket pipeline
  (`db.RecordFindingTx`, `server/ticket_sync.go`). No new standalone service to deploy,
  no Kubernetes assumption, each one earning its place by covering ground a sibling
  tool doesn't (not picking 2 tools that do the same job). These are the ones an agent
  will be assigned to implement.
- **`DEFERRED.md`** — the other ~21 tools: redundant with an active pick, needs a
  decision this session can't make alone (do you run Kubernetes? do you want to stand
  up and operate a new service?), or is a design reference rather than a running
  dependency. Nothing here is rejected — promote any of these to an active ticket by
  saying so.

## Process

One agent per active ticket, working in an isolated git worktree so parallel
implementations can't collide on the same files. Each agent implements the change and
its own tests, independently verified (build + full test suite, re-run by the
orchestrating session, not trusted from the implementing agent's own say-so), opens a
PR, and merges only once that independent run is green.

## Active tickets

| # | Tool | Category | Effort | Fills |
|---|---|---|---|---|
| [0001](0001-trivy-sca-iac-secrets.md) | Trivy | SCA / IaC / secrets / SBOM | Low | Broadest single-binary coverage, first finding source that doesn't need the (still-missing) LLM key |
| [0002](0002-grype-syft-sbom.md) | Grype + Syft | SCA / SBOM | Low | Second, independently-sourced vulnerability DB alongside Trivy |
| [0003](0003-trufflehog-secrets.md) | TruffleHog | Secrets detection | Low | Live-verifies credentials — matches Fixpoint's own "verified finding" bar |
| [0004](0004-checkov-iac.md) | Checkov | IaC policy scanning | Medium | Deepest IaC rule set, complements Trivy's broader-but-shallower checks |
| [0005](0005-dockle-container-lint.md) | Dockle | Container best-practice lint | Low | Narrow, cheap, checks things Trivy/Checkov don't target |
| [0006](0006-nuclei-scanner.md) | Nuclei | DAST / known-CVE templates | Low | Complements Fixpoint's from-scratch AI reasoning with fast template matches |
| [0007](0007-sqlmap-integration.md) | sqlmap | SQLi detection + exploitation | Low | Deep, specialized proof-of-exploit for one high-value bug class |
| [0008](0008-testssl-integration.md) | testssl.sh | TLS/crypto audit | Low | A layer a web-app-focused AI engine is unlikely to specialize in |
| [0009](0009-schemathesis-api-fuzzing.md) | Schemathesis | API schema fuzzing | Medium | Spec-driven edge cases hand-written tests and crawlers miss |
| [0010](0010-gatus-monitoring-provider.md) | Gatus | Real `MonitoringProvider` | Low | Replaces `MockProvider` with an actual health signal, no new service to operate |

See [`DEFERRED.md`](DEFERRED.md) for everything not in this batch, and why.
