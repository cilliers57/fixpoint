# 0005 — Dockle: container best-practice lint

**Status:** Ready
**Priority:** P3
**Category:** Container security
**Effort:** Low
**License:** Apache-2.0
**Upstream:** https://github.com/goodwithtech/dockle

## Description

A small, focused Go binary that lints container images against Docker/CIS
best-practice benchmarks — unnecessary root user, missing HEALTHCHECK, secrets
baked into image layers. Not a CVE scanner (that's tickets 0001/0002); this is the
narrow "is this image built sensibly" check neither of those specifically targets.

## Why this tool

Cheapest ticket in this batch: single static binary, nothing to configure.

## Acceptance criteria

- [ ] `dockle --format json <image>` runs as a subprocess right after any image
      build step in the fixer's PR-validation flow, when a Dockerfile is present in
      the scanned repo.
- [ ] Findings map to `db.RecordFindingInput{Worker: "dockle", VulnClass:
      "container_misconfiguration"}` via the existing pipeline.
- [ ] Hermetic test for the Dockle-output → `Finding` mapping.
- [ ] `go build ./...` and the full relevant test packages pass.

## Integration notes

Single static binary — simplest subprocess integration in this batch, good first
ticket to confirm the overall "external scanner → finding → ticket" wiring pattern
before tackling the heavier ones.
