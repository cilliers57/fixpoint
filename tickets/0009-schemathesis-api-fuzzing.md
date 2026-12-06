# 0009 — Schemathesis: schema-driven API fuzz testing

**Status:** Ready
**Priority:** P3
**Category:** Vulnerability / API scanning
**Effort:** Medium
**License:** MIT
**Upstream:** https://github.com/schemathesis/schemathesis

## Description

Reads a live API's OpenAPI or GraphQL schema and generates adversarial edge-case
requests to surface crashes, 500 errors, and schema violations — the kind of bug
hand-written tests and generic DAST crawlers tend to miss. Squarely covers the "API
vulnerability scanner" half of the original research brief.

## Why this tool

Least likely of the scanners researched to overlap with Fixpoint's own dual-graph
engine or with tickets 0001/0006 — a genuinely distinct bug class.

## Acceptance criteria

- [ ] Generates or locates an OpenAPI schema for the scanned target (note: this may
      require Fixpoint's own `server/` package to publish one, if the target in
      question is Fixpoint itself rather than a customer target — check which
      before assuming one exists).
- [ ] Runs Schemathesis against that schema as a subprocess or scheduled job.
- [ ] Each falsifying example maps to `db.RecordFindingInput{Worker:
      "schemathesis", VulnClass: "api_contract_violation"}`.
- [ ] Hermetic test for the Schemathesis-output → `Finding` mapping.
- [ ] `go build ./...` and the full relevant test packages pass.

## Integration notes

Needs a schema to point at — confirm one exists or is generated before wiring the
rest of this up; don't block the whole ticket on hand-writing one if it's missing,
flag that gap in the PR instead.
