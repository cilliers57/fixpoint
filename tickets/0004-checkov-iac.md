# 0004 — Checkov: deep IaC policy scanning

**Status:** Ready
**Priority:** P2
**Category:** IaC security
**Effort:** Medium
**License:** Apache-2.0
**Upstream:** https://github.com/bridgecrewio/checkov

## Description

One of the largest IaC policy rule sets available (Terraform, CloudFormation,
Kubernetes, Helm, Dockerfile, Serverless, ARM/Bicep), from Bridgecrew/Prisma Cloud.
Complements ticket 0001's Trivy IaC mode, which is broad but shallower — Checkov
exists specifically to catch misconfigurations Trivy's narrower IaC check set
doesn't have a rule for.

## Why this tool

Depth where 0001 is breadth. Worth the extra (Python) runtime cost specifically for
IaC-heavy repos.

## Acceptance criteria

- [ ] Runs the official `bridgecrew/checkov` container image as a subprocess
      (`checkov -d <repo> -o json`) against the same checkout ticket 0001 scans.
- [ ] Only runs when the repo actually contains IaC files the other scanners'
      results suggest are relevant (Terraform/K8s manifests/Helm/Dockerfile present)
      — don't pay the JVM/Python cold-start cost on repos with nothing for it to
      check.
- [ ] Maps findings to `db.RecordFindingInput{Worker: "checkov", VulnClass:
      "iac_misconfiguration"}`, deduped against ticket 0001's Trivy IaC findings by
      file+rule-class before writing, same spirit as 0002's Grype/Trivy dedupe.
- [ ] Hermetic test for the Checkov-output → `Finding` mapping.
- [ ] `go build ./...` and the full relevant test packages pass.

## Integration notes

Runs as a container/subprocess, not a Go import (it's Python) — a second runtime in
whatever image runs the fixer step. Flag this clearly in the PR description so it's
an explicit, visible cost, not a surprise.
