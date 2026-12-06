# 0006 — Nuclei: template-driven DAST / known-CVE scanner

**Status:** Ready
**Priority:** P2
**Category:** Vulnerability / DAST scanning
**Effort:** Low
**License:** MIT
**Upstream:** https://github.com/projectdiscovery/nuclei

## Description

Fires tens of thousands of community-maintained YAML templates (known CVEs, exposed
admin panels/secrets, common misconfigurations) at a live target over HTTP/TCP/DNS
at high speed. A fast, cheap pass for known/catalogued issues, run alongside —
not instead of — Fixpoint's own from-scratch AI pentest reasoning.

## Why this tool

Written in Go — imports directly as a library (`nuclei/v3/lib` SDK), no subprocess
or HTTP hop. The most natively-Go integration of the scanners researched.

## Acceptance criteria

- [ ] Nuclei's Go SDK is called in-process against a discovered asset (reuse
      whatever asset/target model the pentest engine already has — do not
      reinvent asset discovery for this).
- [ ] Each matched template's severity/ID maps to `db.RecordFindingInput{Worker:
      "nuclei", VulnClass: "known_cve_or_misconfiguration"}` via
      `db.RecordFindingTx`.
- [ ] Runs as a distinct, clearly-labeled finding source (`source_type` / `Worker`
      field) so a Nuclei hit is never confused with Fixpoint's own AI-reasoned finding
      in the ticket UI.
- [ ] Hermetic test for the SDK-result → `Finding` mapping (mock/stub the SDK call,
      no live network scan in CI).
- [ ] `go build ./...` and the full relevant test packages pass.

## Integration notes

Use the `nuclei/v3/lib` SDK directly, not the CLI — this is the one DAST tool in
the research that avoids a subprocess entirely.
