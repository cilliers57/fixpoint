# 0008 — testssl.sh: TLS/crypto configuration audit

**Status:** Ready
**Priority:** P3
**Category:** Vulnerability scanning
**Effort:** Low
**License:** GPL-2.0 (a standalone shell script invoked as a subprocess, not linked
code)
**Upstream:** https://github.com/testssl/testssl.sh

## Description

Dependency-free shell script auditing a server's TLS/SSL configuration — weak
protocols/ciphers, certificate problems, known vulnerabilities like Heartbleed,
POODLE, ROBOT — with a built-in structured JSON output mode.

## Why this tool

Narrow but cheap: fills the TLS/crypto-layer gap a web-app-focused AI pentest
engine is unlikely to specialize in.

## Acceptance criteria

- [ ] Runs per-HTTPS-endpoint found during a pentest run: `testssl.sh --jsonfile
      out.json <endpoint>`.
- [ ] Findings map to `db.RecordFindingInput{Worker: "testssl", VulnClass:
      "tls_misconfiguration"}` via the existing pipeline.
- [ ] Hermetic test for the testssl.sh-output → `Finding` mapping.
- [ ] `go build ./...` and the full relevant test packages pass.

## Integration notes

Single script, no runtime dependency beyond bash/openssl — simplest subprocess
integration alongside ticket 0005.
