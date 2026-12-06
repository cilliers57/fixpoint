# 0007 — sqlmap: SQL-injection detection + proof-of-exploit

**Status:** Ready
**Priority:** P3
**Category:** Vulnerability scanning
**Effort:** Low
**License:** GPL-2.0 (run as a separate CLI subprocess, not linked into the Go
binary — doesn't pull Fixpoint's own code under the GPL the way static linking
would)
**Upstream:** https://github.com/sqlmapproject/sqlmap

## Description

Mature, widely-used tool that detects and exploits SQL-injection flaws across many
DBMS backends, fingerprinting the database and optionally extracting data as proof
of exploitability — the same "verified finding with evidence" spirit Fixpoint's own
engine aims for, narrowly scoped to one high-value vulnerability class.

## Why this tool

Deep, specialized, proof-of-exploit output for exactly one bug class that's worth
over-indexing on given its severity.

## Acceptance criteria

- [ ] Runs per-endpoint via `sqlmap --batch` with a structured output directory,
      same deterministic subprocess pattern `server/fixer.go` already uses for
      git/gh.
- [ ] Only invoked against endpoints already authorized/in-scope for the current
      task (reuse the existing scope/authorization check the pentest engine already
      enforces — do not add a new, separately-maintained scope check).
- [ ] Confirmed injection points + extracted proof-of-exploit detail map to
      `db.RecordFindingInput{Worker: "sqlmap", VulnClass: "sql_injection"}` with the
      evidence field populated from sqlmap's own output.
- [ ] Hermetic test for the sqlmap-output → `Finding` mapping.
- [ ] `go build ./...` and the full relevant test packages pass.

## Integration notes

GPL-2.0 CLI invoked as a subprocess only — do not vendor or link its source.
