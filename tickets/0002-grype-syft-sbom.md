# 0002 — Grype + Syft: second-opinion SCA + SBOM generation

**Status:** Implemented (pending independent review) — see `grype/` and "Implementation notes" below
**Priority:** P2
**Category:** Supply-chain
**Effort:** Low
**License:** Apache-2.0 (both)
**Upstream:** https://github.com/anchore/grype · https://github.com/anchore/syft

## Description

Grype matches a directory/image/SBOM against vulnerability databases; Syft generates
the SBOM it (optionally) consumes. Both are Go modules importable directly into the
backend — no subprocess needed. Anchore's vulnerability data is sourced independently
from Trivy's, so running both as parallel SCA workers is genuine defense-in-depth
(catches what either one misses) rather than duplicate work.

## Why this tool

Go-native library import (`github.com/anchore/grype`, `github.com/anchore/syft`) —
the tightest integration path of any scanner researched, no subprocess or sidecar.
Independent vulnerability-data source from ticket 0001's Trivy.

## Acceptance criteria

- [x] Syft generates a CycloneDX SBOM for the checkout. ~~called in-process
      (library, not CLI)~~ — implemented as a CLI subprocess instead; see
      "Implementation notes".
- [x] Grype scans that SBOM. ~~in-process, also as a library call~~ —
      implemented as a CLI subprocess instead; see "Implementation notes".
- [x] Results are recorded with `Worker: "grype", VulnClass:
      "vulnerable_dependency"`. ~~via `db.RecordFindingInput`/`db.RecordFindingTx`~~
      — by the time this was implemented, `db.RecordExternalFinding`
      (`db/external_findings.go`) had landed specifically for scanners like
      this one that have no live TaskID/ExplorationID to attach to, and the
      updated task instructions for this ticket said to use that instead of
      `RecordFindingTx`. See `grype.Scanner.Report` / `grype.BuildFindings`.
- [x] Documented that Grype is a second opinion, not the primary SCA worker,
      and dedupe by package+CVE before recording if ticket 0001 already
      reported it for this scan run — see `grype.DedupeKey`'s doc comment
      (`grype/mapping.go`) for the exact key format and its caveats, since
      ticket 0001 and this ticket were implemented in parallel with no way to
      coordinate on it directly.
- [x] Hermetic test for the Grype-result → finding mapping — `grype.BuildFindings`
      in `grype/mapping_test.go`, against a fixed realistic sample of grype's
      `-o json` output; no process execution, network, or DB.
- [x] `go build ./...` and `go test ./grype/...` pass (verified in-worktree).

## Implementation notes

**Library vs. CLI (deviation from this ticket's original plan):** investigated
the library route first as asked. Landed on CLI subprocesses for both tools
instead — see the "Library vs. CLI" section of `grype/grype.go`'s package doc
comment for the full reasoning, in short:

- Measured cost: in a throwaway module, `go get github.com/anchore/syft &&
  go mod tidy` alone grew `go.sum` from this repo's 198 lines to 1609
  (`go.mod` 83 → 309), before Grype (which itself depends on Syft) was even
  added. That's a large, concrete increase in supply-chain surface — notable
  for a security product — for one second-opinion scanner, in a repo where
  this is one Go module shared by the whole server.
- Positioning: Syft's README calls itself "A CLI tool and Go library" and
  ships a maintained `syft/examples` library-usage directory. Grype's README
  calls itself only "A vulnerability scanner for container images and
  filesystems", ships no equivalent examples, and its usable entry points
  (`grype.LoadVulnerabilityDB`, `grype.VulnerabilityMatcher`, `grype/pkg.Provide`)
  require replicating a lot of CLI-shaped configuration (vulnerability DB
  distribution/install config, matcher setup, ignore rules) with nothing to
  verify it against here (no vulnerability DB on hand, no CI network budget
  to fetch one, no official example). Grype's own README instead documents
  its `-o json` CLI output as the stable integration point.

Both tools are shelled out to with a fixed argument list and no shell-built
strings (`grype/grype.go`'s `runCommand`), mirroring `server/fixer.go`'s
`runGit`. Wiring `grype.Scanner.Report` into an actual trigger (endpoint,
scheduled job, remediation pipeline) was left undone per this batch's task
instructions, for a reviewer to wire up once several of these scanner
tickets have landed.
