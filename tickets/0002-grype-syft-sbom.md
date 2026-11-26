# 0002 — Grype + Syft: second-opinion SCA + SBOM generation

**Status:** Ready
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

- [ ] Syft generates a CycloneDX SBOM for the same checkout ticket 0001 scans,
      called in-process (library, not CLI).
- [ ] Grype scans that SBOM (or the directory directly) in-process, also as a
      library call.
- [ ] Results map to `db.RecordFindingInput{Worker: "grype", VulnClass:
      "vulnerable_dependency"}` via `db.RecordFindingTx`, same path as 0001.
- [ ] Document (code comment, not a new doc) that Grype is a second opinion, not the
      primary SCA worker — don't open two tickets for the same CVE on the same
      dependency; dedupe by package+CVE before calling `RecordFindingTx` if ticket
      0001 already reported it for this scan run.
- [ ] Hermetic test for the Grype-result → `Finding` mapping.
- [ ] `go build ./...` and the full relevant test packages pass.

## Integration notes

Both ship Go APIs intended for embedding (`anchore/syft/syft`,
`anchore/grype/grype`) — prefer these over shelling out to the CLIs.
