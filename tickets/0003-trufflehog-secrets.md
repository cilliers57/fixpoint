# 0003 — TruffleHog: verified secrets detection

**Status:** Ready
**Priority:** P1
**Category:** Secrets detection
**Effort:** Low
**License:** AGPL-3.0 (same license family as Fixpoint/Fixpoint itself — no friction)
**Upstream:** https://github.com/trufflesecurity/trufflehog

## Description

Scans git history/filesystem for credentials, then — distinct from regex-only
scanners — actively calls the real provider's API (AWS, GitHub, Stripe, etc.) to
confirm a candidate secret is still live before reporting it. This matches Fixpoint's
own "verified finding with evidence" bar more closely than any other secrets tool
researched: a hit here is not a guess.

## Why this tool

Verification-first design fits this project's existing finding philosophy. Also
doubles as a safety gate: run on the remediation agent's own diff before
`server/fixer.go` commits, to catch the agent echoing or inventing a credential
before it ever reaches a push.

## Acceptance criteria

- [ ] `trufflehog git file://<workDir> --json --only-verified` runs as a subprocess
      right after `server/fixer.go` clones a target repo, before `RunFixer` starts
      editing (deterministic Go code calling it, not an agent tool — `RunFixer`
      deliberately withholds Bash from the LLM; this has to live in the harness).
- [ ] Each verified hit maps to a new finding (`agent.FindingRecorder.Record` or
      `db.AddFinding`, whichever existing path fits) with
      `VulnClass: "hardcoded_secret"`, riding the existing ticketing pipeline.
- [ ] Second call site: re-run against the agent's own staged diff immediately
      before the commit/push step in `server/fixer.go`. A verified hit here blocks
      that commit and routes to the existing human-escalation path instead of
      pushing — do not let the remediation pipeline auto-commit a live credential.
- [ ] Hermetic test covering both call sites using a fixture repo/diff with a known
      (non-functional, clearly fake) secret pattern — no real network calls in CI.
- [ ] `go build ./...` and the full relevant test packages pass.

## Integration notes

TruffleHog's detector engine isn't meant to be embedded as a stable library —
shell out to the compiled binary with a fixed argument list, same pattern
`server/fixer.go` already uses for git/gh.
