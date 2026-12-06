// Package trufflehog shells out to the TruffleHog binary
// (github.com/trufflesecurity/trufflehog) to find credentials that are not
// just pattern matches but verified live: TruffleHog calls the real
// provider's API (AWS, GitHub, Stripe, ...) before reporting a hit. See
// tickets/0003-trufflehog-secrets.md for the ticket this package implements.
//
// TruffleHog's detector engine isn't meant to be embedded as a stable Go
// library, so this package drives the compiled binary with a fixed argument
// list and parses its --json-lines stdout, the same shell-out shape
// server/fixer.go already uses for git/gh (see runGit there).
//
// Two entry points, both ending in the same db.RecordExternalFinding call
// per verified hit (Worker: "trufflehog", VulnClass: "hardcoded_secret"):
//
//   - Run scans a full git history (git file://<workDir>) — intended for a
//     freshly cloned target repo.
//   - RunDiff scans a working tree's on-disk state (staged/uncommitted
//     changes included) — intended to gate a commit before it happens.
//
// Wiring either entry point into a specific trigger (server/fixer.go's
// clone step, its pre-commit step, a scheduled job, ...) is left to a
// follow-up change; this package only needs a *db.DB (or anything shaped
// like one, see Recorder) and a directory to scan.
package trufflehog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/cilliers57/fixpoint/db"
)

// Worker is this package's db.RecordExternalFindingInput.Worker value,
// matching the 'trufflehog' value db/migrations/0019_external_findings.sql
// documents among the expected workers for the external_findings table.
const Worker = "trufflehog"

// VulnClass is the db.RecordExternalFindingInput.VulnClass every finding
// this package records uses.
const VulnClass = "hardcoded_secret"

// severity is applied to every finding this package records: TruffleHog
// only reports a hit at all (with --only-verified) because it independently
// confirmed the credential is live against the real provider, which this
// project treats as critical regardless of which provider or secret type.
const severity = "critical"

// BinaryName is the executable this package looks up on PATH by default.
const BinaryName = "trufflehog"

// Recorder is the subset of *db.DB this package needs. *db.DB satisfies it
// directly; tests use a fake so they never need a live Postgres connection.
type Recorder interface {
	RecordExternalFinding(ctx context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error)
}

// ScanTarget identifies the repository and checkout being scanned — the
// metadata every db.RecordExternalFindingInput needs that TruffleHog's own
// output doesn't reliably carry (RunDiff's filesystem scan has no notion of
// "repository" at all, and even Run's git scan may report a blob's
// introducing commit rather than the HEAD the caller cares about).
type ScanTarget struct {
	// WorkDir is the local path to scan: a git checkout for Run, any
	// working tree (clean or dirty) for RunDiff.
	WorkDir string
	// RepoURL and CommitSHA are copied onto every finding this scan
	// produces, unless a given hit's own source metadata is more precise
	// (see hit.commit).
	RepoURL   string
	CommitSHA string
}

// commandRunner abstracts process execution so unit tests never shell out to
// a real trufflehog binary — only a fake implementation runs in the tests
// that cover Run/RunDiff's control flow. The real-binary smoke test is
// gated behind exec.LookPath and exercises execCommandRunner directly.
type commandRunner func(ctx context.Context, binary string, args ...string) ([]byte, error)

// execCommandRunner is the real commandRunner, used outside of tests.
func execCommandRunner(ctx context.Context, binary string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("%s %s: %w: %s", binary, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Scanner runs the trufflehog binary and records verified hits through a
// Recorder. The zero value is ready to use against the real "trufflehog"
// binary on PATH.
type Scanner struct {
	// BinaryPath overrides the "trufflehog" binary looked up on PATH.
	BinaryPath string
	// run is overridden in tests with a fake that returns fixed
	// JSON-lines output instead of shelling out to a real binary.
	run commandRunner
}

// New returns a Scanner that shells out to the real "trufflehog" binary on
// PATH.
func New() *Scanner {
	return &Scanner{}
}

func (s *Scanner) binary() string {
	if s != nil && s.BinaryPath != "" {
		return s.BinaryPath
	}
	return BinaryName
}

func (s *Scanner) runner() commandRunner {
	if s != nil && s.run != nil {
		return s.run
	}
	return execCommandRunner
}

// Run scans target.WorkDir's full git history for verified, live secrets
// ("trufflehog git file://<workDir> --json --only-verified") and records
// one db.ExternalFinding per hit. Intended to run right after a target repo
// is cloned, before any remediation edits start.
func (s *Scanner) Run(ctx context.Context, rec Recorder, target ScanTarget) ([]*db.ExternalFinding, error) {
	out, err := s.runner()(ctx, s.binary(), "git", "file://"+target.WorkDir, "--json", "--only-verified")
	if err != nil {
		return nil, fmt.Errorf("trufflehog git scan: %w", err)
	}
	return s.record(ctx, rec, target, out)
}

// RunDiff scans target.WorkDir's on-disk state — including staged and
// uncommitted changes, unlike Run's full-history git scan — for verified,
// live secrets ("trufflehog filesystem <workDir> --json --only-verified").
// It is meant to gate a commit before it happens: a verified hit here
// should block that commit rather than let it proceed. RunDiff does not
// itself block anything; the caller decides what to do with a nonempty
// result.
func (s *Scanner) RunDiff(ctx context.Context, rec Recorder, target ScanTarget) ([]*db.ExternalFinding, error) {
	out, err := s.runner()(ctx, s.binary(), "filesystem", target.WorkDir, "--json", "--only-verified")
	if err != nil {
		return nil, fmt.Errorf("trufflehog filesystem scan: %w", err)
	}
	return s.record(ctx, rec, target, out)
}

// record parses out (TruffleHog's --json-lines stdout) and calls
// rec.RecordExternalFinding once per verified hit. It keeps going after an
// individual recording failure so one bad write doesn't discard every other
// verified secret in the same scan, joining every such error into the
// returned error.
func (s *Scanner) record(ctx context.Context, rec Recorder, target ScanTarget, out []byte) ([]*db.ExternalFinding, error) {
	inputs, err := ParseVerifiedHits(out, target.RepoURL, target.CommitSHA)
	if err != nil {
		return nil, err
	}
	results := make([]*db.ExternalFinding, 0, len(inputs))
	var errs []error
	for _, in := range inputs {
		f, err := rec.RecordExternalFinding(ctx, in)
		if err != nil {
			errs = append(errs, fmt.Errorf("record finding %q: %w", in.Title, err))
			continue
		}
		results = append(results, f)
	}
	if len(errs) > 0 {
		return results, errors.Join(errs...)
	}
	return results, nil
}
