// Package grype runs Syft and Grype as external CLI subprocesses to build a
// CycloneDX SBOM for a repository checkout and scan it for vulnerable
// dependencies, reporting each result via db.RecordExternalFinding with
// Worker="grype" (ticket 0002 of the OSS-tool integration batch -- see
// Anchore's own repos, both Apache-2.0: github.com/anchore/grype,
// github.com/anchore/syft). Anchore's vulnerability data is sourced
// independently of ticket 0001's Trivy, so this is a genuine second opinion.
//
// # Library vs. CLI
//
// The ticket asked us to try the Go library APIs
// (github.com/anchore/syft, github.com/anchore/grype) in-process first, and
// fall back to CLI subprocesses only if that turned out impractical. We did
// try that, and landed on CLI subprocesses for both tools -- not as a guess,
// but for two concrete things found during that investigation:
//
//  1. Dependency weight, measured, in this specific repo. This repo is one Go
//     module shared by the whole server. In a throwaway module, `go get
//     github.com/anchore/syft && go mod tidy` alone (Grype not even added
//     yet, and Grype itself depends on Syft) grew go.sum from this repo's
//     current 198 lines to 1609, and go.mod from 83 to 309 -- pulling in
//     cloud SDKs, OpenTelemetry exporters, an SSH client, go-git, Docker
//     distribution, and dozens of per-ecosystem cataloger dependencies that
//     nothing else in this server needs. That's a large, measured increase
//     in supply-chain surface -- notable for a security product -- for one
//     "second opinion" scanner, with real version-conflict risk against this
//     repo's already-pinned deps (aws-sdk-go-v2, x/crypto, x/net, ...).
//  2. How each project positions itself. Syft's README calls itself "A CLI
//     tool and Go library" and ships a maintained syft/examples directory
//     with the exact library calls this package would need (syft.GetSource,
//     syft.CreateSBOM, format.Encode) -- genuinely meant for embedding.
//     Grype's README calls itself only "A vulnerability scanner for
//     container images and filesystems", ships no equivalent examples
//     directory, and its would-be entry points (grype.LoadVulnerabilityDB,
//     grype.VulnerabilityMatcher.FindMatches, grype/pkg.Provide) require
//     correctly replicating a lot of CLI-shaped configuration (vulnerability
//     DB distribution/installation config, matcher setup, EOL tracking,
//     exclusion/ignore rules) with no official example to check against --
//     and no way to exercise any of it for real in this task (no
//     vulnerability DB on hand, and downloading Anchore's is not something
//     to do unattended). Grype's own README instead documents its JSON
//     output as the stable integration point (`grype sbom:./sbom.json`,
//     `cat ./sbom.json | grype`), which is what this package (and
//     presumably ticket 0001's Trivy integration) relies on instead.
//
// So both tools run as subprocesses here, mirroring server/fixer.go's runGit
// pattern (exec.CommandContext, fixed argument lists, no shell-built
// strings): Syft generates the SBOM, Grype scans it. See Document and
// BuildFindings (mapping.go) for how Grype's `-o json` shape becomes a
// db.RecordExternalFindingInput; that mapping is unit-tested against a fixed
// realistic sample with no process execution, network, or DB at all.
package grype

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cilliers57/fixpoint/db"
)

const (
	defaultSyftPath  = "syft"
	defaultGrypePath = "grype"
)

// commandRunner executes one external command with the given stdin (nil for
// none) and arguments, returning its stdout. It exists so tests can swap in
// a fake and exercise Scanner's orchestration -- argument construction,
// stdin wiring, error propagation -- without the real syft/grype binaries.
type commandRunner func(ctx context.Context, path string, stdin []byte, args ...string) ([]byte, error)

// runCommand is the production commandRunner: a deterministic subprocess
// call with a fixed argument list, same shape as server/fixer.go's runGit.
func runCommand(ctx context.Context, path string, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", filepath.Base(path), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Scanner runs Syft (SBOM generation) and Grype (SBOM vulnerability
// scanning). Its zero value is usable: SyftPath/GrypePath default to "syft"
// and "grype" (resolved against PATH, like any bare exec.Command name), and
// a nil run defaults to the real runCommand. NewScanner spells that out
// explicitly; constructing a Scanner{} literal directly works just as well.
type Scanner struct {
	// SyftPath and GrypePath are the binaries to invoke. Override with an
	// absolute path if the server process's PATH doesn't include them.
	SyftPath  string
	GrypePath string

	// run is swapped for a fake in tests; see commandRunner.
	run commandRunner
}

// NewScanner returns a Scanner configured to invoke "syft" and "grype" from
// PATH.
func NewScanner() *Scanner {
	return &Scanner{SyftPath: defaultSyftPath, GrypePath: defaultGrypePath, run: runCommand}
}

func (s *Scanner) runner() commandRunner {
	if s.run != nil {
		return s.run
	}
	return runCommand
}

func (s *Scanner) syftPath() string {
	if s.SyftPath != "" {
		return s.SyftPath
	}
	return defaultSyftPath
}

func (s *Scanner) grypePath() string {
	if s.GrypePath != "" {
		return s.GrypePath
	}
	return defaultGrypePath
}

// GenerateSBOM runs `syft <workDir> -o cyclonedx-json` and returns the
// resulting CycloneDX JSON SBOM bytes. workDir is passed as a plain
// argument (not as the subprocess's working directory), so it may be
// relative to the caller's own working directory or absolute.
func (s *Scanner) GenerateSBOM(ctx context.Context, workDir string) ([]byte, error) {
	out, err := s.runner()(ctx, s.syftPath(), nil, workDir, "-o", "cyclonedx-json")
	if err != nil {
		return nil, fmt.Errorf("syft sbom generation for %s: %w", workDir, err)
	}
	return out, nil
}

// ScanSBOM runs `grype -o json`, piping sbomJSON to its stdin (the
// documented `cat ./sbom.json | grype` form), and decodes the result.
func (s *Scanner) ScanSBOM(ctx context.Context, sbomJSON []byte) (*Document, error) {
	out, err := s.runner()(ctx, s.grypePath(), sbomJSON, "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("grype sbom scan: %w", err)
	}
	var doc Document
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, fmt.Errorf("grype sbom scan: parsing json output: %w", err)
	}
	return &doc, nil
}

// ReportInput configures one Report call.
type ReportInput struct {
	// WorkDir is the repository checkout Syft generates the SBOM from.
	WorkDir string
	// RepoURL and CommitSHA are attached to every finding recorded.
	RepoURL, CommitSHA string
	// AlreadyReported keys findings this scan run already recorded under a
	// different worker (see DedupeKey). May be nil.
	AlreadyReported map[string]bool
}

// Report runs Syft + Grype against in.WorkDir and calls
// db.RecordExternalFinding once per surviving match (see BuildFindings). It
// returns how many findings it recorded; on a mid-loop recording error, that
// count reflects what was recorded before the failure.
//
// With the production Scanner (NewScanner), Report needs a real syft and
// grype binary plus a live *db.DB. grype_test.go's TestScannerReport instead
// fakes the commandRunner (no real binaries needed) and talks to a real
// Postgres gated by db.SkipPGUnavailable, matching how every other
// DB-touching test in this repo degrades when no database is configured.
// GenerateSBOM/ScanSBOM's subprocess orchestration and BuildFindings' pure
// mapping each also have their own fully hermetic tests needing neither
// binaries nor a database (see grype_test.go and mapping_test.go).
func (s *Scanner) Report(ctx context.Context, d *db.DB, in ReportInput) (int, error) {
	sbomJSON, err := s.GenerateSBOM(ctx, in.WorkDir)
	if err != nil {
		return 0, err
	}
	doc, err := s.ScanSBOM(ctx, sbomJSON)
	if err != nil {
		return 0, err
	}

	findings := BuildFindings(doc, in.RepoURL, in.CommitSHA, in.AlreadyReported)
	var recorded int
	for _, f := range findings {
		if _, err := d.RecordExternalFinding(ctx, f); err != nil {
			return recorded, fmt.Errorf("recording grype finding %q: %w", f.Title, err)
		}
		recorded++
	}
	return recorded, nil
}
