// Package checkov integrates the Checkov IaC policy scanner
// (github.com/bridgecrewio/checkov, Apache-2.0) into Fixpoint's external
// finding pipeline. See tickets/0004-checkov-iac.md.
//
// Checkov carries one of the largest IaC policy rule sets available
// (Terraform, CloudFormation, Kubernetes, Helm, Dockerfile, ...) and
// complements ticket 0001's Trivy IaC mode, which is broader but shallower.
//
// Run is this package's entry point: it checks whether a directory has any
// IaC files worth Checkov's (Python) cold-start cost, shells out to the
// checkov CLI if so, parses its JSON report, and records one
// db.ExternalFinding per failed check via db.RecordExternalFinding. Wiring
// Run into a specific trigger (a new endpoint, the remediation pipeline, a
// scheduled job) is deliberately left for later, once several of these
// scanner tickets have landed -- this package only needs to work correctly
// when called, not decide who calls it.
//
// Checkov is Python, not Go, so it is never vendored or imported as a
// dependency -- this package only ever shells out to a checkov binary
// assumed to already be on PATH wherever it runs. The upstream project also
// publishes an official bridgecrew/checkov Docker image; swapping to
// `docker run --rm -v <workDir>:/tf -w /tf bridgecrew/checkov -d . -o json`
// (roughly) instead would be a reasonable alternative in an environment with
// Docker-in-Docker but no Python toolchain, and would only require changing
// runCheckovBinary below -- not assumed here, since this environment doesn't
// guarantee that image is pullable.
package checkov

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/cilliers57/fixpoint/db"
)

// Worker is the db.RecordExternalFindingInput.Worker value every finding
// this package records carries.
const Worker = "checkov"

// VulnClass is the db.RecordExternalFindingInput.VulnClass value every
// finding this package records carries.
const VulnClass = "iac_misconfiguration"

// defaultCheckovBinary is the name this package resolves via PATH lookup
// (exec.CommandContext does the lookup). The ticket's integration notes
// assume checkov is already installed wherever this runs, not that this
// package installs or vendors it.
const defaultCheckovBinary = "checkov"

// checkovTimeout bounds a single checkov invocation. Checkov's Python
// startup plus its full policy set can be slow on larger repos, so this is
// generous on purpose. Mirrors server/fixer.go's fixerGitTimeout pattern:
// every subprocess call gets a fixed, deterministic ceiling.
const checkovTimeout = 5 * time.Minute

// Store is the subset of *db.DB this package needs. *db.DB satisfies it
// directly; tests substitute a fake so they never need a real Postgres
// connection.
type Store interface {
	RecordExternalFinding(ctx context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error)
}

// commandRunner executes the checkov CLI against workDir and returns its
// captured stdout (the JSON report). Production code uses
// runCheckovBinary(defaultCheckovBinary); tests substitute a fake function
// so they never need the real checkov binary installed.
type commandRunner func(ctx context.Context, workDir string) ([]byte, error)

// runCheckovBinary returns a commandRunner that shells out to binaryPath,
// mirroring server/fixer.go's runGit helper: exec.CommandContext with a
// fixed, deterministic argument list -- never a string-built shell command.
func runCheckovBinary(binaryPath string) commandRunner {
	return func(ctx context.Context, workDir string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, checkovTimeout)
		defer cancel()

		cmd := exec.CommandContext(ctx, binaryPath, "-d", workDir, "-o", "json")
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr

		if err := cmd.Run(); err != nil {
			// Checkov's CLI exits 1 whenever any check failed -- that's the
			// normal, expected case for us (it's the entire reason we're
			// running it), not a failure of the scan itself. Only treat
			// this as a real error when stdout didn't come back with
			// anything to parse.
			if stdout.Len() == 0 {
				return nil, fmt.Errorf("%s -d %s -o json: %w: %s", binaryPath, workDir, err, strings.TrimSpace(stderr.String()))
			}
		}
		return stdout.Bytes(), nil
	}
}

// Run is this package's entry point. It makes no subprocess call at all,
// and records zero findings, when workDir has nothing Checkov would check --
// avoiding its Python cold-start cost on repos with no IaC in them. It
// returns the number of findings recorded.
func Run(ctx context.Context, store Store, workDir, repoURL, commitSHA string) (int, error) {
	return run(ctx, store, workDir, repoURL, commitSHA, runCheckovBinary(defaultCheckovBinary))
}

// run is Run's implementation with an injectable commandRunner, so tests can
// exercise the full detect -> invoke -> parse -> record flow against a fixed
// fake instead of the real checkov binary.
func run(ctx context.Context, store Store, workDir, repoURL, commitSHA string, runner commandRunner) (int, error) {
	hasIaC, err := HasIaCFiles(workDir)
	if err != nil {
		return 0, fmt.Errorf("checkov: detect IaC files in %s: %w", workDir, err)
	}
	if !hasIaC {
		return 0, nil
	}

	raw, err := runner(ctx, workDir)
	if err != nil {
		return 0, fmt.Errorf("checkov: run: %w", err)
	}

	findings, err := ParseResults(raw, repoURL, commitSHA)
	if err != nil {
		return 0, fmt.Errorf("checkov: parse output: %w", err)
	}

	for _, f := range findings {
		if _, err := store.RecordExternalFinding(ctx, f); err != nil {
			return 0, fmt.Errorf("checkov: record finding %q: %w", f.Title, err)
		}
	}
	return len(findings), nil
}
