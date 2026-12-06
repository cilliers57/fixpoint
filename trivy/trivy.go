// Package trivy shells out to the trivy binary (aquasecurity/trivy,
// Apache-2.0, https://github.com/aquasecurity/trivy) and turns its JSON
// output into db.ExternalFinding rows, one per result, via
// db.RecordExternalFinding (db/external_findings.go) — ticket 0001 of the
// external-scanner integration batch described in
// tickets/0001-trivy-sca-iac-secrets.md.
//
// This package only produces external_findings rows; it never creates a
// ticket itself. server/ticket_sync.go's TicketSync.step() already polls
// external_findings every 10s and opens one ticket per row, idempotently,
// via db.CreateTicketForExternalFinding — that plumbing exists and is
// tested independently of this package.
//
// Trivy runs in three independent modes against the same working
// directory: vulnerable dependencies (SCA), IaC misconfigurations, and
// hardcoded secrets. Scan runs all three and keeps going even if one mode's
// invocation fails — a Terraform-less checkout legitimately produces zero
// "config" results, and one mode's trouble should never hide findings the
// other two already produced.
package trivy

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/cilliers57/fixpoint/db"
)

// Worker is the db.RecordExternalFindingInput.Worker value every finding
// this package records carries.
const Worker = "trivy"

// VulnClass values this package records, one per trivy scan mode.
const (
	VulnClassDependency = "vulnerable_dependency" // trivy fs --scanners vuln
	VulnClassIaC        = "iac_misconfiguration"  // trivy config
	VulnClassSecret     = "hardcoded_secret"      // trivy fs --scanners secret
)

// CommandFunc runs one trivy invocation against dir with args and returns
// its stdout (trivy's JSON report) or an error. Exec is the real
// implementation, used by default; tests inject a fake so neither the
// parsing/mapping logic nor Scan's mode orchestration ever launches a real
// process. Mirrors server/fixer.go's runGit: a fixed, package-built
// argument list, never a caller- or output-built shell string.
type CommandFunc func(ctx context.Context, binary, dir string, args ...string) ([]byte, error)

// Exec runs binary via os/exec, confined to dir, with stdout and stderr
// kept separate so anything trivy writes to stderr (progress, a DB-update
// notice) can never corrupt the JSON report read from stdout.
func Exec(ctx context.Context, binary, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("%s %s: %w: %s", binary, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Options configures one Scan call.
type Options struct {
	// WorkDir is the filesystem path — a git checkout, typically the same
	// one server/fixer.go clones for a ticket's target repo — that trivy
	// scans. Required.
	WorkDir string
	// RepoURL and CommitSHA are passed through to every db.ExternalFinding
	// this scan records; trivy itself has no notion of either.
	RepoURL   string
	CommitSHA string

	// Binary is the trivy executable to invoke; defaults to "trivy",
	// resolved against PATH by os/exec. Set it to an absolute path when the
	// caller's PATH may not include it.
	Binary string
	// Run executes one trivy invocation; defaults to Exec. Tests set this
	// to a fake so Scan never launches a real process.
	Run CommandFunc
}

// ModeResult is Scan's outcome for one of trivy's three scan modes.
type ModeResult struct {
	// Mode is "vuln", "config", or "secret".
	Mode string
	// Findings is the number of this mode's results successfully recorded
	// via db.RecordExternalFinding.
	Findings int
	// Err is this mode's own failure — running trivy, parsing its output,
	// or recording a result — if any. A non-nil Err here does not stop the
	// other modes; see Scan's doc comment.
	Err error
}

// recorder is the part of *db.DB this package calls. *db.DB satisfies it
// automatically; tests substitute a fake so Scan's mode orchestration
// (dispatch, continuing past one mode's failure, ModeResult aggregation) is
// exercised without a real Postgres connection.
type recorder interface {
	RecordExternalFinding(ctx context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error)
}

// scanMode pairs one trivy invocation with the parser for its JSON report.
type scanMode struct {
	name  string
	args  []string
	parse func(data []byte, repoURL, commitSHA string) ([]db.RecordExternalFindingInput, error)
}

// modes lists trivy's three invocations, run independently by Scan. The
// scan target is always "." with the process's working directory set to
// opts.WorkDir (cmd.Dir in Exec) — the same "confine via cmd.Dir" shape as
// server/fixer.go's runGit — rather than interpolating opts.WorkDir into
// the argument list.
func modes() []scanMode {
	return []scanMode{
		{name: "vuln", args: []string{"fs", "--scanners", "vuln", "--format", "json", "."}, parse: parseVulnReport},
		{name: "config", args: []string{"config", "--format", "json", "."}, parse: parseConfigReport},
		{name: "secret", args: []string{"fs", "--scanners", "secret", "--format", "json", "."}, parse: parseSecretReport},
	}
}

// Scan is this package's entry point: it runs trivy's three scan modes
// against opts.WorkDir, parses each mode's JSON report, and calls
// d.RecordExternalFinding once per result (db/external_findings.go), with
// Worker "trivy" and VulnClass set per mode.
//
// Each mode runs independently: one mode's own failure (trivy exits
// non-zero, its output doesn't parse, or a given result fails to record) is
// reported in that mode's ModeResult.Err but never stops the remaining
// modes from running and reporting their own findings. Scan's own error
// return is non-nil only when every mode failed to run or parse at all —
// i.e. nothing could be scanned, typically because the trivy binary itself
// is missing or unusable.
func Scan(ctx context.Context, d recorder, opts Options) ([]ModeResult, error) {
	binary := opts.Binary
	if binary == "" {
		binary = "trivy"
	}
	run := opts.Run
	if run == nil {
		run = Exec
	}

	all := modes()
	results := make([]ModeResult, 0, len(all))
	anyRan := false
	for _, m := range all {
		res := ModeResult{Mode: m.name}
		out, err := run(ctx, binary, opts.WorkDir, m.args...)
		if err != nil {
			res.Err = fmt.Errorf("run: %w", err)
			results = append(results, res)
			continue
		}
		items, err := m.parse(out, opts.RepoURL, opts.CommitSHA)
		if err != nil {
			res.Err = fmt.Errorf("parse output: %w", err)
			results = append(results, res)
			continue
		}
		anyRan = true
		for _, in := range items {
			if _, recErr := d.RecordExternalFinding(ctx, in); recErr != nil {
				res.Err = fmt.Errorf("record %q: %w", in.Title, recErr)
				continue
			}
			res.Findings++
		}
		results = append(results, res)
	}
	if !anyRan {
		return results, fmt.Errorf("trivy: all scan modes failed to run")
	}
	return results, nil
}
