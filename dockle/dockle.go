// Package dockle integrates goodwithtech/dockle (Apache-2.0), a small
// static Go binary that lints a built container image against Docker/CIS
// best-practice benchmarks -- unnecessary root user, missing HEALTHCHECK,
// secrets baked into image layers. It is deliberately narrow: not a CVE
// scanner (tickets 0001/0002 cover that), just "was this image built
// sensibly".
//
// Scan is the package's entry point: it shells out to
// `dockle --format json <image>`, parses the report, and records one
// db.ExternalFinding per actionable result via db.RecordExternalFinding
// (db/external_findings.go) -- NOT db.RecordFindingTx/db.RecordFindingInput
// (db/finding_traffic.go), which is for FIXPOINT's own live pentest
// exploration graph and needs a real TaskID/ExplorationID this package
// never has. server/ticket_sync.go already polls external_findings every
// 10s and turns each row into a ticket on its own
// (db.CreateTicketForExternalFinding, idempotent); this package only ever
// writes findings, never tickets.
//
// Dockle lints an already-built image, not a Dockerfile. Building that
// image is left to the caller (CI step, the fixer pipeline, ...) -- Scan
// only checks that the target checkout has a Dockerfile at all
// (HasDockerfile) before it bothers running, since without one there is
// nothing in this repo for the ticket to be about.
package dockle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cilliers57/fixpoint/db"
)

// Worker and VulnClassContainerMisconfiguration are the exact
// db.RecordExternalFindingInput.Worker / VulnClass values this package
// reports, per ticket 0005.
const (
	Worker                             = "dockle"
	VulnClassContainerMisconfiguration = "container_misconfiguration"
)

// ErrImageRequired is returned by Scan when cfg.WorkDir has a Dockerfile
// (so Scan intends to actually run dockle) but cfg.Image was left blank.
var ErrImageRequired = errors.New("dockle: Config.Image is required")

// CommandRunner executes bin with args and returns its stdout. Production
// code uses Exec; tests inject a fake so this package's suite never needs
// the real dockle binary installed (see the one test that does,
// TestDockleBinarySmoke, gated behind exec.LookPath("dockle")).
type CommandRunner func(ctx context.Context, bin string, args ...string) ([]byte, error)

// Exec is the default CommandRunner: exec.CommandContext with a fixed,
// deterministic argument list, mirroring server/fixer.go's runGit helper --
// never a string-built shell command.
func Exec(ctx context.Context, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, fmt.Errorf("%s %s: %w: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(string(exitErr.Stderr)))
		}
		return nil, fmt.Errorf("%s %s: %w", bin, strings.Join(args, " "), err)
	}
	return out, nil
}

// Recorder is the subset of *db.DB this package needs: recording one
// external finding at a time. A real *db.DB satisfies it automatically;
// tests inject a fake so recording findings never needs a live database
// either -- this package's whole suite (besides TestDockleBinarySmoke) runs
// with no subprocess and no network call.
type Recorder interface {
	RecordExternalFinding(ctx context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error)
}

// Config configures one Scan call.
type Config struct {
	// WorkDir is the repo checkout being scanned. Scan only runs dockle
	// when it contains a Dockerfile (HasDockerfile); building an image
	// from it is out of scope for this package (see package doc).
	WorkDir string
	// Image is the already-built image reference/tag for dockle to lint.
	// Required whenever WorkDir has a Dockerfile.
	Image string
	// DockleBin overrides the binary name/path; defaults to "dockle",
	// resolved on PATH.
	DockleBin string
	// RepoURL and CommitSHA are forwarded verbatim into every finding Scan
	// records.
	RepoURL, CommitSHA string
	// Runner overrides how the dockle binary is invoked; defaults to Exec.
	Runner CommandRunner
}

// HasDockerfile reports whether workDir contains a Dockerfile -- the only
// condition under which Scan actually runs dockle (see package doc).
func HasDockerfile(workDir string) bool {
	info, err := os.Stat(filepath.Join(workDir, "Dockerfile"))
	return err == nil && !info.IsDir()
}

// Scan runs dockle against cfg.Image and records one db.ExternalFinding per
// actionable result via store.RecordExternalFinding (Worker: "dockle",
// VulnClass: "container_misconfiguration"). It returns (nil, nil) without
// running dockle at all when cfg.WorkDir has no Dockerfile.
//
// On a recording error partway through, Scan returns the findings it had
// already recorded alongside the error, rather than silently dropping them.
func Scan(ctx context.Context, store Recorder, cfg Config) ([]*db.ExternalFinding, error) {
	if !HasDockerfile(cfg.WorkDir) {
		return nil, nil
	}
	if strings.TrimSpace(cfg.Image) == "" {
		return nil, ErrImageRequired
	}

	bin := cfg.DockleBin
	if bin == "" {
		bin = "dockle"
	}
	run := cfg.Runner
	if run == nil {
		run = Exec
	}

	out, err := run(ctx, bin, "--format", "json", cfg.Image)
	if err != nil {
		return nil, fmt.Errorf("dockle: run: %w", err)
	}

	inputs, err := ParseReport(out, cfg.RepoURL, cfg.CommitSHA)
	if err != nil {
		return nil, fmt.Errorf("dockle: %w", err)
	}

	results := make([]*db.ExternalFinding, 0, len(inputs))
	for _, in := range inputs {
		f, err := store.RecordExternalFinding(ctx, in)
		if err != nil {
			return results, fmt.Errorf("dockle: record finding %q: %w", in.Title, err)
		}
		results = append(results, f)
	}
	return results, nil
}

// dockleDetail is one entry in dockle's report: one check's result.
type dockleDetail struct {
	Code   string   `json:"code"`
	Title  string   `json:"title"`
	Level  string   `json:"level"`
	Alerts []string `json:"alerts"`
}

// dockleReport is dockle's documented `--format json` shape: a single
// object with a "details" array (plus a "summary" this package has no use
// for and so doesn't bother declaring).
type dockleReport struct {
	Details []dockleDetail `json:"details"`
}

// ParseReport parses raw dockle --format json output into the
// db.RecordExternalFindingInput values it describes, without touching a
// database or a process -- the hermetic half of Scan, and the part this
// package's tests exercise directly against a fixed sample.
func ParseReport(raw []byte, repoURL, commitSHA string) ([]db.RecordExternalFindingInput, error) {
	details, err := parseDockleDetails(raw)
	if err != nil {
		return nil, fmt.Errorf("unmarshal dockle report: %w", err)
	}
	return findingsFromDetails(details, repoURL, commitSHA), nil
}

// parseDockleDetails accepts dockle's documented {"details": [...]} object
// shape and also a bare JSON array of the same detail objects, in case a
// dockle version/flag combination emits that instead -- cheap to support,
// and avoids a brittle failure over a wrapper-vs-bare-array difference that
// doesn't change what a finding actually is.
func parseDockleDetails(raw []byte) ([]dockleDetail, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var bare []dockleDetail
		if err := json.Unmarshal(trimmed, &bare); err != nil {
			return nil, err
		}
		return bare, nil
	}
	var report dockleReport
	if err := json.Unmarshal(trimmed, &report); err != nil {
		return nil, err
	}
	return report.Details, nil
}

func findingsFromDetails(details []dockleDetail, repoURL, commitSHA string) []db.RecordExternalFindingInput {
	out := make([]db.RecordExternalFindingInput, 0, len(details))
	for _, d := range details {
		sev := severityForLevel(d.Level)
		if sev == "" {
			continue // PASS/SKIP (or an unrecognized level): nothing actionable
		}
		alerts := d.Alerts
		if len(alerts) == 0 {
			alerts = []string{d.Title}
		}
		for _, alert := range alerts {
			out = append(out, db.RecordExternalFindingInput{
				Worker:    Worker,
				VulnClass: VulnClassContainerMisconfiguration,
				Title:     titleForDetail(d),
				Severity:  sev,
				Summary:   d.Title,
				Evidence:  alert,
				RepoURL:   repoURL,
				CommitSHA: commitSHA,
				Metadata:  metadataForDetail(d),
			})
		}
	}
	return out
}

func titleForDetail(d dockleDetail) string {
	if d.Code == "" {
		return d.Title
	}
	if d.Title == "" {
		return d.Code
	}
	return d.Code + ": " + d.Title
}

func metadataForDetail(d dockleDetail) json.RawMessage {
	b, err := json.Marshal(struct {
		Code  string `json:"code"`
		Level string `json:"level"`
	}{Code: d.Code, Level: d.Level})
	if err != nil {
		return nil
	}
	return b
}

// severityForLevel maps dockle's check levels to this project's ticket
// severities (db.validTicketSeverity): FATAL is a concrete, serious
// violation (critical), WARN a real but less severe one (medium), INFO a
// best-practice note (low). PASS and SKIP -- and anything unrecognized --
// report "" so the caller skips them: there is nothing to action.
func severityForLevel(level string) string {
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "FATAL":
		return "critical"
	case "WARN", "WARNING":
		return "medium"
	case "INFO":
		return "low"
	default:
		return ""
	}
}
