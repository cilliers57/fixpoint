// Package scanner holds standalone external-scanner integrations: each one
// shells out to a real CLI tool, parses that tool's own report format, and
// records what it finds via db.RecordExternalFinding (db/external_findings.go)
// -- the same shape server/ticket_sync.go already polls into tickets every
// 10s. These are independent of FIXPOINT's own live pentest exploration graph
// (db.RecordFindingTx, db/finding_traffic.go): there is no
// TaskID/ExplorationID here, and none is needed.
package schemathesis

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cilliers57/fixpoint/db"
)

// Sentinel errors, house style (db/tickets.go, db/external_findings.go):
// returned bare when there's no extra context, wrapped with
// fmt.Errorf("%w: ...", ErrX) when there is.
var (
	ErrSchemathesisSchemaRequired = errors.New("schemathesis: schema path or URL is required")
	ErrSchemathesisRun            = errors.New("schemathesis: run failed")
	ErrSchemathesisReportInvalid  = errors.New("schemathesis: invalid report")
)

// defaultSchemathesisTimeout bounds a run when SchemathesisConfig.Timeout is
// left at zero. Fuzzing even a small schema can take a while: generous by
// design, not a tight per-request budget.
const defaultSchemathesisTimeout = 10 * time.Minute

// FindingRecorder is the one method this package needs from *db.DB, narrowed
// to an interface so tests can supply an in-memory fake instead of a live
// Postgres connection. *db.DB satisfies this with no changes on its side;
// production callers just pass their *db.DB straight through.
type FindingRecorder interface {
	RecordExternalFinding(ctx context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error)
}

// SchemathesisConfig configures one "schemathesis run" invocation.
type SchemathesisConfig struct {
	// SchemaPathOrURL is the OpenAPI or GraphQL schema to fuzz against -- a
	// local file path or a URL schemathesis can fetch. Locating or
	// generating a schema for the target under test is the caller's
	// responsibility (tickets/0009-schemathesis-api-fuzzing.md's
	// "Integration notes" -- explicitly out of scope here).
	SchemaPathOrURL string

	// BinaryPath overrides the "schemathesis" executable resolved from PATH.
	BinaryPath string

	// ReportDir is the directory the JUnit report is written into. Empty
	// creates a fresh temp dir for the run and removes it afterward.
	ReportDir string

	// ExtraArgs are appended verbatim after the fixed "run <schema>
	// --junit-xml <path>" arguments -- e.g. ["--checks", "all"],
	// ["--header", "Authorization: Bearer ..."], rate limiting, auth
	// workflows, etc. Left to the caller: this package makes no
	// assumptions about what a given target needs.
	ExtraArgs []string

	// Timeout bounds the whole subprocess run. Zero means
	// defaultSchemathesisTimeout.
	Timeout time.Duration

	// RepoURL and CommitSHA are stamped onto every finding this run
	// produces, so a ticket created from one (server/ticket_sync.go) can be
	// traced back to the commit the schema under test corresponds to.
	RepoURL, CommitSHA string
}

// commandRunner is the subprocess seam tests replace with a fake -- mirrors
// server/fixer.go's runGit: exec.CommandContext, a fixed argument list, no
// string-built shell command.
type commandRunner func(ctx context.Context, binaryPath string, args []string) error

// RunSchemathesis runs "schemathesis run <schema> --junit-xml <report>"
// against cfg.SchemaPathOrURL, parses the resulting JUnit report, and calls
// rec.RecordExternalFinding once per falsifying example (Worker:
// "schemathesis", VulnClass: "api_contract_violation"). An empty result
// slice with a nil error is the normal outcome of a clean run -- most
// invocations should find nothing, and that is success, not an error.
func RunSchemathesis(ctx context.Context, rec FindingRecorder, cfg SchemathesisConfig) ([]*db.ExternalFinding, error) {
	return runSchemathesis(ctx, rec, cfg, execSchemathesis)
}

func runSchemathesis(ctx context.Context, rec FindingRecorder, cfg SchemathesisConfig, run commandRunner) ([]*db.ExternalFinding, error) {
	schema := strings.TrimSpace(cfg.SchemaPathOrURL)
	if schema == "" {
		return nil, ErrSchemathesisSchemaRequired
	}
	binary := cfg.BinaryPath
	if binary == "" {
		binary = "schemathesis"
	}

	reportDir := cfg.ReportDir
	if reportDir == "" {
		dir, err := os.MkdirTemp("", "schemathesis-report-*")
		if err != nil {
			return nil, fmt.Errorf("%w: create report dir: %v", ErrSchemathesisRun, err)
		}
		defer os.RemoveAll(dir)
		reportDir = dir
	}
	reportPath := filepath.Join(reportDir, "junit.xml")

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultSchemathesisTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := append([]string{"run", schema, "--junit-xml", reportPath}, cfg.ExtraArgs...)
	runErr := run(runCtx, binary, args)
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			return nil, fmt.Errorf("%w: %v", ErrSchemathesisRun, runErr)
		}
		// "schemathesis run" exits non-zero when it finds falsifying
		// examples -- its normal "there are failures" status, not a broken
		// invocation. Whether it still wrote a report (checked next)
		// decides which this was.
	}

	data, err := os.ReadFile(reportPath)
	if err != nil {
		if runErr != nil {
			return nil, fmt.Errorf("%w: %v (no report written: %v)", ErrSchemathesisRun, runErr, err)
		}
		return nil, fmt.Errorf("%w: read report: %v", ErrSchemathesisRun, err)
	}

	failures, err := parseSchemathesisJUnitReport(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSchemathesisReportInvalid, err)
	}

	findings := make([]*db.ExternalFinding, 0, len(failures))
	for _, f := range failures {
		ef, err := rec.RecordExternalFinding(ctx, schemathesisFindingInput(f, cfg.RepoURL, cfg.CommitSHA))
		if err != nil {
			return findings, fmt.Errorf("schemathesis: record finding for %q: %w", f.Operation, err)
		}
		findings = append(findings, ef)
	}
	return findings, nil
}

// execSchemathesis is the real commandRunner, mirroring server/fixer.go's
// runGit: exec.CommandContext with a fixed argument list, combined output
// folded into the error so a genuine failure is still legible.
func execSchemathesis(ctx context.Context, binaryPath string, args []string) error {
	cmd := exec.CommandContext(ctx, binaryPath, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return fmt.Errorf("%w: %s", exitErr, strings.TrimSpace(string(out)))
		}
		return err
	}
	return nil
}

// --- JUnit report parsing ---------------------------------------------------

// junitTestSuites et al. model just enough of the JUnit XML shape
// Schemathesis's "--junit-xml" report writes: one <testsuite> holding one
// <testcase> per API operation. A failing operation carries a <failure> (or
// <error>) element whose body is the same human-readable falsifying-example
// text schemathesis prints on the terminal -- the specific request that
// triggered it and the unexpected response -- rather than a separate
// structured field, so that body is what we keep as Evidence.
type junitTestSuites struct {
	XMLName    xml.Name         `xml:"testsuites"`
	TestSuites []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name      string          `xml:"name,attr"`
	TestCases []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	Name     string         `xml:"name,attr"`
	Failures []junitOutcome `xml:"failure"`
	Errors   []junitOutcome `xml:"error"`
}

type junitOutcome struct {
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

// schemathesisFailure is one falsifying example reported for one API
// operation.
type schemathesisFailure struct {
	Operation string // JUnit testcase name, e.g. "GET /orders/{order_id}"
	Detail    string // the request that triggered it + the unexpected response
}

func parseSchemathesisJUnitReport(data []byte) ([]schemathesisFailure, error) {
	var suites junitTestSuites
	if err := xml.Unmarshal(data, &suites); err != nil {
		return nil, fmt.Errorf("unmarshal junit xml: %w", err)
	}
	var out []schemathesisFailure
	for _, suite := range suites.TestSuites {
		for _, tc := range suite.TestCases {
			for _, outcome := range tc.Failures {
				out = append(out, schemathesisFailure{Operation: tc.Name, Detail: junitOutcomeDetail(outcome)})
			}
			for _, outcome := range tc.Errors {
				out = append(out, schemathesisFailure{Operation: tc.Name, Detail: junitOutcomeDetail(outcome)})
			}
		}
	}
	return out, nil
}

func junitOutcomeDetail(o junitOutcome) string {
	if text := strings.TrimSpace(o.Text); text != "" {
		return text
	}
	return strings.TrimSpace(o.Message)
}

// --- finding mapping ---------------------------------------------------

func schemathesisFindingInput(f schemathesisFailure, repoURL, commitSHA string) db.RecordExternalFindingInput {
	op := strings.TrimSpace(f.Operation)
	title := "Schemathesis: API contract violation"
	if op != "" {
		title = "Schemathesis: API contract violation in " + op
	}
	return db.RecordExternalFindingInput{
		Worker:    "schemathesis",
		VulnClass: "api_contract_violation",
		Title:     title,
		Severity:  schemathesisSeverity(f.Detail),
		Summary:   schemathesisSummary(f),
		Evidence:  f.Detail,
		RepoURL:   repoURL,
		CommitSHA: commitSHA,
	}
}

// schemathesisSeverity gives a failure that manifested as an actual
// unhandled server error (a crash, not just a lenient or mismatched schema)
// a higher severity -- the clearer signal of a real bug.
func schemathesisSeverity(detail string) string {
	d := strings.ToLower(detail)
	switch {
	case strings.Contains(d, "not_a_server_error"),
		strings.Contains(d, "500 internal server error"),
		strings.Contains(d, "server error"):
		return "high"
	default:
		return "medium"
	}
}

// schemathesisSummary reduces a (often multi-paragraph) failure body to one
// line for the Summary field; the full body remains available in Evidence.
func schemathesisSummary(f schemathesisFailure) string {
	line := f.Detail
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		line = "Schemathesis reported a falsifying example"
	}
	if op := strings.TrimSpace(f.Operation); op != "" {
		return fmt.Sprintf("%s (%s)", line, op)
	}
	return line
}
