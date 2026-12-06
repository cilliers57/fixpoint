// Package sqlmap integrates sqlmap (GPL-2.0, https://github.com/sqlmapproject/sqlmap)
// as a standalone external scanner (tickets/0007-sqlmap-integration.md): it
// shells out to the sqlmap CLI as a separate subprocess only -- it is never
// vendored or linked into this Go binary, so Fixpoint's own code never comes
// under the GPL the way static linking would.
//
// Scope note: Detect and Scan take the target URL as a plain parameter and
// do no endpoint-discovery or authorization-scoping of their own. The caller
// is responsible for only ever passing a URL that is already
// authorized/in-scope for the current engagement (reusing whatever scope
// check the pentest engine already enforces before calling this package --
// do not add a second, separately-maintained scope check here).
package sqlmap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/cilliers57/fixpoint/db"
)

// Worker and VulnClass are the db.RecordExternalFindingInput values this
// package reports findings under.
const (
	Worker    = "sqlmap"
	VulnClass = "sql_injection"
)

// defaultTimeout bounds a single sqlmap run. sqlmap against one URL in
// --batch mode is normally done well within this, but a slow/unreachable
// target or a hung TCP connection shouldn't be able to wedge a caller
// forever.
const defaultTimeout = 10 * time.Minute

// maxEvidenceLen caps how much text RecordExternalFinding's Evidence field
// gets, after redaction. sqlmap's own injection-point block is normally far
// shorter than this; the cap is a backstop, not the primary mechanism (see
// redactAndTruncate).
const maxEvidenceLen = 2000

// ErrEmptyTargetURL is returned by Detect/Scan when targetURL is blank.
var ErrEmptyTargetURL = errors.New("sqlmap: target URL is required")

// Runner abstracts running one subprocess so tests can inject a fake instead
// of actually invoking the sqlmap binary. The zero Options value uses
// execRunner, which shells out for real.
type Runner interface {
	Run(ctx context.Context, binaryPath string, args []string) (output string, err error)
}

// execRunner is the real Runner: exec.CommandContext with a deterministic,
// fixed argument list -- the same subprocess pattern server/fixer.go's
// runGit helper uses, no shell, nothing string-built.
type execRunner struct{}

func (execRunner) Run(ctx context.Context, binaryPath string, args []string) (string, error) {
	cmd := exec.CommandContext(ctx, binaryPath, args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Result is sqlmap's verdict for one target URL. Title/Severity/Evidence are
// only meaningful when Confirmed is true.
type Result struct {
	Confirmed bool
	Title     string
	Severity  string
	// Evidence is a short, human-readable proof-of-exploit summary --
	// parameter, technique and payload, plus the fingerprinted back-end DBMS
	// when sqlmap reports one. Any extracted row data is redacted and the
	// whole string is capped at maxEvidenceLen: this is never sqlmap's full
	// raw output, which (depending on flags) can embed dumped table
	// contents.
	Evidence string
}

// Options configures Detect/Scan. The zero value is a reasonable default:
// "sqlmap" resolved via PATH, defaultTimeout, the real subprocess runner,
// and a temp --output-dir that Detect creates and removes itself.
type Options struct {
	// BinaryPath overrides looking up "sqlmap" on PATH.
	BinaryPath string
	// Timeout bounds the whole sqlmap run. Defaults to defaultTimeout.
	Timeout time.Duration
	// Runner overrides the real subprocess runner -- tests use this to
	// inject a fake.
	Runner Runner
	// ExtraArgs is appended after the fixed --batch/-u/--output-dir
	// arguments, for a caller that needs e.g. --cookie, --data (POST) or
	// --random-agent for a particular authorized target. Left nil for a
	// plain GET-parameter scan.
	ExtraArgs []string
	// OutputDir, if set, is passed to sqlmap's --output-dir instead of a
	// temp directory Detect creates and removes itself. Set this to keep
	// sqlmap's own log/session files around after the call for deeper
	// inspection; Detect never removes a caller-supplied directory.
	OutputDir string
}

// Detect runs "sqlmap --batch -u <targetURL> --output-dir <dir>" and parses
// sqlmap's own CLI output to decide whether it confirms a SQL-injection
// vulnerability. It does not touch the database -- see Scan for the entry
// point that also records a confirmed finding.
//
// targetURL must already be authorized/in-scope for the current engagement;
// see the package doc comment.
func Detect(ctx context.Context, targetURL string, opts Options) (*Result, error) {
	targetURL = strings.TrimSpace(targetURL)
	if targetURL == "" {
		return nil, ErrEmptyTargetURL
	}

	binaryPath := opts.BinaryPath
	if binaryPath == "" {
		binaryPath = "sqlmap"
	}
	runner := opts.Runner
	if runner == nil {
		runner = execRunner{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	outputDir := opts.OutputDir
	if outputDir == "" {
		dir, err := os.MkdirTemp("", "sqlmap-output-")
		if err != nil {
			return nil, fmt.Errorf("sqlmap: create output dir: %w", err)
		}
		defer os.RemoveAll(dir)
		outputDir = dir
	}

	args := make([]string, 0, 5+len(opts.ExtraArgs))
	args = append(args, "--batch", "-u", targetURL, "--output-dir", outputDir)
	args = append(args, opts.ExtraArgs...)

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	output, runErr := runner.Run(runCtx, binaryPath, args)

	result := parseSqlmapOutput(output)
	if runErr != nil && !result.Confirmed {
		// sqlmap's own output is the primary signal, but if we can't find
		// even a confirmed verdict in it, a non-zero/failed process is
		// reason enough to treat this as an error rather than silently
		// reporting "not confirmed" for a run that may never have
		// completed (bad args, unreachable target, killed by the timeout
		// above, ...).
		return nil, fmt.Errorf("sqlmap: run against %s: %w", targetURL, runErr)
	}
	return &result, nil
}

// Scan is the package's DB-recording entry point: it runs Detect and, only
// for a confirmed injection, calls db.RecordExternalFinding once
// (Worker="sqlmap", VulnClass="sql_injection"). repoURL/commitSHA are
// forwarded into the finding record as given -- sqlmap scans a live URL,
// not a commit, so pass "" for either when the caller has no repo/commit
// context for this target.
//
// targetURL must already be authorized/in-scope for the current engagement;
// see the package doc comment.
func Scan(ctx context.Context, store *db.DB, targetURL, repoURL, commitSHA string, opts Options) (*Result, *db.ExternalFinding, error) {
	result, err := Detect(ctx, targetURL, opts)
	if err != nil {
		return nil, nil, err
	}
	if !result.Confirmed {
		return result, nil, nil
	}

	finding, err := store.RecordExternalFinding(ctx, findingInput(targetURL, repoURL, commitSHA, *result))
	if err != nil {
		return result, nil, fmt.Errorf("sqlmap: record finding: %w", err)
	}
	return result, finding, nil
}

// findingInput builds the db.RecordExternalFindingInput for a confirmed
// Result. Split out from Scan so the output-parsing -> RecordExternalFinding
// mapping is testable on its own, without a live *db.DB (see
// TestFindingInputFromConfirmedResult in sqlmap_test.go).
func findingInput(targetURL, repoURL, commitSHA string, result Result) db.RecordExternalFindingInput {
	return db.RecordExternalFindingInput{
		Worker:    Worker,
		VulnClass: VulnClass,
		Title:     result.Title,
		Severity:  result.Severity,
		Summary:   fmt.Sprintf("sqlmap confirmed a SQL-injection vulnerability at %s", targetURL),
		Evidence:  result.Evidence,
		RepoURL:   repoURL,
		CommitSHA: commitSHA,
	}
}

// Regexes for sqlmap's own well-known CLI output lines. This is
// intentionally not an exhaustive grammar of every sqlmap message -- just
// the handful of stable markers needed to tell "confirmed injectable" from
// "not injectable" and to pull the payload/technique detail out of a
// confirmed run.
var (
	confirmedHeaderRe = regexp.MustCompile(`(?i)sqlmap identified the following injection point\(s\)`)
	paramHeaderRe     = regexp.MustCompile(`(?m)^Parameter:\s*(.+)$`)
	typeRe            = regexp.MustCompile(`(?m)^\s*Type:\s*(.+)$`)
	titleRe           = regexp.MustCompile(`(?m)^\s*Title:\s*(.+)$`)
	payloadRe         = regexp.MustCompile(`(?m)^\s*Payload:\s*(.+)$`)
	dbmsRe            = regexp.MustCompile(`(?i)back-end DBMS:\s*(.+)`)
	asciiTableLineRe  = regexp.MustCompile(`^\s*(\+-+\+|\|.*\|)\s*$`)
)

// parseSqlmapOutput inspects sqlmap's combined stdout/stderr text and
// reports its verdict. Confirmation is keyed on sqlmap's own "identified
// the following injection point(s)" banner -- present if and only if sqlmap
// itself concluded the target is injectable -- rather than trying to
// enumerate every phrasing sqlmap uses for "not injectable".
func parseSqlmapOutput(output string) Result {
	if !confirmedHeaderRe.MatchString(output) {
		return Result{Confirmed: false}
	}

	block := extractInjectionBlock(output)
	param := firstMatch(paramHeaderRe, block)
	typ := firstMatch(typeRe, block)
	title := firstMatch(titleRe, block)
	payload := firstMatch(payloadRe, block)
	dbms := firstMatch(dbmsRe, output)

	var evidence strings.Builder
	if param != "" {
		fmt.Fprintf(&evidence, "Parameter: %s\n", param)
	}
	if typ != "" {
		fmt.Fprintf(&evidence, "Type: %s\n", typ)
	}
	if title != "" {
		fmt.Fprintf(&evidence, "Title: %s\n", title)
	}
	if payload != "" {
		fmt.Fprintf(&evidence, "Payload: %s\n", payload)
	}
	if dbms != "" {
		fmt.Fprintf(&evidence, "Back-end DBMS: %s\n", dbms)
	}

	resultTitle := "SQL injection confirmed by sqlmap"
	if param != "" {
		resultTitle = fmt.Sprintf("SQL injection via %s parameter", param)
	}
	if title != "" {
		resultTitle = fmt.Sprintf("%s (%s)", resultTitle, title)
	}

	return Result{
		Confirmed: true,
		Title:     resultTitle,
		Severity:  "critical",
		Evidence:  redactAndTruncate(evidence.String()),
	}
}

// extractInjectionBlock returns the text between the pair of "---" lines
// that sqlmap prints immediately after its "identified the following
// injection point(s)" banner, e.g.:
//
//	sqlmap identified the following injection point(s) with a total of 56 HTTP(s) requests:
//	---
//	Parameter: id (GET)
//	    Type: boolean-based blind
//	    ...
//	---
//
// Falls back to everything after the banner if the "---" delimiters aren't
// found, so a sqlmap version with slightly different framing still lets the
// field regexes above scan the rest of the output.
func extractInjectionBlock(output string) string {
	loc := confirmedHeaderRe.FindStringIndex(output)
	if loc == nil {
		return ""
	}
	rest := output[loc[1]:]
	first := strings.Index(rest, "---")
	if first == -1 {
		return rest
	}
	rest = rest[first+3:]
	if second := strings.Index(rest, "---"); second != -1 {
		return rest[:second]
	}
	return rest
}

func firstMatch(re *regexp.Regexp, s string) string {
	m := re.FindStringSubmatch(s)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

// redactAndTruncate caps the evidence we ever store and strips any line
// that looks like a dumped data row rather than payload/technique detail --
// the ASCII tables ("+----+------+", "| 1  | admin |", ...) sqlmap prints
// when a caller's ExtraArgs cause it to actually enumerate rows (e.g.
// --dump). Ticket 0007 requires any extracted data be redacted/truncated,
// never stored verbatim; the default --batch/-u/--output-dir invocation
// doesn't request a dump at all, so this is a backstop for callers who add
// ExtraArgs that do.
func redactAndTruncate(s string) string {
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	redacted := false
	for _, l := range lines {
		if asciiTableLineRe.MatchString(l) {
			if !redacted {
				out = append(out, "[redacted: extracted data omitted]")
				redacted = true
			}
			continue
		}
		redacted = false
		out = append(out, l)
	}
	s = strings.TrimSpace(strings.Join(out, "\n"))
	if len(s) > maxEvidenceLen {
		s = strings.TrimSpace(s[:maxEvidenceLen]) + "... [truncated]"
	}
	return s
}
