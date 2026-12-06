// Package nuclei runs projectdiscovery/nuclei (https://github.com/projectdiscovery/nuclei,
// MIT) against a live target and records each matched template as an
// external finding (tickets/0006-nuclei-scanner.md).
//
// # Why a CLI subprocess instead of the nuclei/v3/lib SDK
//
// The ticket asks for the Go SDK (nuclei/v3/lib) first, falling back to the
// CLI binary only if the SDK "proves awkward to call in a testable/
// embeddable way". It does: `go get github.com/projectdiscovery/nuclei/v3/lib`
// was trialled in a scratch module before writing this package, and it pulled
// in roughly 450 new requires -- a headless-Chrome driver (go-rod, via
// ysmood/*), a second network scanner (zmap/zgrab2), an exploit-database
// client (vulncheck-oss/go-exploit), a MongoDB driver, several cloud SDKs, an
// FTP server, and more -- none of it needed for "fire templates at a URL,
// read the matches back". Linking that whole graph into Fixpoint's server
// binary (a security product whose own supply chain matters) for one
// scanner integration is the kind of call a human should make deliberately,
// not one this ticket should decide unilaterally by importing it. The CLI
// keeps that entire graph in its own OS process instead, the same boundary
// every sibling ticket in this batch (Trivy, Checkov, sqlmap, ...) already
// uses for its own tool.
//
// The Result type below models nuclei's `-jsonl` output schema, which
// mirrors the SDK's own output.ResultEvent field-for-field. Swapping to the
// SDK later -- if a reviewer decides the dependency weight is worth it --
// only means replacing runNuclei's subprocess call with an in-process
// ResultCallback that builds the same Result shape; MapResult and
// everything downstream of it are unaffected.
//
// # What "integrated" means here
//
// Scan (and the package-level Scan convenience function) is a capability,
// not a trigger: nothing in the running server calls it automatically yet.
// Per the ticket, wiring it to a trigger (an HTTP endpoint, the remediation
// pipeline, a scheduled job) is a deliberate nice-to-have left for a
// reviewer once several of these scanner tickets have landed, not something
// this change invents on its own. What *is* fully wired already: every
// finding Scan records via Recorder.RecordExternalFinding lands in the
// external_findings table, and server.TicketSync's existing poller
// (server/ticket_sync.go) picks it up and creates a ticket within its next
// tick -- that half of the pipeline needs no code here to work.
package nuclei

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"unicode/utf8"

	"github.com/cilliers57/fixpoint/db"
)

// Worker is RecordExternalFindingInput.Worker for every finding this
// package reports.
const Worker = "nuclei"

// VulnClass is the single VulnClass ticket 0006 specifies: a matched
// template can be a known-CVE check or a generic misconfiguration/exposed-
// panel check, and nothing in a template's own metadata reliably tells the
// two apart, so both land under one combined class rather than a guessed
// split.
const VulnClass = "known_cve_or_misconfiguration"

// DefaultBinary is the executable name Scan resolves on PATH when
// Scanner.BinaryPath is empty.
const DefaultBinary = "nuclei"

// ErrBinaryNotFound wraps exec.LookPath's error when the nuclei binary
// isn't on PATH and Scanner.BinaryPath wasn't set to an explicit path.
var ErrBinaryNotFound = errors.New("nuclei: binary not found")

// ErrTargetRequired is returned by Scan when target is empty.
var ErrTargetRequired = errors.New("nuclei: target is required")

// Recorder is the subset of *db.DB that Scan needs. Tests substitute a fake
// that satisfies this instead of a live Postgres connection; *db.DB already
// satisfies it with no changes to the db package.
type Recorder interface {
	RecordExternalFinding(ctx context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error)
}

// RunFunc executes the nuclei binary at binaryPath with args and returns its
// raw `-jsonl` stdout. Scanner's default (runNuclei) runs a real subprocess,
// mirroring server/fixer.go's runGit helper (exec.CommandContext, a fixed
// argument list, no string-built shell command); tests inject a fake
// instead, so Scan's orchestration (build args -> run -> parse -> map ->
// record) is exercised without the real binary or any network call.
type RunFunc func(ctx context.Context, binaryPath string, args []string) ([]byte, error)

// Scanner runs nuclei against a single target and records each match via a
// Recorder. The zero value is ready to use: it resolves DefaultBinary on
// PATH and runs a real subprocess.
type Scanner struct {
	// BinaryPath overrides PATH resolution of DefaultBinary (e.g. to pin an
	// exact install location). Optional.
	BinaryPath string
	// Extra are additional nuclei CLI flags appended after the fixed
	// argument list buildArgs constructs (e.g. []string{"-tags", "cve"} to
	// narrow the template set, or []string{"-t", path} to point at a
	// specific template/directory). Optional.
	Extra []string
	// Run overrides subprocess execution; nil means runNuclei (a real
	// subprocess). Tests set this to a fake.
	Run RunFunc
}

// buildArgs returns the full nuclei CLI argument list for target.
//   - -target: the single URL/host to scan (ticket 0006 takes a plain
//     string, deliberately not FIXPOINT's own asset-discovery model).
//   - -jsonl: one JSON result object per stdout line.
//   - -silent: suppresses the banner/progress output that would otherwise
//     share stdout with -jsonl's JSON lines.
//   - -no-color: disables ANSI color codes, which would otherwise corrupt
//     the JSON lines.
//   - -disable-update-check: skips nuclei's own startup network check for a
//     newer engine/template version, so a run's behavior doesn't depend on
//     whatever happens to be reachable at the time.
func (s *Scanner) buildArgs(target string) []string {
	args := []string{
		"-target", target,
		"-jsonl",
		"-silent",
		"-no-color",
		"-disable-update-check",
	}
	return append(args, s.Extra...)
}

// Scan runs nuclei against target and calls rec.RecordExternalFinding once
// per matched template, returning how many it recorded. A per-finding
// record error is collected rather than aborting on the first one, so one
// bad insert can't drop the rest of a scan's results; every collected error
// (including a partial-output parse error) is returned joined once the loop
// finishes.
func (s *Scanner) Scan(ctx context.Context, rec Recorder, target string) (int, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return 0, ErrTargetRequired
	}

	run := s.Run
	if run == nil {
		run = runNuclei
	}

	bin := s.BinaryPath
	if bin == "" {
		p, err := exec.LookPath(DefaultBinary)
		if err != nil {
			return 0, fmt.Errorf("%w: %v", ErrBinaryNotFound, err)
		}
		bin = p
	}

	out, runErr := run(ctx, bin, s.buildArgs(target))
	if runErr != nil {
		return 0, fmt.Errorf("nuclei: run: %w", runErr)
	}

	results, parseErr := ParseJSONL(out)

	recorded := 0
	var errs []error
	for _, r := range results {
		in := MapResult(r, target)
		if _, err := rec.RecordExternalFinding(ctx, in); err != nil {
			errs = append(errs, fmt.Errorf("record %q: %w", in.Title, err))
			continue
		}
		recorded++
	}
	if parseErr != nil {
		errs = append(errs, fmt.Errorf("parse output: %w", parseErr))
	}
	if len(errs) > 0 {
		return recorded, errors.Join(errs...)
	}
	return recorded, nil
}

// Scan is the package-level convenience entry point for a one-off scan with
// every Scanner field defaulted: nuclei.Scan(ctx, pgDB, targetURL).
func Scan(ctx context.Context, rec Recorder, target string) (int, error) {
	return (&Scanner{}).Scan(ctx, rec, target)
}

// runNuclei is Scanner's default RunFunc.
func runNuclei(ctx context.Context, binaryPath string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, binaryPath, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// nuclei exits non-zero on a real error (bad target, template load
		// failure, ...); a clean run with zero matches still exits 0, so
		// this never fires just because nothing matched.
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Result is one JSON object from nuclei's `-jsonl` stdout -- the same shape
// nuclei's own Go SDK hands a ResultCallback in-process (see the package
// doc comment). Fields this package doesn't need to read directly (tags,
// classification, reference, remediation, ...) are left inside Info as raw
// JSON rather than modeled one-by-one, and ride through into
// RecordExternalFindingInput.Metadata verbatim.
type Result struct {
	TemplateID       string          `json:"template-id"`
	TemplatePath     string          `json:"template-path,omitempty"`
	Info             json.RawMessage `json:"info"`
	Type             string          `json:"type,omitempty"`
	Host             string          `json:"host,omitempty"`
	MatchedAt        string          `json:"matched-at,omitempty"`
	IP               string          `json:"ip,omitempty"`
	Timestamp        string          `json:"timestamp,omitempty"`
	Request          string          `json:"request,omitempty"`
	Response         string          `json:"response,omitempty"`
	CurlCommand      string          `json:"curl-command,omitempty"`
	ExtractedResults []string        `json:"extracted-results,omitempty"`
}

// resultInfo is the handful of a nuclei template's `info` fields this
// package reads directly.
type resultInfo struct {
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

func parseInfo(raw json.RawMessage) resultInfo {
	var info resultInfo
	_ = json.Unmarshal(raw, &info) // malformed/absent info -> zero value; MapResult's own fallbacks cover it
	return info
}

// ParseJSONL decodes nuclei's `-jsonl` stdout -- one JSON object per
// non-blank line -- into Results. A line that fails to decode is skipped
// rather than aborting the whole batch (a stray blank line, or a field a
// future nuclei version adds, shouldn't lose every other match in the run);
// ParseJSONL returns a joined error describing every line it had to skip,
// alongside whatever Results it did decode.
func ParseJSONL(out []byte) ([]Result, error) {
	var results []Result
	var errs []error
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 10*1024*1024) // a matched response body can be large
	line := 0
	for sc.Scan() {
		line++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		var r Result
		if err := json.Unmarshal(raw, &r); err != nil {
			errs = append(errs, fmt.Errorf("line %d: %w", line, err))
			continue
		}
		results = append(results, r)
	}
	if err := sc.Err(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return results, errors.Join(errs...)
	}
	return results, nil
}

// maxEvidenceField caps how much of a request/response/curl command Evidence
// embeds verbatim: DAST responses can be large, and the point of Evidence is
// to show enough to confirm a match, not to archive the full traffic.
const maxEvidenceField = 4000

// MapResult turns one nuclei Result into a db.RecordExternalFindingInput.
// It is a pure function -- no I/O, no subprocess, no network -- which is
// what makes it the hermetic unit ticket 0006 asks to be tested against a
// fixed sample, independent of ParseJSONL, runNuclei and Scan.
func MapResult(r Result, target string) db.RecordExternalFindingInput {
	info := parseInfo(r.Info)

	title := strings.TrimSpace(info.Name)
	if title == "" {
		title = strings.TrimSpace(r.TemplateID)
	}
	if title == "" {
		title = "Nuclei finding"
	}

	matchedAt := strings.TrimSpace(r.MatchedAt)
	if matchedAt == "" {
		matchedAt = strings.TrimSpace(r.Host)
	}

	summary := strings.TrimSpace(info.Description)
	if summary == "" {
		summary = fmt.Sprintf("nuclei template %q matched %s", firstNonEmpty(r.TemplateID, "(unknown template)"), firstNonEmpty(matchedAt, target))
	}

	return db.RecordExternalFindingInput{
		Worker:    Worker,
		VulnClass: VulnClass,
		Title:     title,
		Severity:  normalizeSeverity(info.Severity),
		Summary:   summary,
		Evidence:  buildEvidence(r, matchedAt),
		// RepoURL/CommitSHA are left blank: a DAST scan against a live
		// target has no git checkout behind it, so there's no repo/commit
		// to attribute this to (the sibling SCA/IaC/secrets tickets, which
		// do scan a checkout, are what those two fields are for). The
		// target itself is recorded in Evidence and Metadata instead.
		Metadata: buildMetadata(r, matchedAt, target),
	}
}

func buildEvidence(r Result, matchedAt string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "template: %s\n", firstNonEmpty(r.TemplateID, "(unknown)"))
	if matchedAt != "" {
		fmt.Fprintf(&b, "matched-at: %s\n", matchedAt)
	}
	if r.Type != "" {
		fmt.Fprintf(&b, "protocol: %s\n", r.Type)
	}
	if r.CurlCommand != "" {
		fmt.Fprintf(&b, "curl: %s\n", truncateUTF8(r.CurlCommand, maxEvidenceField))
	}
	if r.Request != "" {
		fmt.Fprintf(&b, "--- request ---\n%s\n", truncateUTF8(r.Request, maxEvidenceField))
	}
	if r.Response != "" {
		fmt.Fprintf(&b, "--- response ---\n%s\n", truncateUTF8(r.Response, maxEvidenceField))
	}
	if len(r.ExtractedResults) > 0 {
		fmt.Fprintf(&b, "extracted: %s\n", strings.Join(r.ExtractedResults, ", "))
	}
	return strings.TrimSpace(b.String())
}

func buildMetadata(r Result, matchedAt, target string) json.RawMessage {
	meta := map[string]any{
		"template_id": r.TemplateID,
		"target":      target,
	}
	if r.TemplatePath != "" {
		meta["template_path"] = r.TemplatePath
	}
	if r.Type != "" {
		meta["type"] = r.Type
	}
	if matchedAt != "" {
		meta["matched_at"] = matchedAt
	}
	if r.IP != "" {
		meta["ip"] = r.IP
	}
	if r.Timestamp != "" {
		meta["timestamp"] = r.Timestamp
	}
	if len(r.ExtractedResults) > 0 {
		meta["extracted_results"] = r.ExtractedResults
	}
	if len(r.Info) > 0 {
		meta["info"] = r.Info
	}
	out, err := json.Marshal(meta)
	if err != nil {
		// Every value above is a string, []string or json.RawMessage, none
		// of which can fail to marshal; keep a safe fallback in case a
		// future field changes that invariant.
		return json.RawMessage(`{}`)
	}
	return out
}

// normalizeSeverity maps a template's free-form severity string onto the
// fixed set db.RecordExternalFinding's CHECK constraint accepts
// (critical/high/medium/low/info). nuclei templates also use "unknown" (and
// occasionally omit severity), which isn't one of those five; "info" -- the
// least alarming tier -- is the safe fallback rather than guessing a higher
// severity the template never claimed.
func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// truncateUTF8 caps s at maxBytes without splitting a multi-byte rune --
// the same technique db/task_context.go's truncateUTF8 uses -- so a
// truncated request/response body can never come back as invalid UTF-8 when
// Evidence (a Postgres TEXT column) is inserted.
func truncateUTF8(s string, maxBytes int) string {
	s = strings.ToValidUTF8(s, "�")
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.ValidString(s[:end]) {
		end--
	}
	return s[:end] + "... (truncated)"
}
