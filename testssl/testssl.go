// Package testssl shells out to testssl.sh (https://github.com/testssl/testssl.sh,
// GPL-2.0) to audit a single HTTPS endpoint's TLS/SSL configuration — weak
// protocols and ciphers, certificate problems, known vulnerabilities such as
// Heartbleed, POODLE and ROBOT — and records every real finding via
// db.RecordExternalFinding (ticket 0008, tickets/0008-testssl-integration.md).
//
// testssl.sh is invoked purely as an external subprocess: per its GPL-2.0
// license, nothing from it is vendored or linked into this binary. Run
// writes its --jsonfile output to a temp file, parses that file, and maps
// each entry whose severity indicates a real issue onto one
// db.RecordExternalFindingInput. testssl.sh also reports a lot of
// informational/"OK" entries for checks that simply passed — see
// severityByTestssl for the cutoff used to drop those.
package testssl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/cilliers57/fixpoint/db"
)

// DefaultTimeout bounds one testssl.sh run when Input.Timeout is 0. A full
// run against one host (every protocol, cipher and vulnerability check) is
// slow by design; 10 minutes comfortably covers a single endpoint.
const DefaultTimeout = 10 * time.Minute

// Recorder is the slice of *db.DB this package needs. Depending on this
// interface instead of *db.DB directly lets tests substitute a fake and
// verify the recorded inputs with no live database.
type Recorder interface {
	RecordExternalFinding(ctx context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error)
}

// Input configures one Run.
type Input struct {
	// Endpoint is the single target to audit: either a bare host[:port]
	// (testssl.sh itself defaults the port to 443) or a full URL
	// (https://host[:port]/...). Required.
	Endpoint string

	// BinaryPath overrides the testssl.sh executable. Empty looks it up on
	// PATH, per the ticket's assumption that it's installed there.
	BinaryPath string

	// RepoURL and CommitSHA are optional context carried onto every finding
	// this run records — e.g. the repo a pentest run discovered Endpoint
	// from. Unlike a checkout-based scanner (Trivy, Checkov, ...), testssl.sh
	// audits a live endpoint rather than a git checkout, so both may
	// legitimately be left blank.
	RepoURL, CommitSHA string

	// Timeout bounds the subprocess. 0 uses DefaultTimeout.
	Timeout time.Duration
}

// Run shells out to testssl.sh against in.Endpoint, parses its --jsonfile
// output, and calls rec.RecordExternalFinding once per entry whose severity
// indicates a real issue (Worker "testssl", VulnClass
// "tls_misconfiguration"). It returns how many findings were recorded.
func Run(ctx context.Context, rec Recorder, in Input) (int, error) {
	if strings.TrimSpace(in.Endpoint) == "" {
		return 0, errors.New("testssl: endpoint is required")
	}
	data, err := execute(ctx, in)
	if err != nil {
		return 0, err
	}
	return recordFindings(ctx, rec, data, in.RepoURL, in.CommitSHA)
}

// execute runs `testssl.sh --jsonfile <tmpfile> <endpoint>` and returns the
// contents of tmpfile. Fixed, non-shell-built argument list via
// exec.CommandContext — the same subprocess pattern as server/fixer.go's
// runGit helper.
func execute(ctx context.Context, in Input) ([]byte, error) {
	bin := in.BinaryPath
	if bin == "" {
		p, err := exec.LookPath("testssl.sh")
		if err != nil {
			return nil, fmt.Errorf("testssl: %w", err)
		}
		bin = p
	}

	timeout := in.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out, err := os.CreateTemp("", "testssl-*.json")
	if err != nil {
		return nil, fmt.Errorf("testssl: create output file: %w", err)
	}
	tmpPath := out.Name()
	out.Close()
	defer os.Remove(tmpPath)

	cmd := exec.CommandContext(ctx, bin, "--jsonfile", tmpPath, in.Endpoint)
	combined, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("testssl.sh %s: %w: %s", in.Endpoint, err, strings.TrimSpace(string(combined)))
	}

	data, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, fmt.Errorf("testssl: read output file: %w", err)
	}
	return data, nil
}

// entry is one element of testssl.sh's --jsonfile output: a flat object per
// check, e.g. {"id":"heartbleed","ip":"1.2.3.4","port":"443","severity":"OK",
// "finding":"not vulnerable, no heartbeat extension","cve":"","cwe":""}.
type entry struct {
	ID       string `json:"id"`
	IP       string `json:"ip"`
	Port     string `json:"port"`
	Severity string `json:"severity"`
	Finding  string `json:"finding"`
	CVE      string `json:"cve"`
	CWE      string `json:"cwe"`
}

// parseEntries reads testssl.sh's --jsonfile output. The documented shape is
// a single JSON array of entry objects; some testssl.sh versions/options
// instead write one JSON object per line with no enclosing array, so this
// falls back to newline-delimited parsing when the file doesn't start with
// '['.
func parseEntries(data []byte) ([]entry, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, errors.New("empty testssl.sh output")
	}
	if data[0] == '[' {
		var entries []entry
		if err := json.Unmarshal(data, &entries); err != nil {
			return nil, fmt.Errorf("decode json array: %w", err)
		}
		return entries, nil
	}
	var entries []entry
	for _, line := range bytes.Split(data, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("decode json line %q: %w", line, err)
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// severityByTestssl maps testssl.sh's own severity scale (case-insensitive:
// DEBUG/INFO/OK/LOW/MEDIUM/HIGH/CRITICAL, plus engine-level WARN/FATAL) onto
// Fixpoint's ticket severities (db.validTicketSeverity). Only the four
// entries here represent an actual TLS/crypto issue on the target:
//   - OK means the check passed — not a finding.
//   - INFO/DEBUG are purely descriptive (protocol/cert details, scan
//     metadata), not an issue.
//   - WARN/FATAL mean testssl.sh itself failed to complete a check — a
//     scan-engine problem, not a property of the target — so they're
//     dropped here too; a run that fails outright already surfaces as
//     execute's own error when the process exits non-zero.
//
// testssl.sh reports a lot of these non-issue entries per host; this is the
// filter the ticket asks for.
var severityByTestssl = map[string]string{
	"low":      "low",
	"medium":   "medium",
	"high":     "high",
	"critical": "critical",
}

// recordFindings maps parsed testssl.sh entries onto
// db.RecordExternalFindingInput and records each one that clears
// severityByTestssl's filter. It takes raw bytes (rather than running the
// subprocess itself) so the hermetic test below can hand it a fixed sample
// verbatim, with no process execution and no network call.
func recordFindings(ctx context.Context, rec Recorder, data []byte, repoURL, commitSHA string) (int, error) {
	entries, err := parseEntries(data)
	if err != nil {
		return 0, fmt.Errorf("testssl: %w", err)
	}
	n := 0
	for _, e := range entries {
		in, ok := mapFinding(e, repoURL, commitSHA)
		if !ok {
			continue
		}
		if _, err := rec.RecordExternalFinding(ctx, in); err != nil {
			return n, fmt.Errorf("testssl: record finding %q: %w", e.ID, err)
		}
		n++
	}
	return n, nil
}

// mapFinding converts one entry into a RecordExternalFindingInput. ok is
// false when the entry's severity isn't one that represents a real issue
// (severityByTestssl), in which case in is the zero value and must not be
// recorded.
func mapFinding(e entry, repoURL, commitSHA string) (in db.RecordExternalFindingInput, ok bool) {
	sev, matched := severityByTestssl[strings.ToLower(strings.TrimSpace(e.Severity))]
	if !matched {
		return db.RecordExternalFindingInput{}, false
	}

	target := targetLabel(e.IP, e.Port)

	title := strings.TrimSpace(e.ID)
	if title == "" {
		title = "testssl.sh finding"
	}
	if target != "" {
		title = fmt.Sprintf("%s (%s)", title, target)
	}

	summary := strings.TrimSpace(e.Finding)
	if summary == "" {
		summary = title
	}

	evidence := fmt.Sprintf("id=%s severity=%s target=%s finding=%s", e.ID, e.Severity, target, e.Finding)
	if e.CVE != "" {
		evidence += " cve=" + e.CVE
	}
	if e.CWE != "" {
		evidence += " cwe=" + e.CWE
	}

	meta, _ := json.Marshal(struct {
		ID   string `json:"id"`
		IP   string `json:"ip,omitempty"`
		Port string `json:"port,omitempty"`
		CVE  string `json:"cve,omitempty"`
		CWE  string `json:"cwe,omitempty"`
	}{ID: e.ID, IP: e.IP, Port: e.Port, CVE: e.CVE, CWE: e.CWE})

	return db.RecordExternalFindingInput{
		Worker:    "testssl",
		VulnClass: "tls_misconfiguration",
		Title:     title,
		Severity:  sev,
		Summary:   summary,
		Evidence:  evidence,
		RepoURL:   repoURL,
		CommitSHA: commitSHA,
		Metadata:  meta,
	}, true
}

// targetLabel formats ip/port as "ip:port", falling back to just ip (or ""
// when both are blank) — some testssl.sh entries (scan-level metadata) carry
// no port.
func targetLabel(ip, port string) string {
	ip = strings.TrimSpace(ip)
	port = strings.TrimSpace(port)
	switch {
	case ip != "" && port != "":
		return ip + ":" + port
	case ip != "":
		return ip
	default:
		return ""
	}
}
