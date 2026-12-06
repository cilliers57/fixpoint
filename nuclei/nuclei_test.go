package nuclei

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cilliers57/fixpoint/db"
)

// fakeRecorder satisfies Recorder without touching a real database, so
// Scanner.Scan's orchestration (run -> parse -> map -> record) can be
// tested hermetically. errFor, when set, lets a test simulate one
// particular record failing without aborting the others.
type fakeRecorder struct {
	inputs []db.RecordExternalFindingInput
	errFor func(db.RecordExternalFindingInput) error
}

func (f *fakeRecorder) RecordExternalFinding(_ context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error) {
	if f.errFor != nil {
		if err := f.errFor(in); err != nil {
			return nil, err
		}
	}
	f.inputs = append(f.inputs, in)
	return &db.ExternalFinding{Worker: in.Worker, Title: in.Title, Severity: in.Severity}, nil
}

// sampleJSONL is a fixed, hand-written sample of nuclei's `-jsonl` stdout
// format (two matches) used by every test below that doesn't need to
// construct a Result by hand. No test in this file runs the real nuclei
// binary or touches the network except the one gated by exec.LookPath.
const sampleJSONL = `{"template-id":"CVE-2021-44228-log4shell","template-path":"/templates/cves/2021/CVE-2021-44228.yaml","info":{"name":"Apache Log4j RCE","severity":"critical","description":"Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP.","tags":["cve","rce","log4j"]},"type":"http","host":"https://example.invalid","matched-at":"https://example.invalid/","ip":"203.0.113.10","timestamp":"2026-11-20T10:00:00Z","curl-command":"curl https://example.invalid/","request":"GET / HTTP/1.1","response":"HTTP/1.1 200 OK","extracted-results":["jndi:ldap://x"]}
{"template-id":"exposed-admin-panel","info":{"name":"","severity":"unknown"},"host":"https://example.invalid","matched-at":"https://example.invalid/admin"}
`

func TestParseJSONL_ValidLines(t *testing.T) {
	results, err := ParseJSONL([]byte(sampleJSONL))
	if err != nil {
		t.Fatalf("ParseJSONL: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2: %+v", len(results), results)
	}
	if results[0].TemplateID != "CVE-2021-44228-log4shell" {
		t.Errorf("results[0].TemplateID = %q", results[0].TemplateID)
	}
	if results[1].TemplateID != "exposed-admin-panel" {
		t.Errorf("results[1].TemplateID = %q", results[1].TemplateID)
	}
}

func TestParseJSONL_SkipsMalformedLinesButKeepsGoodOnes(t *testing.T) {
	input := []byte(`{"template-id":"good-one","info":{"name":"Good","severity":"low"}}
not json at all

{"template-id":"also-good","info":{"name":"Also Good","severity":"low"}}
`)
	// The blank line above must be silently skipped, not counted as a
	// malformed line.

	results, err := ParseJSONL(input)
	if err == nil {
		t.Fatal("want a non-nil error describing the malformed line")
	}
	if !strings.Contains(err.Error(), "line 2") {
		t.Errorf("error %q doesn't mention the malformed line's number", err.Error())
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want the 2 well-formed lines kept despite the malformed one: %+v", len(results), results)
	}
	if results[0].TemplateID != "good-one" || results[1].TemplateID != "also-good" {
		t.Errorf("results = %+v, want good-one then also-good", results)
	}
}

func TestMapResult_Basic(t *testing.T) {
	raw := []byte(`{"template-id":"CVE-2021-44228-log4shell","info":{"name":"Apache Log4j RCE","severity":"critical","description":"JNDI lookup RCE"},"type":"http","host":"https://example.invalid","matched-at":"https://example.invalid/","ip":"203.0.113.10","timestamp":"2026-11-20T10:00:00Z","curl-command":"curl https://example.invalid/","request":"GET / HTTP/1.1","response":"HTTP/1.1 200 OK","extracted-results":["jndi:ldap://x"]}`)
	var r Result
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}

	in := MapResult(r, "https://example.invalid")

	if in.Worker != Worker {
		t.Errorf("Worker = %q, want %q", in.Worker, Worker)
	}
	if in.VulnClass != VulnClass {
		t.Errorf("VulnClass = %q, want %q", in.VulnClass, VulnClass)
	}
	if in.Title != "Apache Log4j RCE" {
		t.Errorf("Title = %q, want %q", in.Title, "Apache Log4j RCE")
	}
	if in.Severity != "critical" {
		t.Errorf("Severity = %q, want critical", in.Severity)
	}
	if in.Summary != "JNDI lookup RCE" {
		t.Errorf("Summary = %q, want the template description", in.Summary)
	}
	if !strings.Contains(in.Evidence, "CVE-2021-44228-log4shell") {
		t.Errorf("Evidence missing template id: %q", in.Evidence)
	}
	if !strings.Contains(in.Evidence, "https://example.invalid/") {
		t.Errorf("Evidence missing matched-at: %q", in.Evidence)
	}
	if in.RepoURL != "" || in.CommitSHA != "" {
		t.Errorf("RepoURL/CommitSHA = %q/%q, want both blank for a DAST target with no git checkout", in.RepoURL, in.CommitSHA)
	}

	var meta map[string]any
	if err := json.Unmarshal(in.Metadata, &meta); err != nil {
		t.Fatalf("Metadata is not valid JSON: %v", err)
	}
	if meta["template_id"] != "CVE-2021-44228-log4shell" {
		t.Errorf("Metadata[template_id] = %v, want the template id", meta["template_id"])
	}
	if meta["target"] != "https://example.invalid" {
		t.Errorf("Metadata[target] = %v, want the scanned target", meta["target"])
	}
}

func TestMapResult_TitleAndSeverityFallbacks(t *testing.T) {
	cases := []struct {
		name         string
		r            Result
		wantTitle    string
		wantSeverity string
	}{
		{
			name:         "blank info name falls back to the template id",
			r:            Result{TemplateID: "exposed-admin-panel", Info: json.RawMessage(`{"severity":"unknown"}`)},
			wantTitle:    "exposed-admin-panel",
			wantSeverity: "info",
		},
		{
			name:         "everything blank falls back to a generic title and info severity",
			r:            Result{},
			wantTitle:    "Nuclei finding",
			wantSeverity: "info",
		},
		{
			name:         "severity is matched case-insensitively and trimmed",
			r:            Result{TemplateID: "t", Info: json.RawMessage(`{"severity":" High "}`)},
			wantTitle:    "t",
			wantSeverity: "high",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := MapResult(tc.r, "https://example.invalid")
			if in.Title != tc.wantTitle {
				t.Errorf("Title = %q, want %q", in.Title, tc.wantTitle)
			}
			if in.Severity != tc.wantSeverity {
				t.Errorf("Severity = %q, want %q", in.Severity, tc.wantSeverity)
			}
		})
	}
}

func TestNormalizeSeverity(t *testing.T) {
	cases := map[string]string{
		"critical": "critical",
		"High":     "high",
		" medium ": "medium",
		"LOW":      "low",
		"info":     "info",
		"unknown":  "info",
		"":         "info",
		"garbage":  "info",
	}
	for in, want := range cases {
		if got := normalizeSeverity(in); got != want {
			t.Errorf("normalizeSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTruncateUTF8(t *testing.T) {
	if got := truncateUTF8("hello", 100); got != "hello" {
		t.Errorf("truncateUTF8 under the limit = %q, want unchanged", got)
	}
	if got := truncateUTF8("hello", 0); got != "" {
		t.Errorf("truncateUTF8(_, 0) = %q, want empty", got)
	}

	// '€' is 3 bytes in UTF-8 (E2 82 AC); cutting at every possible byte
	// length around it must never produce an invalid partial rune.
	s := strings.Repeat("a", 10) + "€"
	for max := 0; max <= len(s)+2; max++ {
		got := truncateUTF8(s, max)
		if !utf8.ValidString(got) {
			t.Fatalf("truncateUTF8(_, %d) = %q, not valid UTF-8", max, got)
		}
	}
}

func TestScannerScan_Success(t *testing.T) {
	run := func(_ context.Context, _ string, _ []string) ([]byte, error) {
		return []byte(sampleJSONL), nil
	}
	s := &Scanner{BinaryPath: "fake-nuclei", Run: run}
	rec := &fakeRecorder{}

	n, err := s.Scan(context.Background(), rec, "https://example.invalid")
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if n != 2 || len(rec.inputs) != 2 {
		t.Fatalf("recorded %d, want 2; rec.inputs has %d entries", n, len(rec.inputs))
	}
	for _, in := range rec.inputs {
		if in.Worker != Worker {
			t.Errorf("Worker = %q, want %q", in.Worker, Worker)
		}
		if in.VulnClass != VulnClass {
			t.Errorf("VulnClass = %q, want %q", in.VulnClass, VulnClass)
		}
	}
}

func TestScannerScan_RequiresTarget(t *testing.T) {
	called := false
	run := func(_ context.Context, _ string, _ []string) ([]byte, error) {
		called = true
		return nil, nil
	}
	s := &Scanner{BinaryPath: "fake-nuclei", Run: run}
	_, err := s.Scan(context.Background(), &fakeRecorder{}, "   ")
	if !errors.Is(err, ErrTargetRequired) {
		t.Fatalf("err = %v, want ErrTargetRequired", err)
	}
	if called {
		t.Error("Run was invoked despite a blank target")
	}
}

func TestScannerScan_RunError(t *testing.T) {
	wantErr := errors.New("boom")
	run := func(_ context.Context, _ string, _ []string) ([]byte, error) {
		return nil, wantErr
	}
	s := &Scanner{BinaryPath: "fake-nuclei", Run: run}
	rec := &fakeRecorder{}
	n, err := s.Scan(context.Background(), rec, "https://example.invalid")
	if n != 0 {
		t.Errorf("n = %d, want 0", n)
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want it to wrap %v", err, wantErr)
	}
	if len(rec.inputs) != 0 {
		t.Errorf("recorder was called despite a run error")
	}
}

func TestScannerScan_RecordErrorOnOneResultDoesNotDropOthers(t *testing.T) {
	run := func(_ context.Context, _ string, _ []string) ([]byte, error) {
		return []byte(sampleJSONL), nil
	}
	boom := errors.New("insert failed")
	rec := &fakeRecorder{
		errFor: func(in db.RecordExternalFindingInput) error {
			if in.Title == "Apache Log4j RCE" {
				return boom
			}
			return nil
		},
	}
	s := &Scanner{BinaryPath: "fake-nuclei", Run: run}
	n, err := s.Scan(context.Background(), rec, "https://example.invalid")
	if n != 1 {
		t.Errorf("recorded = %d, want 1 (the other result should still be recorded)", n)
	}
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want it to wrap %v", err, boom)
	}
}

func TestScan_PackageLevelRequiresTarget(t *testing.T) {
	// Exercises the package-level convenience entry point. It never reaches
	// binary resolution (it fails on the blank target first), so this stays
	// hermetic without needing BinaryPath/Run overrides.
	_, err := Scan(context.Background(), &fakeRecorder{}, "")
	if !errors.Is(err, ErrTargetRequired) {
		t.Fatalf("err = %v, want ErrTargetRequired", err)
	}
}

func TestScannerScan_BinaryNotFoundWhenNoOverride(t *testing.T) {
	if _, err := exec.LookPath(DefaultBinary); err == nil {
		t.Skip("nuclei happens to be installed on PATH in this environment; this test only covers the not-found path")
	}
	s := &Scanner{} // no BinaryPath override, no Run override: a real PATH lookup
	_, err := s.Scan(context.Background(), &fakeRecorder{}, "https://example.invalid")
	if !errors.Is(err, ErrBinaryNotFound) {
		t.Fatalf("err = %v, want ErrBinaryNotFound", err)
	}
}

// TestScannerScan_RealBinaryIntegration is the one test in this file that
// runs the actual nuclei binary and the actual Scan code path end to end
// (build args -> subprocess -> parse -> map -> record). It is skipped
// whenever nuclei isn't on PATH (true for this sandbox and for CI, per the
// ticket), so it never blocks `go test`. When nuclei *is* available, it
// still makes no real network call: both the target and the template are
// local to the test (an httptest.Server on loopback and a temp-file
// template this test writes itself), so it doesn't depend on nuclei's
// community template set being present or up to date either.
func TestScannerScan_RealBinaryIntegration(t *testing.T) {
	bin, err := exec.LookPath(DefaultBinary)
	if err != nil {
		t.Skip("nuclei binary not found on PATH; skipping real-binary integration test")
	}

	const marker = "FIXPOINT_NUCLEI_SMOKE_MARKER"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, marker)
	}))
	defer srv.Close()

	tmplPath := filepath.Join(t.TempDir(), "fixpoint-smoke-test.yaml")
	tmplBody := "id: fixpoint-smoke-test\n\n" +
		"info:\n" +
		"  name: Fixpoint smoke-test marker\n" +
		"  author: fixpoint\n" +
		"  severity: low\n" +
		"  description: Matches a marker this test's own local httptest server serves; verifies Scan's subprocess and parsing plumbing end-to-end against the real nuclei binary.\n\n" +
		"http:\n" +
		"  - method: GET\n" +
		"    path:\n" +
		"      - \"{{BaseURL}}/\"\n" +
		"    matchers:\n" +
		"      - type: word\n" +
		"        part: body\n" +
		"        words:\n" +
		"          - \"" + marker + "\"\n"
	if err := os.WriteFile(tmplPath, []byte(tmplBody), 0o600); err != nil {
		t.Fatalf("write temp template: %v", err)
	}

	s := &Scanner{BinaryPath: bin, Extra: []string{"-t", tmplPath}}
	rec := &fakeRecorder{}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	n, err := s.Scan(ctx, rec, srv.URL)
	if err != nil {
		t.Fatalf("Scan against the real nuclei binary: %v", err)
	}
	if n != 1 || len(rec.inputs) != 1 {
		t.Fatalf("got %d finding(s) (recorded=%d), want exactly 1 -- rec.inputs=%+v", n, len(rec.inputs), rec.inputs)
	}
	if rec.inputs[0].Worker != Worker {
		t.Errorf("Worker = %q, want %q", rec.inputs[0].Worker, Worker)
	}
	if rec.inputs[0].Title == "" {
		t.Errorf("Title is empty")
	}
}
