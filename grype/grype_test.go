package grype

import (
	"context"
	"os/exec"
	"strings"
	"testing"

	"github.com/cilliers57/fixpoint/db"
)

type fakeCall struct {
	path  string
	stdin []byte
	args  []string
}

// newFakeRunner returns a commandRunner that records every call into *calls
// and, keyed by path, returns the canned (output, error) pair from outputs
// -- no process is ever started. This is how GenerateSBOM/ScanSBOM/Report's
// orchestration (argument construction, stdin wiring, call sequencing, error
// propagation) is exercised without the real syft/grype binaries.
func newFakeRunner(t *testing.T, calls *[]fakeCall, outputs map[string][]byte, errs map[string]error) commandRunner {
	t.Helper()
	return func(_ context.Context, path string, stdin []byte, args ...string) ([]byte, error) {
		*calls = append(*calls, fakeCall{path: path, stdin: stdin, args: append([]string(nil), args...)})
		if err := errs[path]; err != nil {
			return nil, err
		}
		return outputs[path], nil
	}
}

func TestScannerGenerateSBOMBuildsExpectedCommand(t *testing.T) {
	var calls []fakeCall
	s := &Scanner{SyftPath: "syft", GrypePath: "grype", run: newFakeRunner(t, &calls, map[string][]byte{
		"syft": []byte(`{"bomFormat":"CycloneDX"}`),
	}, nil)}

	out, err := s.GenerateSBOM(context.Background(), "/repo/checkout")
	if err != nil {
		t.Fatalf("GenerateSBOM: %v", err)
	}
	if string(out) != `{"bomFormat":"CycloneDX"}` {
		t.Errorf("GenerateSBOM output = %q", out)
	}

	if len(calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(calls))
	}
	call := calls[0]
	if call.path != "syft" {
		t.Errorf("path = %q, want syft", call.path)
	}
	if call.stdin != nil {
		t.Errorf("stdin = %v, want nil (syft reads the workDir argument, not stdin)", call.stdin)
	}
	wantArgs := []string{"/repo/checkout", "-o", "cyclonedx-json"}
	if strings.Join(call.args, "|") != strings.Join(wantArgs, "|") {
		t.Errorf("args = %v, want %v", call.args, wantArgs)
	}
}

func TestScannerGenerateSBOMWrapsError(t *testing.T) {
	var calls []fakeCall
	boom := errExec("syft: command not found")
	s := &Scanner{SyftPath: "syft", GrypePath: "grype", run: newFakeRunner(t, &calls, nil, map[string]error{"syft": boom})}

	_, err := s.GenerateSBOM(context.Background(), "/repo/checkout")
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "/repo/checkout") {
		t.Errorf("error %q should mention the workDir", err)
	}
}

func TestScannerScanSBOMParsesDocument(t *testing.T) {
	var calls []fakeCall
	s := &Scanner{SyftPath: "syft", GrypePath: "grype", run: newFakeRunner(t, &calls, map[string][]byte{
		"grype": []byte(sampleGrypeJSON),
	}, nil)}

	sbom := []byte(`{"bomFormat":"CycloneDX"}`)
	doc, err := s.ScanSBOM(context.Background(), sbom)
	if err != nil {
		t.Fatalf("ScanSBOM: %v", err)
	}
	if len(doc.Matches) != 3 {
		t.Fatalf("len(doc.Matches) = %d, want 3", len(doc.Matches))
	}

	if len(calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(calls))
	}
	call := calls[0]
	if call.path != "grype" {
		t.Errorf("path = %q, want grype", call.path)
	}
	if string(call.stdin) != string(sbom) {
		t.Errorf("stdin = %q, want the SBOM bytes piped in (the documented `cat sbom.json | grype` form)", call.stdin)
	}
	wantArgs := []string{"-o", "json"}
	if strings.Join(call.args, "|") != strings.Join(wantArgs, "|") {
		t.Errorf("args = %v, want %v", call.args, wantArgs)
	}
}

func TestScannerScanSBOMInvalidJSON(t *testing.T) {
	var calls []fakeCall
	s := &Scanner{SyftPath: "syft", GrypePath: "grype", run: newFakeRunner(t, &calls, map[string][]byte{
		"grype": []byte("not json"),
	}, nil)}

	if _, err := s.ScanSBOM(context.Background(), []byte("{}")); err == nil {
		t.Fatal("want an error decoding non-JSON grype output")
	}
}

func TestScannerPathDefaultsAndOverrides(t *testing.T) {
	zero := &Scanner{}
	if got := zero.syftPath(); got != "syft" {
		t.Errorf("zero-value syftPath() = %q, want syft", got)
	}
	if got := zero.grypePath(); got != "grype" {
		t.Errorf("zero-value grypePath() = %q, want grype", got)
	}
	if zero.runner() == nil {
		t.Error("zero-value runner() should fall back to runCommand, not nil")
	}

	custom := &Scanner{SyftPath: "/opt/tools/syft", GrypePath: "/opt/tools/grype"}
	if got := custom.syftPath(); got != "/opt/tools/syft" {
		t.Errorf("syftPath() = %q, want the override", got)
	}
	if got := custom.grypePath(); got != "/opt/tools/grype" {
		t.Errorf("grypePath() = %q, want the override", got)
	}
}

func TestNewScanner(t *testing.T) {
	s := NewScanner()
	if s.SyftPath != "syft" || s.GrypePath != "grype" {
		t.Errorf("NewScanner() = %+v, want syft/grype defaults", s)
	}
}

// TestScannerReport exercises the full Syft-generate -> Grype-scan ->
// BuildFindings -> db.RecordExternalFinding pipeline with a faked
// commandRunner (so no real syft/grype binary is needed) against a real
// Postgres, skipped via db.SkipPGUnavailable when none is configured --
// the same degrade-gracefully pattern every other DB-touching test in this
// repo uses (see db/external_findings_test.go).
func TestScannerReport(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	var calls []fakeCall
	s := &Scanner{SyftPath: "syft", GrypePath: "grype", run: newFakeRunner(t, &calls, map[string][]byte{
		"syft":  []byte(`{"bomFormat":"CycloneDX"}`),
		"grype": []byte(sampleGrypeJSON),
	}, nil)}

	recorded, err := s.Report(t.Context(), d, ReportInput{
		WorkDir:   "/repo/checkout",
		RepoURL:   "https://example.invalid/acme/widget",
		CommitSHA: "deadbeef",
	})
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	if recorded != 3 {
		t.Fatalf("recorded = %d, want 3", recorded)
	}

	if len(calls) != 2 {
		t.Fatalf("calls = %d, want 2 (syft then grype)", len(calls))
	}
	if calls[0].path != "syft" || calls[1].path != "grype" {
		t.Fatalf("call order = %q then %q, want syft then grype", calls[0].path, calls[1].path)
	}
	if string(calls[1].stdin) != `{"bomFormat":"CycloneDX"}` {
		t.Errorf("grype stdin = %q, want syft's SBOM output piped straight through", calls[1].stdin)
	}

	missing, err := d.ListExternalFindingsMissingTickets(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var found int
	for _, m := range missing {
		if m.Title == "CVE-2023-39325 in golang.org/x/net@0.16.0" ||
			m.Title == "CVE-2021-3121 in github.com/gogo/protobuf@1.3.1" ||
			m.Title == "CVE-2022-00000 in some-lib@2.0.0" {
			found++
		}
	}
	if found != 3 {
		t.Fatalf("found %d of the 3 recorded findings via ListExternalFindingsMissingTickets, want 3", found)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM external_findings WHERE worker='grype' AND repo_url=$1 AND commit_sha=$2`,
			"https://example.invalid/acme/widget", "deadbeef")
	})
}

// TestScannerIntegrationRealBinaries is a sanity check that the real `syft`
// and `grype` CLIs, if ever installed on the machine running `go test`,
// accept the exact arguments GenerateSBOM/ScanSBOM construct and can be
// piped together. It skips (never fails) when either binary is missing --
// exactly like trivy/checkov/sqlmap/etc. are expected to be missing in CI
// per this batch's ticket instructions -- so it adds coverage opportunistically
// without ever being a hermeticity risk.
func TestScannerIntegrationRealBinaries(t *testing.T) {
	if _, err := exec.LookPath("syft"); err != nil {
		t.Skip("syft not installed: " + err.Error())
	}
	if _, err := exec.LookPath("grype"); err != nil {
		t.Skip("grype not installed: " + err.Error())
	}

	s := NewScanner()
	ctx := t.Context()

	sbom, err := s.GenerateSBOM(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("GenerateSBOM: %v", err)
	}
	if _, err := s.ScanSBOM(ctx, sbom); err != nil {
		t.Fatalf("ScanSBOM: %v", err)
	}
}

// errExec is a tiny named error type so tests read clearly as "the subprocess
// failed", not "something returned errors.New".
type errExec string

func (e errExec) Error() string { return string(e) }
