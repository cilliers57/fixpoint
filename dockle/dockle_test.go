package dockle

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/cilliers57/fixpoint/db"
)

// sampleDockleReport is a realistic fixed sample of `dockle --format json`
// output (shape and check codes from dockle's own documented CIS-DI-*/
// DKL-*-* checks), used by every hermetic test below. No real dockle
// process is ever run to produce it.
const sampleDockleReport = `{
  "summary": {"fatal": 1, "warn": 2, "info": 3, "skip": 1, "pass": 1},
  "details": [
    {
      "code": "CIS-DI-0001",
      "title": "Create a user for the container",
      "level": "WARN",
      "alerts": ["Last user should not be root"]
    },
    {
      "code": "CIS-DI-0006",
      "title": "Add HEALTHCHECK instruction to the container image",
      "level": "WARN",
      "alerts": ["not found HEALTHCHECK statement"]
    },
    {
      "code": "DKL-DI-0006",
      "title": "Avoid latest tag",
      "level": "INFO",
      "alerts": ["Avoid 'latest' tag"]
    },
    {
      "code": "DKL-LI-0003",
      "title": "Avoid sensitive directory mounting",
      "level": "INFO",
      "alerts": [
        "Suspicious ENV key found : [AWS_SECRET_ACCESS_KEY]",
        "Suspicious ENV key found : [DB_PASSWORD]"
      ]
    },
    {
      "code": "CIS-DI-0010",
      "title": "Do not store credentials in ENV variables",
      "level": "FATAL",
      "alerts": ["Suspicious ENV key found : [API_TOKEN]"]
    },
    {
      "code": "CIS-DI-0005",
      "title": "Enable Content trust for Docker",
      "level": "INFO",
      "alerts": []
    },
    {
      "code": "CIS-DI-0002",
      "title": "Use trusted base images for containers",
      "level": "PASS",
      "alerts": []
    },
    {
      "code": "DKL-DI-0001",
      "title": "Avoid empty password",
      "level": "SKIP",
      "alerts": ["No PASSWORD environment variable found"]
    }
  ]
}`

// wantFindingCount is sampleDockleReport's expected finding count after
// mapping: one per alert on every WARN/INFO/FATAL detail (CIS-DI-0001: 1,
// CIS-DI-0006: 1, DKL-DI-0006: 1, DKL-LI-0003: 2, CIS-DI-0010: 1,
// CIS-DI-0005: 1 via its title fallback), with the PASS and SKIP details
// excluded regardless of their own alerts.
const wantFindingCount = 7

func TestParseReportMapping(t *testing.T) {
	inputs, err := ParseReport([]byte(sampleDockleReport), "https://example.invalid/acme/widget", "deadbeef")
	if err != nil {
		t.Fatalf("ParseReport: %v", err)
	}
	if len(inputs) != wantFindingCount {
		t.Fatalf("got %d findings, want %d: %+v", len(inputs), wantFindingCount, inputs)
	}

	bySeverity := map[string]int{}
	for _, in := range inputs {
		if in.Worker != Worker {
			t.Errorf("Worker = %q, want %q", in.Worker, Worker)
		}
		if in.VulnClass != VulnClassContainerMisconfiguration {
			t.Errorf("VulnClass = %q, want %q", in.VulnClass, VulnClassContainerMisconfiguration)
		}
		if in.RepoURL != "https://example.invalid/acme/widget" {
			t.Errorf("RepoURL = %q, want forwarded value", in.RepoURL)
		}
		if in.CommitSHA != "deadbeef" {
			t.Errorf("CommitSHA = %q, want forwarded value", in.CommitSHA)
		}
		if in.Evidence == "" {
			t.Errorf("Evidence is empty for %q", in.Title)
		}
		if len(in.Metadata) == 0 {
			t.Errorf("Metadata is empty for %q", in.Title)
		}
		bySeverity[in.Severity]++
	}

	wantBySeverity := map[string]int{"critical": 1, "medium": 2, "low": 4}
	for sev, want := range wantBySeverity {
		if bySeverity[sev] != want {
			t.Errorf("severity %q count = %d, want %d (all: %v)", sev, bySeverity[sev], want, bySeverity)
		}
	}

	// The root-user WARN finding should be identifiable by code+title in
	// its Title, and carry its own alert text as Evidence.
	found := false
	for _, in := range inputs {
		if in.Title == "CIS-DI-0001: Create a user for the container" {
			found = true
			if in.Evidence != "Last user should not be root" {
				t.Errorf("Evidence = %q, want the root-user alert text", in.Evidence)
			}
			if in.Severity != "medium" {
				t.Errorf("Severity = %q, want medium for WARN", in.Severity)
			}
		}
	}
	if !found {
		t.Fatal("did not find the CIS-DI-0001 finding in the mapped inputs")
	}

	// DKL-LI-0003 has two alerts and must fan out into two findings, not one.
	sensitiveEnvCount := 0
	for _, in := range inputs {
		if in.Title == "DKL-LI-0003: Avoid sensitive directory mounting" {
			sensitiveEnvCount++
		}
	}
	if sensitiveEnvCount != 2 {
		t.Errorf("DKL-LI-0003 produced %d findings, want 2 (one per alert)", sensitiveEnvCount)
	}

	// CIS-DI-0005 has no alerts at all; the mapping must fall back to the
	// detail's own title as evidence rather than dropping it.
	for _, in := range inputs {
		if in.Title == "CIS-DI-0005: Enable Content trust for Docker" {
			if in.Evidence != "Enable Content trust for Docker" {
				t.Errorf("Evidence = %q, want the title fallback", in.Evidence)
			}
		}
	}
}

func TestParseReportSkipsPassAndSkipLevels(t *testing.T) {
	inputs, err := ParseReport([]byte(sampleDockleReport), "", "")
	if err != nil {
		t.Fatalf("ParseReport: %v", err)
	}
	for _, in := range inputs {
		if in.Title == "CIS-DI-0002: Use trusted base images for containers" {
			t.Error("a PASS-level detail produced a finding, want it excluded")
		}
		if in.Title == "DKL-DI-0001: Avoid empty password" {
			t.Error("a SKIP-level detail produced a finding (even though it had an alert), want it excluded")
		}
	}
}

func TestParseReportBareArrayShape(t *testing.T) {
	bare := `[
		{"code": "CIS-DI-0001", "title": "Create a user for the container", "level": "WARN", "alerts": ["Last user should not be root"]}
	]`
	inputs, err := ParseReport([]byte(bare), "repo", "sha")
	if err != nil {
		t.Fatalf("ParseReport(bare array): %v", err)
	}
	if len(inputs) != 1 {
		t.Fatalf("got %d findings, want 1", len(inputs))
	}
	if inputs[0].Severity != "medium" {
		t.Errorf("Severity = %q, want medium", inputs[0].Severity)
	}
}

func TestParseReportInvalidJSON(t *testing.T) {
	_, err := ParseReport([]byte("not json"), "repo", "sha")
	if err == nil {
		t.Fatal("want an error for invalid JSON, got nil")
	}
}

func TestParseReportEmptyDetails(t *testing.T) {
	inputs, err := ParseReport([]byte(`{"details": []}`), "repo", "sha")
	if err != nil {
		t.Fatalf("ParseReport: %v", err)
	}
	if len(inputs) != 0 {
		t.Fatalf("got %d findings, want 0", len(inputs))
	}
}

func TestHasDockerfile(t *testing.T) {
	dir := t.TempDir()
	if HasDockerfile(dir) {
		t.Fatal("HasDockerfile = true for an empty directory, want false")
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !HasDockerfile(dir) {
		t.Fatal("HasDockerfile = false with a Dockerfile present, want true")
	}
}

func TestHasDockerfileRejectsDirectoryNamedDockerfile(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "Dockerfile"), 0o755); err != nil {
		t.Fatal(err)
	}
	if HasDockerfile(dir) {
		t.Fatal("HasDockerfile = true for a directory named Dockerfile, want false")
	}
}

// fakeRecorder is a hermetic stand-in for *db.DB: it satisfies Recorder
// without a database connection, by just remembering what it was asked to
// record.
type fakeRecorder struct {
	calls  []db.RecordExternalFindingInput
	failAt int // 1-based call number to fail on; 0 means never fail
}

func (f *fakeRecorder) RecordExternalFinding(_ context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error) {
	f.calls = append(f.calls, in)
	if f.failAt != 0 && len(f.calls) == f.failAt {
		return nil, errors.New("fake recorder: simulated failure")
	}
	return &db.ExternalFinding{
		ID:        int64(len(f.calls)),
		Worker:    in.Worker,
		VulnClass: in.VulnClass,
		Title:     in.Title,
		Severity:  in.Severity,
	}, nil
}

func withDockerfile(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func failIfCalledRunner(t *testing.T) CommandRunner {
	t.Helper()
	return func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("dockle runner invoked, want Scan to short-circuit before running it")
		return nil, nil
	}
}

func TestScanNoDockerfileIsNoOp(t *testing.T) {
	rec := &fakeRecorder{}
	results, err := Scan(context.Background(), rec, Config{
		WorkDir: t.TempDir(), // no Dockerfile written
		Image:   "myapp:test",
		Runner:  failIfCalledRunner(t),
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if results != nil {
		t.Fatalf("results = %v, want nil", results)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("recorder was called %d times, want 0", len(rec.calls))
	}
}

func TestScanMissingImageErrors(t *testing.T) {
	rec := &fakeRecorder{}
	_, err := Scan(context.Background(), rec, Config{
		WorkDir: withDockerfile(t),
		Image:   "   ",
		Runner:  failIfCalledRunner(t),
	})
	if !errors.Is(err, ErrImageRequired) {
		t.Fatalf("err = %v, want ErrImageRequired", err)
	}
}

func TestScanWrapsRunnerError(t *testing.T) {
	rec := &fakeRecorder{}
	wantErr := errors.New("binary not found")
	_, err := Scan(context.Background(), rec, Config{
		WorkDir: withDockerfile(t),
		Image:   "myapp:test",
		Runner: func(context.Context, string, ...string) ([]byte, error) {
			return nil, wantErr
		},
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want it to wrap %v", err, wantErr)
	}
	if len(rec.calls) != 0 {
		t.Fatalf("recorder was called %d times, want 0 after a runner error", len(rec.calls))
	}
}

func TestScanRunsDockleAndRecordsEachFinding(t *testing.T) {
	var gotBin string
	var gotArgs []string
	runner := func(_ context.Context, bin string, args ...string) ([]byte, error) {
		gotBin = bin
		gotArgs = args
		return []byte(sampleDockleReport), nil
	}

	rec := &fakeRecorder{}
	results, err := Scan(context.Background(), rec, Config{
		WorkDir:   withDockerfile(t),
		Image:     "myapp:test",
		RepoURL:   "https://example.invalid/acme/widget",
		CommitSHA: "deadbeef",
		Runner:    runner,
	})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if gotBin != "dockle" {
		t.Errorf("binary = %q, want dockle", gotBin)
	}
	wantArgs := []string{"--format", "json", "myapp:test"}
	if !equalStrings(gotArgs, wantArgs) {
		t.Errorf("args = %v, want %v", gotArgs, wantArgs)
	}

	if len(results) != wantFindingCount {
		t.Fatalf("got %d results, want %d", len(results), wantFindingCount)
	}
	if len(rec.calls) != wantFindingCount {
		t.Fatalf("recorder was called %d times, want %d (once per finding)", len(rec.calls), wantFindingCount)
	}
	for _, in := range rec.calls {
		if in.Worker != "dockle" {
			t.Errorf("recorded Worker = %q, want dockle", in.Worker)
		}
		if in.VulnClass != "container_misconfiguration" {
			t.Errorf("recorded VulnClass = %q, want container_misconfiguration", in.VulnClass)
		}
	}
}

func TestScanCustomDockleBinIsUsed(t *testing.T) {
	var gotBin string
	runner := func(_ context.Context, bin string, args ...string) ([]byte, error) {
		gotBin = bin
		return []byte(`{"details": []}`), nil
	}
	rec := &fakeRecorder{}
	if _, err := Scan(context.Background(), rec, Config{
		WorkDir:   withDockerfile(t),
		Image:     "myapp:test",
		DockleBin: "/opt/bin/dockle",
		Runner:    runner,
	}); err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if gotBin != "/opt/bin/dockle" {
		t.Errorf("binary = %q, want the configured override", gotBin)
	}
}

func TestScanReturnsPartialResultsOnRecorderError(t *testing.T) {
	runner := func(context.Context, string, ...string) ([]byte, error) {
		return []byte(sampleDockleReport), nil
	}
	rec := &fakeRecorder{failAt: 2} // fail recording the second finding
	results, err := Scan(context.Background(), rec, Config{
		WorkDir: withDockerfile(t),
		Image:   "myapp:test",
		Runner:  runner,
	})
	if err == nil {
		t.Fatal("want an error when the recorder fails, got nil")
	}
	if len(results) != 1 {
		t.Fatalf("got %d partial results, want 1 (the one successful call before the failure)", len(results))
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestDockleBinarySmoke is the one test in this package that touches a real
// process. It never requires Docker or network access -- just that the
// dockle binary itself is on PATH, since scanning a real image is already
// covered structurally by TestScanRunsDockleAndRecordsEachFinding via the
// injected Runner. It is skipped (not failed) wherever dockle isn't
// installed, including CI.
func TestDockleBinarySmoke(t *testing.T) {
	if _, err := exec.LookPath("dockle"); err != nil {
		t.Skip("dockle not found on PATH; skipping real-binary smoke test")
	}
	out, err := Exec(context.Background(), "dockle", "--version")
	if err != nil {
		t.Fatalf("dockle --version: %v", err)
	}
	if len(bytes.TrimSpace(out)) == 0 {
		t.Fatal("dockle --version produced no output")
	}
}
