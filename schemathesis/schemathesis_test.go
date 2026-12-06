package schemathesis

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cilliers57/fixpoint/db"
)

// sampleJUnitReport is a realistic "schemathesis run ... --junit-xml"
// report: one clean operation and two falsifying examples, modeled on
// Schemathesis's own JUnit output (the <failure> body is the same
// human-readable falsifying-example text it prints on the terminal: the
// specific request that triggered it, followed by the unexpected response).
const sampleJUnitReport = `<?xml version="1.0" encoding="utf-8"?>
<testsuites name="schemathesis" tests="3" failures="2" errors="0" time="5.812">
  <testsuite name="schemathesis" tests="3" failures="2" errors="0" time="5.812">
    <testcase name="GET /health" classname="schemathesis" time="0.084"/>
    <testcase name="GET /orders/{order_id}" classname="schemathesis" time="2.137">
      <failure message="1 check failed">1. Check 'not_a_server_error' failed for GET /orders/{order_id}

Received a response with 500 status code, which is not expected for this
operation. The schema only declares: 200, 404.

Falsifying example:

    Case(
        path_parameters={'order_id': '0'},
        headers={},
        cookies={},
        query={},
        body=NOT_SET,
    )

Reproduce with curl:

    curl -X GET http://127.0.0.1:8080/orders/0

Response: 500 Internal Server Error

    {"error": "division by zero", "trace": "order_total.py:42"}
</failure>
    </testcase>
    <testcase name="POST /users" classname="schemathesis" time="3.591">
      <failure message="1 check failed">1. Check 'response_schema_conformance' failed for POST /users

Response does not conform to the schema for status code 201:

    'email' is a required property

Falsifying example:

    Case(
        path_parameters={},
        headers={'Content-Type': 'application/json'},
        cookies={},
        query={},
        body={'name': ''},
    )

Reproduce with curl:

    curl -X POST http://127.0.0.1:8080/users -H 'Content-Type: application/json' -d '{"name": ""}'

Response: 201 Created

    {"id": 42, "name": ""}
</failure>
    </testcase>
  </testsuite>
</testsuites>
`

func TestParseSchemathesisJUnitReport(t *testing.T) {
	failures, err := parseSchemathesisJUnitReport([]byte(sampleJUnitReport))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(failures) != 2 {
		t.Fatalf("len(failures) = %d, want 2 (the clean GET /health testcase must be skipped)", len(failures))
	}

	if got, want := failures[0].Operation, "GET /orders/{order_id}"; got != want {
		t.Errorf("failures[0].Operation = %q, want %q", got, want)
	}
	if !strings.Contains(failures[0].Detail, "500 status code") {
		t.Errorf("failures[0].Detail missing expected request/response detail: %q", failures[0].Detail)
	}
	if !strings.Contains(failures[0].Detail, "division by zero") {
		t.Errorf("failures[0].Detail missing the unexpected response body: %q", failures[0].Detail)
	}

	if got, want := failures[1].Operation, "POST /users"; got != want {
		t.Errorf("failures[1].Operation = %q, want %q", got, want)
	}
	if !strings.Contains(failures[1].Detail, "response_schema_conformance") {
		t.Errorf("failures[1].Detail missing expected check name: %q", failures[1].Detail)
	}
}

func TestParseSchemathesisJUnitReportNoFailures(t *testing.T) {
	const clean = `<?xml version="1.0"?><testsuites><testsuite name="schemathesis"><testcase name="GET /health"/></testsuite></testsuites>`
	failures, err := parseSchemathesisJUnitReport([]byte(clean))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(failures) != 0 {
		t.Fatalf("len(failures) = %d, want 0 for a clean run", len(failures))
	}
}

func TestParseSchemathesisJUnitReportMalformed(t *testing.T) {
	_, err := parseSchemathesisJUnitReport([]byte("not xml at all"))
	if err == nil {
		t.Fatal("want an error for malformed XML, got nil")
	}
}

// --- report -> RecordExternalFindingInput mapping --------------------------

func TestSchemathesisFindingInputMapping(t *testing.T) {
	failures, err := parseSchemathesisJUnitReport([]byte(sampleJUnitReport))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	inputs := make([]db.RecordExternalFindingInput, len(failures))
	for i, f := range failures {
		inputs[i] = schemathesisFindingInput(f, "https://example.invalid/acme/widget", "deadbeef")
	}

	serverErrorInput := inputs[0]
	if serverErrorInput.Worker != "schemathesis" {
		t.Errorf("Worker = %q, want schemathesis", serverErrorInput.Worker)
	}
	if serverErrorInput.VulnClass != "api_contract_violation" {
		t.Errorf("VulnClass = %q, want api_contract_violation", serverErrorInput.VulnClass)
	}
	if serverErrorInput.Severity != "high" {
		t.Errorf("Severity = %q, want high for an unexpected 500", serverErrorInput.Severity)
	}
	if !strings.Contains(serverErrorInput.Title, "GET /orders/{order_id}") {
		t.Errorf("Title = %q, want it to name the operation", serverErrorInput.Title)
	}
	if !strings.Contains(serverErrorInput.Evidence, "curl -X GET") {
		t.Errorf("Evidence = %q, want the triggering request", serverErrorInput.Evidence)
	}
	if !strings.Contains(serverErrorInput.Evidence, "division by zero") {
		t.Errorf("Evidence = %q, want the unexpected response", serverErrorInput.Evidence)
	}
	if serverErrorInput.RepoURL != "https://example.invalid/acme/widget" || serverErrorInput.CommitSHA != "deadbeef" {
		t.Errorf("RepoURL/CommitSHA = %q/%q, want the passed-through values", serverErrorInput.RepoURL, serverErrorInput.CommitSHA)
	}

	schemaViolationInput := inputs[1]
	if schemaViolationInput.Severity != "medium" {
		t.Errorf("Severity = %q, want medium for a plain schema-conformance violation", schemaViolationInput.Severity)
	}
}

// --- orchestration, with a fake subprocess runner and an in-memory recorder

// fakeRecorder is an in-memory FindingRecorder -- no live Postgres needed to
// test RunSchemathesis's own orchestration logic.
type fakeRecorder struct {
	mu     sync.Mutex
	calls  []db.RecordExternalFindingInput
	nextID int64
}

func (r *fakeRecorder) RecordExternalFinding(_ context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, in)
	r.nextID++
	return &db.ExternalFinding{ID: r.nextID, Worker: in.Worker, VulnClass: in.VulnClass, Title: in.Title, Severity: in.Severity}, nil
}

// reportPathFromArgs finds the path following "--junit-xml" in an argument
// list, however ExtraArgs may have shifted the rest around.
func reportPathFromArgs(args []string) string {
	for i, a := range args {
		if a == "--junit-xml" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func TestRunSchemathesisWritesFindings(t *testing.T) {
	var gotArgs []string
	var gotBinary string
	fakeRun := func(_ context.Context, binary string, args []string) error {
		gotBinary = binary
		gotArgs = args
		// Simulate what the real "schemathesis run" subprocess does: write
		// the report to the --junit-xml path, then exit non-zero because it
		// found falsifying examples -- the normal "there are failures"
		// outcome, not a broken invocation.
		if err := os.WriteFile(reportPathFromArgs(args), []byte(sampleJUnitReport), 0o644); err != nil {
			return err
		}
		return fakeExitError(t)
	}

	rec := &fakeRecorder{}
	cfg := SchemathesisConfig{
		SchemaPathOrURL: "https://example.invalid/openapi.json",
		RepoURL:         "https://example.invalid/acme/widget",
		CommitSHA:       "deadbeef",
	}
	findings, err := runSchemathesis(t.Context(), rec, cfg, fakeRun)
	if err != nil {
		t.Fatalf("runSchemathesis: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("len(findings) = %d, want 2", len(findings))
	}

	if gotBinary != "schemathesis" {
		t.Errorf("binary = %q, want schemathesis (default)", gotBinary)
	}
	wantArgsPrefix := []string{"run", cfg.SchemaPathOrURL, "--junit-xml"}
	if len(gotArgs) < len(wantArgsPrefix) {
		t.Fatalf("args = %v, too short", gotArgs)
	}
	for i, want := range wantArgsPrefix {
		if gotArgs[i] != want {
			t.Errorf("args[%d] = %q, want %q (args: %v)", i, gotArgs[i], want, gotArgs)
		}
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.calls) != 2 {
		t.Fatalf("recorder got %d calls, want 2", len(rec.calls))
	}
	for _, c := range rec.calls {
		if c.Worker != "schemathesis" {
			t.Errorf("recorded call Worker = %q, want schemathesis", c.Worker)
		}
	}
}

func TestRunSchemathesisExtraArgsAreAppended(t *testing.T) {
	var gotArgs []string
	fakeRun := func(_ context.Context, _ string, args []string) error {
		gotArgs = args
		return os.WriteFile(reportPathFromArgs(args), []byte(`<testsuites><testsuite name="x"/></testsuites>`), 0o644)
	}
	cfg := SchemathesisConfig{
		SchemaPathOrURL: "schema.json",
		ExtraArgs:       []string{"--checks", "all"},
	}
	if _, err := runSchemathesis(t.Context(), &fakeRecorder{}, cfg, fakeRun); err != nil {
		t.Fatalf("runSchemathesis: %v", err)
	}
	if len(gotArgs) < 2 || gotArgs[len(gotArgs)-2] != "--checks" || gotArgs[len(gotArgs)-1] != "all" {
		t.Fatalf("args = %v, want ExtraArgs appended at the end", gotArgs)
	}
}

func TestRunSchemathesisNoFailuresIsNotAnError(t *testing.T) {
	fakeRun := func(_ context.Context, _ string, args []string) error {
		const clean = `<?xml version="1.0"?><testsuites><testsuite name="schemathesis"><testcase name="GET /health"/></testsuite></testsuites>`
		return os.WriteFile(reportPathFromArgs(args), []byte(clean), 0o644)
	}
	rec := &fakeRecorder{}
	findings, err := runSchemathesis(t.Context(), rec, SchemathesisConfig{SchemaPathOrURL: "schema.json"}, fakeRun)
	if err != nil {
		t.Fatalf("runSchemathesis: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("len(findings) = %d, want 0 for a clean run", len(findings))
	}
	if len(rec.calls) != 0 {
		t.Fatalf("recorder got %d calls, want 0 for a clean run", len(rec.calls))
	}
}

func TestRunSchemathesisRequiresSchema(t *testing.T) {
	calledRun := false
	fakeRun := func(context.Context, string, []string) error {
		calledRun = true
		return nil
	}
	_, err := runSchemathesis(t.Context(), &fakeRecorder{}, SchemathesisConfig{}, fakeRun)
	if !errors.Is(err, ErrSchemathesisSchemaRequired) {
		t.Fatalf("err = %v, want ErrSchemathesisSchemaRequired", err)
	}
	if calledRun {
		t.Error("the subprocess runner was called despite a missing schema")
	}
}

func TestRunSchemathesisNonExitErrorIsFatalEvenWithAReport(t *testing.T) {
	// Unlike a non-zero *exec.ExitError (tolerated -- see
	// TestRunSchemathesisWritesFindings), any other failure (binary not
	// found, context deadline, ...) is always fatal, even if a report
	// happened to already be sitting at the expected path.
	fakeRun := func(_ context.Context, _ string, args []string) error {
		_ = os.WriteFile(reportPathFromArgs(args), []byte(sampleJUnitReport), 0o644)
		return errors.New(`exec: "schemathesis": executable file not found in $PATH`)
	}
	_, err := runSchemathesis(t.Context(), &fakeRecorder{}, SchemathesisConfig{SchemaPathOrURL: "schema.json"}, fakeRun)
	if !errors.Is(err, ErrSchemathesisRun) {
		t.Fatalf("err = %v, want it to wrap ErrSchemathesisRun", err)
	}
}

func TestRunSchemathesisMissingReportIsFatal(t *testing.T) {
	fakeRun := func(context.Context, string, []string) error { return nil } // reports success but writes nothing
	_, err := runSchemathesis(t.Context(), &fakeRecorder{}, SchemathesisConfig{SchemaPathOrURL: "schema.json", ReportDir: t.TempDir()}, fakeRun)
	if !errors.Is(err, ErrSchemathesisRun) {
		t.Fatalf("err = %v, want it to wrap ErrSchemathesisRun when no report was written", err)
	}
}

func TestRunSchemathesisPropagatesRecorderError(t *testing.T) {
	fakeRun := func(_ context.Context, _ string, args []string) error {
		return os.WriteFile(reportPathFromArgs(args), []byte(sampleJUnitReport), 0o644)
	}
	wantErr := errors.New("db unavailable")
	rec := &failingRecorder{err: wantErr}
	_, err := runSchemathesis(t.Context(), rec, SchemathesisConfig{SchemaPathOrURL: "schema.json"}, fakeRun)
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want it to wrap %v", err, wantErr)
	}
}

type failingRecorder struct{ err error }

func (r *failingRecorder) RecordExternalFinding(context.Context, db.RecordExternalFindingInput) (*db.ExternalFinding, error) {
	return nil, r.err
}

// fakeExitError returns a genuine *exec.ExitError with a non-zero exit code
// by re-executing this test binary as a subprocess -- the standard trick
// (also used in net/http's and os/exec's own tests) for obtaining a real
// *exec.ExitError without depending on any OS-provided binary like
// "false" or "cmd.exe".
func fakeExitError(t *testing.T) error {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=TestHelperProcess")
	cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1")
	err := cmd.Run()
	if err == nil {
		t.Fatal("fakeExitError: helper process exited 0, want non-zero")
	}
	return err
}

// TestHelperProcess isn't a real test: it's a no-op unless invoked the way
// fakeExitError invokes it (as a subprocess with GO_WANT_HELPER_PROCESS=1),
// in which case it deliberately exits non-zero.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	os.Exit(1)
}

// --- real-binary smoke test -------------------------------------------------

// sampleOpenAPISchemaTemplate describes one endpoint against a server URL
// filled in at test time (the local httptest.Server below).
const sampleOpenAPISchemaTemplate = `{
  "openapi": "3.0.0",
  "info": {"title": "schemathesis smoke test", "version": "1.0.0"},
  "servers": [{"url": "__BASE_URL__"}],
  "paths": {
    "/widgets/{id}": {
      "get": {
        "operationId": "getWidget",
        "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
        "responses": {
          "200": {
            "description": "ok",
            "content": {"application/json": {"schema": {
              "type": "object",
              "properties": {"id": {"type": "string"}, "name": {"type": "string"}},
              "required": ["id", "name"]
            }}}
          }
        }
      }
    }
  }
}`

// TestSchemathesisRealBinarySmoke exercises the real "schemathesis" CLI
// end-to-end (real subprocess, real JUnit report on disk, real parsing)
// against a tiny local OpenAPI schema and target server. Skipped -- the same
// idea as db/testpg.go's SkipPGUnavailable, applied here to a missing binary
// instead of a missing database -- whenever "schemathesis" isn't on PATH,
// which includes this repo's own "go test ./..." box and CI.
func TestSchemathesisRealBinarySmoke(t *testing.T) {
	if _, err := exec.LookPath("schemathesis"); err != nil {
		t.Skip("schemathesis not installed, skipping real-binary smoke test")
	}

	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mux.HandleFunc("/widgets/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": r.PathValue("id"), "name": "widget"})
	})
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(strings.ReplaceAll(sampleOpenAPISchemaTemplate, "__BASE_URL__", srv.URL)))
	})

	rec := &fakeRecorder{}
	cfg := SchemathesisConfig{
		SchemaPathOrURL: srv.URL + "/openapi.json",
		Timeout:         60 * time.Second,
	}
	findings, err := RunSchemathesis(t.Context(), rec, cfg)
	if err != nil {
		t.Fatalf("RunSchemathesis against the real schemathesis binary: %v", err)
	}
	t.Logf("real schemathesis run reported %d finding(s)", len(findings))

	rec.mu.Lock()
	defer rec.mu.Unlock()
	for _, in := range rec.calls {
		if in.Worker != "schemathesis" {
			t.Errorf("recorded call Worker = %q, want schemathesis", in.Worker)
		}
		if in.VulnClass != "api_contract_violation" {
			t.Errorf("recorded call VulnClass = %q, want api_contract_violation", in.VulnClass)
		}
	}
}
