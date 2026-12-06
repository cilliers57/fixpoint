package testssl

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/cilliers57/fixpoint/db"
)

// sampleOutput is a realistic, fixed testssl.sh --jsonfile payload: an
// informational header entry and two passed checks (INFO/OK — must be
// filtered out), plus two real issues (HIGH, MEDIUM — must become
// findings). Shape and field names (id/ip/port/severity/finding/cve/cwe)
// are testssl.sh's own documented --jsonfile layout.
const sampleOutput = `[
  {"id":"service","ip":"203.0.113.10","port":"443","severity":"INFO","finding":"HTTP","cve":"","cwe":""},
  {"id":"cert_chain_of_trust","ip":"203.0.113.10","port":"443","severity":"OK","finding":"passed","cve":"","cwe":""},
  {"id":"heartbleed","ip":"203.0.113.10","port":"443","severity":"OK","finding":"not vulnerable, no heartbeat extension","cve":"CVE-2014-0160","cwe":"CWE-119"},
  {"id":"POODLE_SSL","ip":"203.0.113.10","port":"443","severity":"HIGH","finding":"VULNERABLE (NOT ok), uses SSLv3 with CBC cipher suites","cve":"CVE-2014-3566","cwe":"CWE-310"},
  {"id":"cipher_weak","ip":"203.0.113.10","port":"443","severity":"MEDIUM","finding":"RC4 cipher suites offered","cve":"","cwe":"CWE-326"}
]`

// fakeRecorder is a Recorder that just captures the inputs it's called
// with, so the JSON-parsing -> RecordExternalFinding-input mapping can be
// checked with no database and no subprocess.
type fakeRecorder struct {
	recorded []db.RecordExternalFindingInput
}

func (f *fakeRecorder) RecordExternalFinding(_ context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error) {
	f.recorded = append(f.recorded, in)
	return &db.ExternalFinding{ID: int64(len(f.recorded))}, nil
}

func TestRecordFindingsFiltersInformationalEntries(t *testing.T) {
	rec := &fakeRecorder{}
	n, err := recordFindings(context.Background(), rec, []byte(sampleOutput), "https://example.invalid/acme/widget", "deadbeef")
	if err != nil {
		t.Fatalf("recordFindings: %v", err)
	}
	if n != 2 {
		t.Fatalf("recorded %d findings, want 2 (the INFO/OK entries must be filtered out)", n)
	}
	if len(rec.recorded) != 2 {
		t.Fatalf("recorder captured %d inputs, want 2", len(rec.recorded))
	}

	poodle := rec.recorded[0]
	if poodle.Worker != "testssl" {
		t.Errorf("Worker = %q, want testssl", poodle.Worker)
	}
	if poodle.VulnClass != "tls_misconfiguration" {
		t.Errorf("VulnClass = %q, want tls_misconfiguration", poodle.VulnClass)
	}
	if poodle.Severity != "high" {
		t.Errorf("Severity = %q, want high (mapped from testssl.sh's HIGH)", poodle.Severity)
	}
	if !strings.Contains(poodle.Title, "POODLE_SSL") || !strings.Contains(poodle.Title, "203.0.113.10:443") {
		t.Errorf("Title = %q, want it to mention POODLE_SSL and the target", poodle.Title)
	}
	if !strings.Contains(poodle.Evidence, "CVE-2014-3566") {
		t.Errorf("Evidence = %q, want it to carry the CVE", poodle.Evidence)
	}
	if poodle.RepoURL != "https://example.invalid/acme/widget" || poodle.CommitSHA != "deadbeef" {
		t.Errorf("RepoURL/CommitSHA not carried through: %+v", poodle)
	}
	var meta map[string]string
	if err := json.Unmarshal(poodle.Metadata, &meta); err != nil {
		t.Fatalf("metadata not valid JSON: %v", err)
	}
	if meta["id"] != "POODLE_SSL" {
		t.Errorf("metadata id = %q, want POODLE_SSL", meta["id"])
	}

	weak := rec.recorded[1]
	if weak.Severity != "medium" {
		t.Errorf("Severity = %q, want medium", weak.Severity)
	}
	if weak.Title != "cipher_weak (203.0.113.10:443)" {
		t.Errorf("Title = %q, want cipher_weak (203.0.113.10:443)", weak.Title)
	}
}

func TestRecordFindingsSkipsOnInvalidJSON(t *testing.T) {
	rec := &fakeRecorder{}
	if _, err := recordFindings(context.Background(), rec, []byte("not json"), "", ""); err == nil {
		t.Fatal("want an error for invalid testssl.sh output, got nil")
	}
	if len(rec.recorded) != 0 {
		t.Fatalf("recorder captured %d inputs on a parse failure, want 0", len(rec.recorded))
	}
}

func TestRecordFindingsNDJSONFallback(t *testing.T) {
	// Some testssl.sh invocations write one JSON object per line instead of
	// a wrapped array; recordFindings must handle both shapes.
	const ndjson = `{"id":"cert_chain_of_trust","ip":"203.0.113.10","port":"443","severity":"OK","finding":"passed","cve":"","cwe":""}
{"id":"ROBOT","ip":"203.0.113.10","port":"443","severity":"CRITICAL","finding":"VULNERABLE (NOT ok)","cve":"CVE-2017-13099","cwe":"CWE-203"}`
	rec := &fakeRecorder{}
	n, err := recordFindings(context.Background(), rec, []byte(ndjson), "", "")
	if err != nil {
		t.Fatalf("recordFindings: %v", err)
	}
	if n != 1 {
		t.Fatalf("recorded %d findings, want 1", n)
	}
	if rec.recorded[0].Severity != "critical" {
		t.Errorf("Severity = %q, want critical", rec.recorded[0].Severity)
	}
}

func TestRecordFindingsPropagatesRecorderError(t *testing.T) {
	rec := &failingRecorder{}
	_, err := recordFindings(context.Background(), rec, []byte(sampleOutput), "", "")
	if err == nil {
		t.Fatal("want an error when the recorder fails, got nil")
	}
}

type failingRecorder struct{}

func (failingRecorder) RecordExternalFinding(context.Context, db.RecordExternalFindingInput) (*db.ExternalFinding, error) {
	return nil, errors.New("boom")
}

func TestRunRequiresEndpoint(t *testing.T) {
	rec := &fakeRecorder{}
	if _, err := Run(context.Background(), rec, Input{}); err == nil {
		t.Fatal("want an error for a blank endpoint, got nil")
	}
	if len(rec.recorded) != 0 {
		t.Fatalf("recorder captured %d inputs for a rejected input, want 0", len(rec.recorded))
	}
}

// TestRunSmokeRealBinary is the one test in this package that actually
// shells out to testssl.sh. It's skipped whenever the binary isn't on PATH
// (true for CI and for most dev machines), the same gating pattern as
// server/customtool_test.go's python3-dependent tests.
func TestRunSmokeRealBinary(t *testing.T) {
	if _, err := exec.LookPath("testssl.sh"); err != nil {
		t.Skip("testssl.sh not on PATH")
	}
	rec := &fakeRecorder{}
	// badssl.com is a stable, purpose-built target for exercising TLS
	// scanners (it exists specifically to test tools like this one), so
	// it's a reasonable fixed target for a smoke test that needs a real
	// endpoint to point testssl.sh at.
	n, err := Run(context.Background(), rec, Input{Endpoint: "badssl.com:443"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	t.Logf("recorded %d finding(s) against badssl.com:443", n)
}
