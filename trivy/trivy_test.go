package trivy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cilliers57/fixpoint/db"
)

// Fixed sample JSON, shaped like trivy's own report
// (github.com/aquasecurity/trivy/pkg/types.Report) for each of the three
// modes this package runs. No process is executed and no network is used
// to produce or consume these — they are verified against trivy's
// documented/source field names (Results[].{Vulnerabilities,
// Misconfigurations, Secrets}), not against a live trivy run.

const sampleVulnJSON = `{
  "SchemaVersion": 2,
  "ArtifactName": ".",
  "ArtifactType": "filesystem",
  "Results": [
    {
      "Target": "package-lock.json",
      "Class": "lang-pkgs",
      "Type": "npm",
      "Vulnerabilities": [
        {
          "VulnerabilityID": "CVE-2021-23337",
          "PkgID": "lodash@4.17.20",
          "PkgName": "lodash",
          "InstalledVersion": "4.17.20",
          "FixedVersion": "4.17.21",
          "Status": "fixed",
          "SeveritySource": "ghsa",
          "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2021-23337",
          "Title": "lodash: command injection via template",
          "Description": "lodash versions prior to 4.17.21 are vulnerable to Command Injection via the template function.",
          "Severity": "HIGH",
          "CweIDs": ["CWE-94"]
        },
        {
          "VulnerabilityID": "CVE-2020-99999",
          "PkgID": "example-lib@1.0.0",
          "PkgName": "example-lib",
          "InstalledVersion": "1.0.0",
          "Status": "affected",
          "Severity": "UNKNOWN",
          "Description": "An example vulnerability with no Title field, to exercise the Description fallback for Summary, and no FixedVersion, to exercise the none-available fallback."
        }
      ]
    }
  ]
}`

const sampleConfigJSON = `{
  "SchemaVersion": 2,
  "ArtifactName": ".",
  "ArtifactType": "filesystem",
  "Results": [
    {
      "Target": "main.tf",
      "Class": "config",
      "Type": "terraform",
      "MisconfSummary": {"Successes": 8, "Failures": 2, "Exceptions": 0},
      "Misconfigurations": [
        {
          "Type": "Terraform Security Check",
          "ID": "AVD-AWS-0107",
          "AVDID": "AVD-AWS-0107",
          "Title": "Security group rule allows ingress from public internet",
          "Description": "Opening up ports to the public internet is generally to be avoided. AWS maintains a limited number of ports open to the public internet for cases such as HTTP/HTTPS.",
          "Message": "Security group rule allows ingress from public internet.",
          "Namespace": "builtin.aws.ec2.aws0107",
          "Resolution": "Set a more restrictive cidr range",
          "Severity": "CRITICAL",
          "PrimaryURL": "https://avd.aquasec.com/misconfig/avd-aws-0107",
          "Status": "FAIL",
          "CauseMetadata": {
            "Resource": "aws_security_group_rule.ingress_all",
            "Provider": "AWS",
            "Service": "ec2",
            "StartLine": 12,
            "EndLine": 18
          }
        },
        {
          "Type": "Terraform Security Check",
          "ID": "AVD-AWS-0099",
          "AVDID": "AVD-AWS-0099",
          "Title": "A passing check that must not be reported",
          "Severity": "LOW",
          "Status": "PASS",
          "CauseMetadata": {"Resource": "aws_s3_bucket.ok", "Provider": "AWS", "Service": "s3"}
        }
      ]
    }
  ]
}`

const sampleSecretJSON = `{
  "SchemaVersion": 2,
  "ArtifactName": ".",
  "ArtifactType": "filesystem",
  "Results": [
    {
      "Target": "config/example.env",
      "Class": "secret",
      "Secrets": [
        {
          "RuleID": "aws-access-key-id",
          "Category": "AWS",
          "Severity": "CRITICAL",
          "Title": "AWS Access Key ID",
          "StartLine": 4,
          "EndLine": 4,
          "Match": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
        },
        {
          "RuleID": "generic-api-key",
          "Category": "generic",
          "Severity": "MEDIUM",
          "StartLine": 10,
          "EndLine": 10,
          "Match": "api_key=s3cr3t-example-value"
        }
      ]
    }
  ]
}`

func TestParseVulnReport(t *testing.T) {
	items, err := parseVulnReport([]byte(sampleVulnJSON), "https://example.invalid/acme/widget", "deadbeef")
	if err != nil {
		t.Fatalf("parseVulnReport: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("len(items) = %d, want 2", len(items))
	}

	first := items[0]
	if first.Worker != Worker {
		t.Errorf("Worker = %q, want %q", first.Worker, Worker)
	}
	if first.VulnClass != VulnClassDependency {
		t.Errorf("VulnClass = %q, want %q", first.VulnClass, VulnClassDependency)
	}
	if first.Title != "CVE-2021-23337 in lodash" {
		t.Errorf("Title = %q", first.Title)
	}
	if first.Severity != "high" {
		t.Errorf("Severity = %q, want high", first.Severity)
	}
	if first.Summary != "lodash: command injection via template" {
		t.Errorf("Summary = %q", first.Summary)
	}
	if !strings.Contains(first.Evidence, "lodash@4.17.20") || !strings.Contains(first.Evidence, "4.17.21") || !strings.Contains(first.Evidence, "package-lock.json") {
		t.Errorf("Evidence = %q, want it to mention package, installed/fixed versions and target", first.Evidence)
	}
	if first.RepoURL != "https://example.invalid/acme/widget" || first.CommitSHA != "deadbeef" {
		t.Errorf("RepoURL/CommitSHA not passed through: %+v", first)
	}

	second := items[1]
	if second.Severity != "info" {
		t.Errorf("Severity = %q, want info for trivy's UNKNOWN severity", second.Severity)
	}
	if second.Summary == "" || !strings.Contains(second.Summary, "example vulnerability") {
		t.Errorf("Summary = %q, want it to fall back to Description when Title is empty", second.Summary)
	}
	if !strings.Contains(second.Evidence, "none available") {
		t.Errorf("Evidence = %q, want \"none available\" fallback for a missing FixedVersion", second.Evidence)
	}
}

func TestParseConfigReport(t *testing.T) {
	items, err := parseConfigReport([]byte(sampleConfigJSON), "https://example.invalid/acme/widget", "deadbeef")
	if err != nil {
		t.Fatalf("parseConfigReport: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("len(items) = %d, want 1 (the PASS entry must be filtered out)", len(items))
	}

	got := items[0]
	if got.VulnClass != VulnClassIaC {
		t.Errorf("VulnClass = %q, want %q", got.VulnClass, VulnClassIaC)
	}
	if got.Title != "AVD-AWS-0107: Security group rule allows ingress from public internet" {
		t.Errorf("Title = %q", got.Title)
	}
	if got.Severity != "critical" {
		t.Errorf("Severity = %q, want critical", got.Severity)
	}
	if got.Summary != "Security group rule allows ingress from public internet." {
		t.Errorf("Summary = %q", got.Summary)
	}
	for _, want := range []string{"main.tf:12-18", "aws_security_group_rule.ingress_all", "Set a more restrictive cidr range"} {
		if !strings.Contains(got.Evidence, want) {
			t.Errorf("Evidence = %q, want it to contain %q", got.Evidence, want)
		}
	}
}

func TestParseSecretReport(t *testing.T) {
	items, err := parseSecretReport([]byte(sampleSecretJSON), "https://example.invalid/acme/widget", "deadbeef")
	if err != nil {
		t.Fatalf("parseSecretReport: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("len(items) = %d, want 2", len(items))
	}

	first := items[0]
	if first.VulnClass != VulnClassSecret {
		t.Errorf("VulnClass = %q, want %q", first.VulnClass, VulnClassSecret)
	}
	if first.Title != "AWS Access Key ID" {
		t.Errorf("Title = %q", first.Title)
	}
	if first.Severity != "critical" {
		t.Errorf("Severity = %q, want critical", first.Severity)
	}
	if first.Evidence != "config/example.env:4-4" {
		t.Errorf("Evidence = %q, want just the location", first.Evidence)
	}
	for _, s := range []string{first.Summary, first.Evidence, string(first.Metadata)} {
		if strings.Contains(s, "AKIAIOSFODNN7EXAMPLE") {
			t.Errorf("a recorded field contains the matched secret text verbatim: %q — trivy's Match/Code must never be copied in", s)
		}
	}

	second := items[1]
	if second.Title != "generic-api-key" {
		t.Errorf("Title = %q, want fallback to RuleID when trivy's Title is empty", second.Title)
	}
}

func TestMapSeverity(t *testing.T) {
	cases := map[string]string{
		"CRITICAL": "critical",
		"High":     "high",
		"medium":   "medium",
		"low":      "low",
		"UNKNOWN":  "info",
		"":         "info",
		"made-up":  "info",
	}
	for in, want := range cases {
		if got := mapSeverity(in); got != want {
			t.Errorf("mapSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

// fakeRecorder satisfies this package's recorder interface without a real
// Postgres connection, so Scan's mode-dispatch/aggregation logic is
// hermetically testable too, not just the parse functions above.
type fakeRecorder struct {
	calls []db.RecordExternalFindingInput
	err   error // when set, every call fails with this error
}

func (f *fakeRecorder) RecordExternalFinding(ctx context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.calls = append(f.calls, in)
	return &db.ExternalFinding{ID: int64(len(f.calls)), Worker: in.Worker, VulnClass: in.VulnClass, Title: in.Title}, nil
}

// fakeRun returns canned JSON for each mode's args, keyed on which scanner
// flag the args contain — it never execs anything.
func fakeRun(byArgs map[string][]byte, errByArgs map[string]error) CommandFunc {
	key := func(args []string) string {
		switch {
		case contains(args, "vuln"):
			return "vuln"
		case contains(args, "secret"):
			return "secret"
		case contains(args, "config"):
			return "config"
		default:
			return strings.Join(args, " ")
		}
	}
	return func(ctx context.Context, binary, dir string, args ...string) ([]byte, error) {
		k := key(args)
		if err, ok := errByArgs[k]; ok {
			return nil, err
		}
		return byArgs[k], nil
	}
}

func contains(ss []string, s string) bool {
	for _, v := range ss {
		if v == s {
			return true
		}
	}
	return false
}

func TestScanAllModesSucceed(t *testing.T) {
	run := fakeRun(map[string][]byte{
		"vuln":   []byte(sampleVulnJSON),
		"config": []byte(sampleConfigJSON),
		"secret": []byte(sampleSecretJSON),
	}, nil)
	rec := &fakeRecorder{}

	results, err := Scan(context.Background(), rec, Options{WorkDir: "/work", RepoURL: "u", CommitSHA: "c", Run: run})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("len(results) = %d, want 3", len(results))
	}

	want := map[string]int{"vuln": 2, "config": 1, "secret": 2}
	total := 0
	for _, r := range results {
		if r.Err != nil {
			t.Errorf("mode %s: unexpected error %v", r.Mode, r.Err)
		}
		if r.Findings != want[r.Mode] {
			t.Errorf("mode %s: Findings = %d, want %d", r.Mode, r.Findings, want[r.Mode])
		}
		total += r.Findings
	}
	if len(rec.calls) != total || total != 5 {
		t.Fatalf("recorder got %d calls, Scan reported %d findings, want 5 total", len(rec.calls), total)
	}
	for _, in := range rec.calls {
		if in.Worker != Worker {
			t.Errorf("recorded finding Worker = %q, want %q", in.Worker, Worker)
		}
	}
}

func TestScanOneModeFailsToRun(t *testing.T) {
	run := fakeRun(map[string][]byte{
		"vuln":   []byte(sampleVulnJSON),
		"secret": []byte(sampleSecretJSON),
	}, map[string]error{
		"config": errors.New("exit status 1: FATAL unable to update checks bundle"),
	})
	rec := &fakeRecorder{}

	results, err := Scan(context.Background(), rec, Options{WorkDir: "/work", Run: run})
	if err != nil {
		t.Fatalf("Scan returned an error even though vuln and secret both ran: %v", err)
	}
	for _, r := range results {
		switch r.Mode {
		case "config":
			if r.Err == nil {
				t.Error("mode config: want a non-nil Err")
			}
			if r.Findings != 0 {
				t.Errorf("mode config: Findings = %d, want 0", r.Findings)
			}
		case "vuln", "secret":
			if r.Err != nil {
				t.Errorf("mode %s: unexpected error %v", r.Mode, r.Err)
			}
			if r.Findings == 0 {
				t.Errorf("mode %s: Findings = 0, want > 0", r.Mode)
			}
		}
	}
}

func TestScanAllModesFail(t *testing.T) {
	boom := errors.New("trivy: command not found")
	run := fakeRun(nil, map[string]error{"vuln": boom, "config": boom, "secret": boom})
	rec := &fakeRecorder{}

	results, err := Scan(context.Background(), rec, Options{WorkDir: "/work", Run: run})
	if err == nil {
		t.Fatal("want a non-nil error when every mode fails to run")
	}
	if len(results) != 3 {
		t.Fatalf("len(results) = %d, want 3", len(results))
	}
	for _, r := range results {
		if r.Err == nil {
			t.Errorf("mode %s: want a non-nil Err", r.Mode)
		}
	}
	if len(rec.calls) != 0 {
		t.Errorf("recorder got %d calls, want 0", len(rec.calls))
	}
}

func TestScanRecordFailureIsPerFindingNotFatal(t *testing.T) {
	run := fakeRun(map[string][]byte{"secret": []byte(sampleSecretJSON)}, map[string]error{
		"vuln":   errors.New("n/a"),
		"config": errors.New("n/a"),
	})
	rec := &fakeRecorder{err: errors.New("insert failed: severity check violation")}

	results, err := Scan(context.Background(), rec, Options{WorkDir: "/work", Run: run})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	for _, r := range results {
		if r.Mode == "secret" {
			if r.Findings != 0 {
				t.Errorf("Findings = %d, want 0 when every record call fails", r.Findings)
			}
			if r.Err == nil {
				t.Error("want a non-nil Err when every record call fails")
			}
		}
	}
}

func TestExecWrapsRunError(t *testing.T) {
	// No real tool is required: this binary name cannot exist, so Exec
	// always takes its error path, regardless of what is or isn't
	// installed on the machine running "go test".
	_, err := Exec(context.Background(), "trivy-definitely-not-a-real-binary-xyz", t.TempDir(), "fs", "--scanners", "vuln", "--format", "json", ".")
	if err == nil {
		t.Fatal("want a non-nil error for a nonexistent binary")
	}
	if !strings.Contains(err.Error(), "trivy-definitely-not-a-real-binary-xyz") {
		t.Errorf("error = %v, want it to name the binary", err)
	}
}
