package grype

import (
	"encoding/json"
	"strings"
	"testing"
)

// sampleGrypeJSON is a realistic, fixed sample of grype's `-o json` output
// shape (github.com/anchore/grype/grype/presenter/models.Document as of
// grype v0.122.1), trimmed to the fields this package reads plus a handful
// of extra ones (relatedVulnerabilities, risk, advisories, source, distro,
// descriptor, ...) real output always carries, to prove decoding tolerates
// them. No process is run and no network call is made to produce this --
// it's a plain string literal.
const sampleGrypeJSON = `{
  "matches": [
    {
      "vulnerability": {
        "id": "CVE-2023-39325",
        "dataSource": "https://github.com/advisories/GHSA-4374-p667-p6c8",
        "namespace": "github:language:go",
        "severity": "High",
        "urls": ["https://github.com/advisories/GHSA-4374-p667-p6c8"],
        "description": "A malicious HTTP/2 client that rapidly creates requests and immediately resets them can cause excessive server resource consumption.",
        "cvss": [],
        "fix": {"versions": ["0.17.0"], "state": "fixed"},
        "advisories": [],
        "risk": 7.5
      },
      "relatedVulnerabilities": [],
      "matchDetails": [
        {"type": "exact-indirect-match", "matcher": "go-module-matcher", "searchedBy": {}, "found": {}}
      ],
      "artifact": {
        "id": "a1b2c3",
        "name": "golang.org/x/net",
        "version": "0.16.0",
        "type": "go-module",
        "locations": [],
        "language": "go",
        "licenses": [],
        "cpes": [],
        "purl": "pkg:golang/golang.org/x/net@0.16.0",
        "upstreams": []
      }
    },
    {
      "vulnerability": {
        "id": "CVE-2021-3121",
        "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2021-3121",
        "namespace": "nvd:cpe",
        "severity": "Medium",
        "urls": ["https://nvd.nist.gov/vuln/detail/CVE-2021-3121"],
        "description": "An attacker who controls the input to the Unmarshal functions could trigger an unbounded panic.",
        "cvss": [],
        "fix": {"versions": [], "state": "not-fixed"},
        "advisories": [],
        "risk": 4.3
      },
      "relatedVulnerabilities": [],
      "matchDetails": [
        {"type": "cpe-match", "matcher": "go-module-matcher", "searchedBy": {}, "found": {}}
      ],
      "artifact": {
        "id": "d4e5f6",
        "name": "github.com/gogo/protobuf",
        "version": "1.3.1",
        "type": "go-module",
        "locations": [],
        "language": "go",
        "licenses": [],
        "cpes": [],
        "purl": "pkg:golang/github.com/gogo/protobuf@1.3.1",
        "upstreams": []
      }
    },
    {
      "vulnerability": {
        "id": "CVE-2022-00000",
        "dataSource": "https://nvd.nist.gov/vuln/detail/CVE-2022-00000",
        "namespace": "nvd:cpe",
        "severity": "Negligible",
        "description": "A theoretical issue with no practical exploit path.",
        "fix": {"versions": [], "state": "unknown"},
        "advisories": []
      },
      "matchDetails": [
        {"type": "cpe-match", "matcher": "stock-matcher"}
      ],
      "artifact": {
        "id": "g7h8i9",
        "name": "some-lib",
        "version": "2.0.0",
        "type": "python",
        "purl": "pkg:pypi/some-lib@2.0.0"
      }
    }
  ],
  "source": {"type": "directory", "target": "."},
  "distro": {},
  "descriptor": {"name": "grype", "version": "0.122.1"}
}`

func decodeSample(t *testing.T) *Document {
	t.Helper()
	var doc Document
	if err := json.Unmarshal([]byte(sampleGrypeJSON), &doc); err != nil {
		t.Fatalf("unmarshal sample grype JSON: %v", err)
	}
	return &doc
}

func TestBuildFindingsMapsEachMatch(t *testing.T) {
	doc := decodeSample(t)

	got := BuildFindings(doc, "https://example.invalid/acme/widget", "deadbeef", nil)
	if len(got) != 3 {
		t.Fatalf("len(got) = %d, want 3", len(got))
	}

	first := got[0]
	if first.Worker != "grype" {
		t.Errorf("Worker = %q, want grype", first.Worker)
	}
	if first.VulnClass != "vulnerable_dependency" {
		t.Errorf("VulnClass = %q, want vulnerable_dependency", first.VulnClass)
	}
	if first.Title != "CVE-2023-39325 in golang.org/x/net@0.16.0" {
		t.Errorf("Title = %q", first.Title)
	}
	if first.Severity != "high" {
		t.Errorf("Severity = %q, want high", first.Severity)
	}
	if !strings.Contains(first.Summary, "excessive server resource consumption") {
		t.Errorf("Summary = %q, want it to contain the description", first.Summary)
	}
	if !strings.Contains(first.Evidence, "CVE-2023-39325") || !strings.Contains(first.Evidence, "go-module-matcher") {
		t.Errorf("Evidence = %q, want it to mention the vuln ID and matcher", first.Evidence)
	}
	if !strings.Contains(first.Evidence, "0.17.0") {
		t.Errorf("Evidence = %q, want it to mention the fixed version", first.Evidence)
	}
	if first.RepoURL != "https://example.invalid/acme/widget" || first.CommitSHA != "deadbeef" {
		t.Errorf("RepoURL/CommitSHA = %q/%q, want the passed-through values", first.RepoURL, first.CommitSHA)
	}

	var meta findingMeta
	if err := json.Unmarshal(first.Metadata, &meta); err != nil {
		t.Fatalf("unmarshal Metadata: %v", err)
	}
	if meta.PURL != "pkg:golang/golang.org/x/net@0.16.0" {
		t.Errorf("Metadata.PURL = %q", meta.PURL)
	}
	if meta.PackageType != "go-module" {
		t.Errorf("Metadata.PackageType = %q", meta.PackageType)
	}
	if len(meta.FixVersions) != 1 || meta.FixVersions[0] != "0.17.0" {
		t.Errorf("Metadata.FixVersions = %v", meta.FixVersions)
	}

	second := got[1]
	if second.Severity != "medium" {
		t.Errorf("second Severity = %q, want medium", second.Severity)
	}
	if strings.Contains(second.Evidence, "fixed in:") {
		t.Errorf("second Evidence = %q, should not claim a fix when there is none", second.Evidence)
	}

	third := got[2]
	if third.Severity != "info" {
		t.Errorf("third (Negligible) Severity = %q, want info", third.Severity)
	}
}

func TestBuildFindingsSkipsAlreadyReported(t *testing.T) {
	doc := decodeSample(t)

	// Simulate ticket 0001's Trivy having already reported the second match
	// (github.com/gogo/protobuf@1.3.1, CVE-2021-3121) in this same scan run.
	alreadyReported := map[string]bool{
		DedupeKey("github.com/gogo/protobuf", "1.3.1", "CVE-2021-3121"): true,
	}

	got := BuildFindings(doc, "https://example.invalid/acme/widget", "deadbeef", alreadyReported)
	if len(got) != 2 {
		t.Fatalf("len(got) = %d, want 2 (one skipped as already reported)", len(got))
	}
	for _, f := range got {
		if strings.HasPrefix(f.Title, "CVE-2021-3121") {
			t.Fatalf("CVE-2021-3121 should have been skipped as already reported, got %+v", f)
		}
	}

	// BuildFindings should also have recorded the two matches it DID keep
	// into alreadyReported, so a second call against the same map and
	// document records nothing further.
	again := BuildFindings(doc, "https://example.invalid/acme/widget", "deadbeef", alreadyReported)
	if len(again) != 0 {
		t.Fatalf("second BuildFindings call with the same map = %d findings, want 0", len(again))
	}
}

func TestBuildFindingsNilDocAndMap(t *testing.T) {
	if got := BuildFindings(nil, "repo", "sha", nil); got != nil {
		t.Fatalf("BuildFindings(nil, ...) = %#v, want nil", got)
	}

	doc := &Document{Matches: []Match{{
		Vulnerability: Vulnerability{ID: "CVE-2024-0001", Severity: "critical"},
		Artifact:      Artifact{Name: "pkg", Version: "1.0.0"},
	}}}
	got := BuildFindings(doc, "repo", "sha", nil)
	if len(got) != 1 {
		t.Fatalf("len(got) = %d, want 1 with a nil alreadyReported map", len(got))
	}
}

func TestBuildFindingsSkipsEmptyVulnID(t *testing.T) {
	doc := &Document{Matches: []Match{
		{Vulnerability: Vulnerability{ID: "  "}, Artifact: Artifact{Name: "pkg", Version: "1.0.0"}},
		{Vulnerability: Vulnerability{ID: "CVE-2024-0002"}, Artifact: Artifact{Name: "pkg", Version: "1.0.0"}},
	}}
	got := BuildFindings(doc, "repo", "sha", nil)
	if len(got) != 1 {
		t.Fatalf("len(got) = %d, want 1 (blank-ID match skipped)", len(got))
	}
	if got[0].Title != "CVE-2024-0002 in pkg@1.0.0" {
		t.Errorf("Title = %q", got[0].Title)
	}
}

func TestDedupeKeyFormatAndCase(t *testing.T) {
	got := DedupeKey("golang.org/x/net", "0.17.0", "cve-2023-39325")
	want := "golang.org/x/net@0.17.0|CVE-2023-39325"
	if got != want {
		t.Errorf("DedupeKey = %q, want %q", got, want)
	}
}

func TestMapSeverity(t *testing.T) {
	tests := map[string]string{
		"Critical":   "critical",
		"high":       "high",
		" Medium ":   "medium",
		"LOW":        "low",
		"Negligible": "info",
		"Unknown":    "info",
		"":           "info",
		"made-up":    "info",
	}
	for in, want := range tests {
		if got := mapSeverity(in); got != want {
			t.Errorf("mapSeverity(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFindingTitleFallbacks(t *testing.T) {
	tests := []struct {
		vulnID, name, version, want string
	}{
		{"CVE-1", "pkg", "1.0", "CVE-1 in pkg@1.0"},
		{"CVE-1", "pkg", "", "CVE-1 in pkg"},
		{"CVE-1", "", "", "CVE-1"},
	}
	for _, tt := range tests {
		if got := findingTitle(tt.vulnID, tt.name, tt.version); got != tt.want {
			t.Errorf("findingTitle(%q,%q,%q) = %q, want %q", tt.vulnID, tt.name, tt.version, got, tt.want)
		}
	}
}

func TestFindingSummaryFallsBackWhenBlank(t *testing.T) {
	if got := findingSummary("   "); got == "" {
		t.Error("findingSummary(blank) should not be empty")
	}
	if got := findingSummary("a real description"); got != "a real description" {
		t.Errorf("findingSummary = %q", got)
	}
}

// TestBuildFindingsSeverityIsAlwaysValid guards against this package and
// db/tickets.go's validTicketSeverity drifting apart: every severity
// mapSeverity can produce must be one RecordExternalFinding/CreateTicket
// accepts, or Report's db write fails on every single grype finding.
func TestBuildFindingsSeverityIsAlwaysValid(t *testing.T) {
	valid := map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "info": true}
	for _, in := range []string{"Critical", "High", "Medium", "Low", "Negligible", "Unknown", "", "anything-else"} {
		got := mapSeverity(in)
		if !valid[got] {
			t.Errorf("mapSeverity(%q) = %q, not one of db.RecordExternalFinding's accepted severities", in, got)
		}
	}
}
