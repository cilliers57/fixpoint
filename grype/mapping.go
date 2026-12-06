package grype

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cilliers57/fixpoint/db"
)

// Worker and VulnClass are the fixed db.RecordExternalFindingInput fields
// every finding this package records carries.
const (
	Worker    = "grype"
	VulnClass = "vulnerable_dependency"
)

// Document is the subset of grype's `-o json` output document we need. The
// full shape (as of grype v0.122.1, github.com/anchore/grype/grype/presenter/models.Document)
// has many more fields (ignoredMatches, source, distro, descriptor, ...); we
// intentionally decode only what BuildFindings uses rather than importing
// grype's module as a library -- see the package doc comment in grype.go for
// why this package shells out to the grype CLI instead.
type Document struct {
	Matches []Match `json:"matches"`
}

// Match mirrors one entry of Document.Matches.
type Match struct {
	Vulnerability Vulnerability `json:"vulnerability"`
	Artifact      Artifact      `json:"artifact"`
	MatchDetails  []MatchDetail `json:"matchDetails"`
}

// Vulnerability mirrors the fields of a Match's "vulnerability" object that
// BuildFindings uses.
type Vulnerability struct {
	ID          string `json:"id"`
	DataSource  string `json:"dataSource"`
	Namespace   string `json:"namespace"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Fix         Fix    `json:"fix"`
}

// Fix mirrors a Vulnerability's "fix" object.
type Fix struct {
	Versions []string `json:"versions"`
	State    string   `json:"state"`
}

// Artifact mirrors a Match's "artifact" object (the vulnerable package).
type Artifact struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Type    string `json:"type"`
	PURL    string `json:"purl"`
}

// MatchDetail mirrors one entry of a Match's "matchDetails" array.
type MatchDetail struct {
	Matcher string `json:"matcher"`
}

// DedupeKey returns the key BuildFindings checks against (and populates in)
// a caller-supplied alreadyReported map to skip a finding ticket 0001's Trivy
// (or any other scanner sharing the same map for this scan run) already
// reported.
//
// Key format: "<package-name>@<package-version>|<VULN-ID>", e.g.
// "golang.org/x/net@0.17.0|CVE-2023-39325". The vulnerability ID is
// upper-cased (CVE/GHSA identifiers are conventionally upper-case; this just
// normalizes stray case so "cve-2023-39325" and "CVE-2023-39325" collide).
// The package name and version are used exactly as the scanner reported
// them, with no further normalization -- in particular this does NOT key by
// purl, so if Trivy and Grype report the same underlying package with
// differently-formatted names or versions for the same ecosystem, this key
// will under-dedupe (both findings get recorded) rather than risk dropping a
// real finding by over-matching two different packages. That's considered
// the safer failure mode for a security tool; tightening this (e.g. to
// compare normalized purls) is a reasonable follow-up once ticket 0001's
// actual key format is known.
func DedupeKey(packageName, packageVersion, vulnID string) string {
	return fmt.Sprintf("%s@%s|%s", packageName, packageVersion, strings.ToUpper(strings.TrimSpace(vulnID)))
}

// BuildFindings maps a grype scan Document into the db.RecordExternalFindingInput
// values Report should record, skipping any match whose DedupeKey is already
// true in alreadyReported (nil is treated as "nothing reported yet"). Matches
// kept are also marked in alreadyReported as they're built, so a caller that
// shares one map across multiple scanners in the same run gets deduplication
// in either direction, and grype's own output can't double-report a match
// against itself.
//
// This is pure data mapping -- no process execution, no network, no DB --
// which is what makes it hermetically testable against a fixed sample of
// grype's JSON output (see mapping_test.go).
func BuildFindings(doc *Document, repoURL, commitSHA string, alreadyReported map[string]bool) []db.RecordExternalFindingInput {
	if doc == nil {
		return nil
	}

	out := make([]db.RecordExternalFindingInput, 0, len(doc.Matches))
	for _, m := range doc.Matches {
		vulnID := strings.TrimSpace(m.Vulnerability.ID)
		if vulnID == "" {
			// Nothing stable to key or title this finding on; grype's own
			// JSON always sets this in practice, but don't record garbage
			// if it's ever missing.
			continue
		}
		name := strings.TrimSpace(m.Artifact.Name)
		version := strings.TrimSpace(m.Artifact.Version)

		key := DedupeKey(name, version, vulnID)
		if alreadyReported != nil && alreadyReported[key] {
			continue
		}

		out = append(out, db.RecordExternalFindingInput{
			Worker:    Worker,
			VulnClass: VulnClass,
			Title:     findingTitle(vulnID, name, version),
			Severity:  mapSeverity(m.Vulnerability.Severity),
			Summary:   findingSummary(m.Vulnerability.Description),
			Evidence:  findingEvidence(m),
			RepoURL:   repoURL,
			CommitSHA: commitSHA,
			Metadata:  findingMetadata(m),
		})

		if alreadyReported != nil {
			alreadyReported[key] = true
		}
	}
	return out
}

// mapSeverity normalizes grype's severity strings ("Critical", "High",
// "Medium", "Low", "Negligible", "Unknown", or occasionally empty) to the set
// db.RecordExternalFinding requires (db/tickets.go's validTicketSeverity:
// critical, high, medium, low, info). Grype's "Negligible" and "Unknown" (and
// anything else unrecognized) fold to "info" rather than being rejected --
// losing the finding entirely over a severity-label mismatch would be worse
// than slightly under-stating it.
func mapSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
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

func findingTitle(vulnID, name, version string) string {
	switch {
	case name != "" && version != "":
		return fmt.Sprintf("%s in %s@%s", vulnID, name, version)
	case name != "":
		return fmt.Sprintf("%s in %s", vulnID, name)
	default:
		return vulnID
	}
}

func findingSummary(description string) string {
	description = strings.TrimSpace(description)
	if description == "" {
		return "grype reported this vulnerability with no description."
	}
	return description
}

// findingEvidence builds a short human-readable record of how grype arrived
// at this match, for the ticket/report evidence field.
func findingEvidence(m Match) string {
	var b strings.Builder
	fmt.Fprintf(&b, "grype matched %s against %s", m.Vulnerability.ID, displayArtifact(m.Artifact))

	if matchers := matcherNames(m.MatchDetails); len(matchers) > 0 {
		fmt.Fprintf(&b, "\nmatcher(s): %s", strings.Join(matchers, ", "))
	}
	if len(m.Vulnerability.Fix.Versions) > 0 {
		fmt.Fprintf(&b, "\nfixed in: %s (state=%s)", strings.Join(m.Vulnerability.Fix.Versions, ", "), m.Vulnerability.Fix.State)
	}
	if m.Vulnerability.DataSource != "" {
		fmt.Fprintf(&b, "\nsource: %s", m.Vulnerability.DataSource)
	}
	return b.String()
}

func matcherNames(details []MatchDetail) []string {
	var out []string
	for _, d := range details {
		if d.Matcher != "" {
			out = append(out, d.Matcher)
		}
	}
	return out
}

func displayArtifact(a Artifact) string {
	switch {
	case a.PURL != "":
		return a.PURL
	case a.Version != "":
		return fmt.Sprintf("%s@%s", a.Name, a.Version)
	default:
		return a.Name
	}
}

// findingMeta is the Metadata payload attached to each finding, for anything
// that wants more structured detail than the Evidence string carries.
type findingMeta struct {
	PackageType string   `json:"package_type,omitempty"`
	PURL        string   `json:"purl,omitempty"`
	Namespace   string   `json:"namespace,omitempty"`
	FixState    string   `json:"fix_state,omitempty"`
	FixVersions []string `json:"fix_versions,omitempty"`
}

// findingMetadata marshals m's extra detail to JSON, or nil (which
// db.RecordExternalFinding treats as "{}") if that somehow fails.
func findingMetadata(m Match) json.RawMessage {
	b, err := json.Marshal(findingMeta{
		PackageType: m.Artifact.Type,
		PURL:        m.Artifact.PURL,
		Namespace:   m.Vulnerability.Namespace,
		FixState:    m.Vulnerability.Fix.State,
		FixVersions: m.Vulnerability.Fix.Versions,
	})
	if err != nil {
		return nil
	}
	return b
}
