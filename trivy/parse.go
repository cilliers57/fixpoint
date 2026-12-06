package trivy

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cilliers57/fixpoint/db"
)

// The types below are the subset of trivy's own JSON report
// (github.com/aquasecurity/trivy/pkg/types.Report and
// pkg/fanal/types.SecretFinding/CauseMetadata) that this package reads.
// Only fields the mapping below uses are decoded; every other key trivy
// emits is ignored by encoding/json.

// trivyReport is shared by all three modes: trivy always nests its results
// under "Results", whichever scanner produced them.
type trivyReport struct {
	Results []trivyResult `json:"Results"`
}

type trivyResult struct {
	Target            string               `json:"Target"`
	Type              string               `json:"Type"`
	Vulnerabilities   []trivyVulnerability `json:"Vulnerabilities"`
	Misconfigurations []trivyMisconfig     `json:"Misconfigurations"`
	Secrets           []trivySecret        `json:"Secrets"`
}

type trivyVulnerability struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Title            string `json:"Title"`
	Description      string `json:"Description"`
	Severity         string `json:"Severity"`
	PrimaryURL       string `json:"PrimaryURL"`
}

type trivyMisconfig struct {
	ID            string             `json:"ID"`
	AVDID         string             `json:"AVDID"`
	Title         string             `json:"Title"`
	Description   string             `json:"Description"`
	Message       string             `json:"Message"`
	Resolution    string             `json:"Resolution"`
	Severity      string             `json:"Severity"`
	PrimaryURL    string             `json:"PrimaryURL"`
	Status        string             `json:"Status"`
	CauseMetadata trivyCauseMetadata `json:"CauseMetadata"`
}

type trivyCauseMetadata struct {
	Resource  string `json:"Resource"`
	Provider  string `json:"Provider"`
	Service   string `json:"Service"`
	StartLine int    `json:"StartLine"`
	EndLine   int    `json:"EndLine"`
}

// trivySecret mirrors pkg/fanal/types.SecretFinding. Deliberately absent:
// Match and Code, trivy's own fields for the matched text and surrounding
// source line — see secretFindingInput.
type trivySecret struct {
	RuleID    string `json:"RuleID"`
	Category  string `json:"Category"`
	Severity  string `json:"Severity"`
	Title     string `json:"Title"`
	StartLine int    `json:"StartLine"`
	EndLine   int    `json:"EndLine"`
}

// mapSeverity maps trivy's severity strings (UNKNOWN, LOW, MEDIUM, HIGH,
// CRITICAL) to the lowercase values db.RecordExternalFinding requires
// (critical, high, medium, low, info; db/tickets.go's validTicketSeverity).
// Anything unrecognized — including trivy's own "UNKNOWN" and an empty
// string — maps to "info" rather than being rejected: a scanner's own
// output should never be a reason db.RecordExternalFinding errors out.
func mapSeverity(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return "critical"
	case "HIGH":
		return "high"
	case "MEDIUM":
		return "medium"
	case "LOW":
		return "low"
	default:
		return "info"
	}
}

// truncate shortens s to at most n runes, for a Description used as a
// Summary fallback — trivy's descriptions can run to several sentences.
func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return strings.TrimSpace(string(r[:n])) + "…"
}

// orEmpty returns s, or fallback when s is blank.
func orEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

// parseVulnReport maps `trivy fs --scanners vuln --format json` output to
// one db.RecordExternalFindingInput per vulnerability.
func parseVulnReport(data []byte, repoURL, commitSHA string) ([]db.RecordExternalFindingInput, error) {
	var report trivyReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("decode trivy vuln report: %w", err)
	}
	var out []db.RecordExternalFindingInput
	for _, res := range report.Results {
		for _, v := range res.Vulnerabilities {
			out = append(out, vulnFindingInput(res.Target, res.Type, v, repoURL, commitSHA))
		}
	}
	return out, nil
}

func vulnFindingInput(target, pkgType string, v trivyVulnerability, repoURL, commitSHA string) db.RecordExternalFindingInput {
	title := strings.TrimSpace(fmt.Sprintf("%s in %s", v.VulnerabilityID, v.PkgName))
	summary := strings.TrimSpace(v.Title)
	if summary == "" {
		summary = truncate(v.Description, 300)
	}
	if summary == "" {
		summary = title
	}
	fixed := orEmpty(v.FixedVersion, "none available")
	evidence := fmt.Sprintf("package %s@%s (fixed: %s) in %s", v.PkgName, v.InstalledVersion, fixed, target)
	if v.PrimaryURL != "" {
		evidence += "; " + v.PrimaryURL
	}
	meta, _ := json.Marshal(map[string]string{
		"pkg_name":          v.PkgName,
		"pkg_type":          pkgType,
		"installed_version": v.InstalledVersion,
		"fixed_version":     v.FixedVersion,
		"target":            target,
	})
	return db.RecordExternalFindingInput{
		Worker:    Worker,
		VulnClass: VulnClassDependency,
		Title:     title,
		Severity:  mapSeverity(v.Severity),
		Summary:   summary,
		Evidence:  evidence,
		RepoURL:   repoURL,
		CommitSHA: commitSHA,
		Metadata:  meta,
	}
}

// parseConfigReport maps `trivy config --format json` output to one
// db.RecordExternalFindingInput per failed check. Checks trivy reports as
// passing or exempted (Status != "FAIL") are not findings and are skipped;
// an empty Status is treated as a failure, since trivy's own Misconfigurations
// list is documented to hold only non-passing checks by default.
func parseConfigReport(data []byte, repoURL, commitSHA string) ([]db.RecordExternalFindingInput, error) {
	var report trivyReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("decode trivy config report: %w", err)
	}
	var out []db.RecordExternalFindingInput
	for _, res := range report.Results {
		for _, m := range res.Misconfigurations {
			if m.Status != "" && m.Status != "FAIL" {
				continue
			}
			out = append(out, misconfigFindingInput(res.Target, m, repoURL, commitSHA))
		}
	}
	return out, nil
}

func misconfigFindingInput(target string, m trivyMisconfig, repoURL, commitSHA string) db.RecordExternalFindingInput {
	id := orEmpty(m.AVDID, m.ID)
	title := strings.TrimSpace(m.Title)
	if id != "" {
		title = strings.TrimSpace(id + ": " + title)
	}
	if title == "" {
		title = "Trivy IaC misconfiguration"
	}
	summary := strings.TrimSpace(m.Message)
	if summary == "" {
		summary = truncate(m.Description, 300)
	}
	if summary == "" {
		summary = title
	}
	loc := target
	if m.CauseMetadata.StartLine > 0 {
		loc = fmt.Sprintf("%s:%d-%d", target, m.CauseMetadata.StartLine, m.CauseMetadata.EndLine)
	}
	evidence := fmt.Sprintf("%s (resource: %s)", loc, orEmpty(m.CauseMetadata.Resource, "unknown"))
	if m.Resolution != "" {
		evidence += "; resolution: " + m.Resolution
	}
	if m.PrimaryURL != "" {
		evidence += "; " + m.PrimaryURL
	}
	meta, _ := json.Marshal(map[string]string{
		"check_id": id,
		"resource": m.CauseMetadata.Resource,
		"provider": m.CauseMetadata.Provider,
		"service":  m.CauseMetadata.Service,
		"target":   target,
	})
	return db.RecordExternalFindingInput{
		Worker:    Worker,
		VulnClass: VulnClassIaC,
		Title:     title,
		Severity:  mapSeverity(m.Severity),
		Summary:   summary,
		Evidence:  evidence,
		RepoURL:   repoURL,
		CommitSHA: commitSHA,
		Metadata:  meta,
	}
}

// parseSecretReport maps `trivy fs --scanners secret --format json` output
// to one db.RecordExternalFindingInput per detected secret.
func parseSecretReport(data []byte, repoURL, commitSHA string) ([]db.RecordExternalFindingInput, error) {
	var report trivyReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("decode trivy secret report: %w", err)
	}
	var out []db.RecordExternalFindingInput
	for _, res := range report.Results {
		for _, s := range res.Secrets {
			out = append(out, secretFindingInput(res.Target, s, repoURL, commitSHA))
		}
	}
	return out, nil
}

func secretFindingInput(target string, s trivySecret, repoURL, commitSHA string) db.RecordExternalFindingInput {
	title := orEmpty(strings.TrimSpace(s.Title), orEmpty(s.RuleID, "Trivy secret detected"))
	summary := fmt.Sprintf("%s (rule %s, category %s)", title, orEmpty(s.RuleID, "unknown"), orEmpty(s.Category, "unknown"))
	// Evidence is the finding's location only. trivy's own Match (and
	// Code, the surrounding source line) fields hold the matched secret
	// text itself; this package never copies either into Evidence, Summary
	// or Metadata, so a real credential this scan turns up is not then
	// persisted in plaintext in our own database on top of the one it was
	// already leaked in.
	evidence := fmt.Sprintf("%s:%d-%d", target, s.StartLine, s.EndLine)
	meta, _ := json.Marshal(map[string]string{
		"rule_id":  s.RuleID,
		"category": s.Category,
		"target":   target,
	})
	return db.RecordExternalFindingInput{
		Worker:    Worker,
		VulnClass: VulnClassSecret,
		Title:     title,
		Severity:  mapSeverity(s.Severity),
		Summary:   summary,
		Evidence:  evidence,
		RepoURL:   repoURL,
		CommitSHA: commitSHA,
		Metadata:  meta,
	}
}
