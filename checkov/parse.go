package checkov

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cilliers57/fixpoint/db"
)

// checkovReport is one element of Checkov's `-o json` output. When a
// directory scan matches more than one IaC framework (say, both Terraform
// and a Dockerfile), Checkov emits a JSON array of these; when exactly one
// framework matched, it emits a single one of these as a bare object instead
// of a one-element array. decodeCheckovReports below handles both shapes.
type checkovReport struct {
	CheckType string `json:"check_type"`
	Results   struct {
		FailedChecks []checkovFailedCheck `json:"failed_checks"`
	} `json:"results"`
}

// checkovFailedCheck is one entry in a checkovReport's results.failed_checks
// array. Checkov's real schema carries several more fields (code_block,
// evaluations, bc_category, benchmarks, entity_tags, ...) that this package
// has no use for and so leaves unparsed.
type checkovFailedCheck struct {
	CheckID       string `json:"check_id"`
	BcCheckID     string `json:"bc_check_id"`
	CheckName     string `json:"check_name"`
	FilePath      string `json:"file_path"`
	FileAbsPath   string `json:"file_abs_path"`
	Resource      string `json:"resource"`
	Guideline     string `json:"guideline"`
	Severity      string `json:"severity"`
	FileLineRange []int  `json:"file_line_range"`
}

// ParseResults turns raw Checkov `-o json` output into one
// db.RecordExternalFindingInput per failed check, ready for
// db.RecordExternalFinding. It is a pure function -- no subprocess, no
// database, no network -- which is what lets the scanner-output mapping be
// tested against a fixed sample string.
func ParseResults(raw []byte, repoURL, commitSHA string) ([]db.RecordExternalFindingInput, error) {
	reports, err := decodeCheckovReports(raw)
	if err != nil {
		return nil, err
	}

	var out []db.RecordExternalFindingInput
	for _, report := range reports {
		for _, check := range report.Results.FailedChecks {
			if check.CheckID == "" && check.CheckName == "" {
				continue // malformed entry -- nothing to even title a finding with
			}
			out = append(out, checkToFinding(report.CheckType, check, repoURL, commitSHA))
		}
	}
	return out, nil
}

// decodeCheckovReports accepts either shape `checkov -o json` can produce: a
// bare report object, or an array of them. Empty/blank input means Checkov
// found nothing to report against any framework; that is not an error.
func decodeCheckovReports(raw []byte) ([]checkovReport, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var reports []checkovReport
		if err := json.Unmarshal(trimmed, &reports); err != nil {
			return nil, fmt.Errorf("checkov: decode JSON array output: %w", err)
		}
		return reports, nil
	}
	var report checkovReport
	if err := json.Unmarshal(trimmed, &report); err != nil {
		return nil, fmt.Errorf("checkov: decode JSON object output: %w", err)
	}
	return []checkovReport{report}, nil
}

func checkToFinding(checkType string, check checkovFailedCheck, repoURL, commitSHA string) db.RecordExternalFindingInput {
	title := check.CheckName
	switch {
	case title == "":
		title = check.CheckID
	case check.CheckID != "":
		title = fmt.Sprintf("%s: %s", check.CheckID, title)
	}

	filePath := check.FilePath
	if filePath == "" {
		filePath = check.FileAbsPath
	}

	framework := checkType
	if framework == "" {
		framework = "unknown"
	}
	summary := fmt.Sprintf("Checkov (%s) check %s failed", framework, check.CheckID)
	if check.Resource != "" {
		summary += fmt.Sprintf(" on resource %s", check.Resource)
	}
	if filePath != "" {
		summary += fmt.Sprintf(" in %s", filePath)
	}

	var evidence strings.Builder
	fmt.Fprintf(&evidence, "check_id=%s", check.CheckID)
	if check.BcCheckID != "" {
		fmt.Fprintf(&evidence, " bc_check_id=%s", check.BcCheckID)
	}
	if filePath != "" {
		fmt.Fprintf(&evidence, " file=%s", filePath)
	}
	if len(check.FileLineRange) == 2 {
		fmt.Fprintf(&evidence, " lines=%d-%d", check.FileLineRange[0], check.FileLineRange[1])
	}
	if check.Guideline != "" {
		fmt.Fprintf(&evidence, " guideline=%s", check.Guideline)
	}

	meta, _ := json.Marshal(map[string]any{
		"check_id":    check.CheckID,
		"bc_check_id": check.BcCheckID,
		"check_type":  checkType,
		"file_path":   filePath,
		"resource":    check.Resource,
		"guideline":   check.Guideline,
	})

	return db.RecordExternalFindingInput{
		Worker:    Worker,
		VulnClass: VulnClass,
		Title:     title,
		Severity:  mapSeverity(check.Severity),
		Summary:   summary,
		Evidence:  evidence.String(),
		RepoURL:   repoURL,
		CommitSHA: commitSHA,
		Metadata:  json.RawMessage(meta),
	}
}

// mapSeverity maps Checkov's severity string onto the five values
// db.RecordExternalFinding accepts (db/tickets.go's validTicketSeverity).
// Open-source Checkov leaves severity null/empty for most checks -- it is a
// field populated by a connected Bridgecrew/Prisma Cloud platform account,
// not inherent to the check definition -- so an unrated check defaults to
// "medium" rather than being dropped: an un-rated IaC misconfiguration is
// still worth a ticket.
func mapSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return "critical"
	case "HIGH":
		return "high"
	case "MEDIUM":
		return "medium"
	case "LOW":
		return "low"
	case "INFO", "INFORMATIONAL":
		return "info"
	default:
		return "medium"
	}
}
