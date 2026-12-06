package trufflehog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cilliers57/fixpoint/db"
)

// maxScanLineBytes bounds how long a single line of TruffleHog's --json
// output is allowed to be. A secret's surrounding context (e.g. a base64
// blob) can run long, well past bufio.Scanner's 64KiB default.
const maxScanLineBytes = 10 * 1024 * 1024

// truffleHogHit is the subset of one line of TruffleHog's --json output
// this package reads, reconstructed from TruffleHog's documented output
// shape (cmd/file.go / pkg/output in trufflesecurity/trufflehog) rather
// than a vendored type, since the binary is shelled out to, not imported.
// It deliberately has no field for Raw/RawV2 (the live secret value itself)
// or ExtraData (which can itself echo secret-adjacent material, e.g. an AWS
// account ARN): only fields safe to put in a finding's Evidence/Summary are
// read at all, so there is no live value in memory here to leak by mistake.
type truffleHogHit struct {
	DetectorName string `json:"DetectorName"`
	Verified     bool   `json:"Verified"`
	// Redacted is TruffleHog's own masked preview of the secret (e.g.
	// "AKIA************MNOP"), safe to store and display as-is.
	Redacted       string `json:"Redacted"`
	SourceMetadata struct {
		Data struct {
			// Git is set for "trufflehog git ..." sources.
			Git *struct {
				Commit     string `json:"commit"`
				File       string `json:"file"`
				Line       int64  `json:"line"`
				Repository string `json:"repository"`
			} `json:"Git"`
			// Filesystem is set for "trufflehog filesystem ..." sources.
			Filesystem *struct {
				File string `json:"file"`
				Line int64  `json:"line"`
			} `json:"Filesystem"`
		} `json:"Data"`
	} `json:"SourceMetadata"`
}

// location renders a "path:line" string from whichever source metadata is
// present, or a fallback when neither is (schema drift in a future
// TruffleHog version, say).
func (h truffleHogHit) location() string {
	switch {
	case h.SourceMetadata.Data.Git != nil && h.SourceMetadata.Data.Git.File != "":
		return fmt.Sprintf("%s:%d", h.SourceMetadata.Data.Git.File, h.SourceMetadata.Data.Git.Line)
	case h.SourceMetadata.Data.Filesystem != nil && h.SourceMetadata.Data.Filesystem.File != "":
		return fmt.Sprintf("%s:%d", h.SourceMetadata.Data.Filesystem.File, h.SourceMetadata.Data.Filesystem.Line)
	default:
		return "unknown location"
	}
}

// commit prefers the hit's own git commit (the blob's introducing commit,
// more precise than the caller's HEAD) and falls back to the caller-supplied
// commit — the only option for a filesystem scan, which has no git
// metadata at all.
func (h truffleHogHit) commit(fallback string) string {
	if h.SourceMetadata.Data.Git != nil && h.SourceMetadata.Data.Git.Commit != "" {
		return h.SourceMetadata.Data.Git.Commit
	}
	return fallback
}

// detector returns DetectorName, or a placeholder if TruffleHog ever omits
// it.
func (h truffleHogHit) detector() string {
	if strings.TrimSpace(h.DetectorName) == "" {
		return "unknown"
	}
	return h.DetectorName
}

// toFindingInput builds the db.RecordExternalFindingInput for one verified
// hit. Evidence and Summary carry only the detector name, file:line, and
// TruffleHog's own pre-redacted preview — never Raw/RawV2 — per the
// ticket's explicit requirement not to put a live secret value in a
// finding.
func (h truffleHogHit) toFindingInput(repoURL, commitSHA string) db.RecordExternalFindingInput {
	detector := h.detector()
	loc := h.location()
	preview := strings.TrimSpace(h.Redacted)
	if preview == "" {
		preview = "(no preview provided)"
	}
	return db.RecordExternalFindingInput{
		Worker:    Worker,
		VulnClass: VulnClass,
		Title:     fmt.Sprintf("Verified %s secret in %s", detector, loc),
		Severity:  severity,
		Summary: fmt.Sprintf(
			"TruffleHog confirmed a live %s credential at %s by calling the provider's own API. "+
				"The secret value itself is redacted and was never stored in this finding.",
			detector, loc,
		),
		Evidence:  fmt.Sprintf("detector=%s location=%s preview=%s", detector, loc, preview),
		RepoURL:   repoURL,
		CommitSHA: h.commit(commitSHA),
	}
}

// ParseVerifiedHits parses TruffleHog's --json-lines stdout (one JSON
// object per line) into the db.RecordExternalFindingInput shape for every
// verified hit, in input order. Blank lines and any non-JSON line (a stray
// log line sharing the stream, say) are skipped rather than failing the
// whole parse. repoURL and commitSHA are copied onto every result — see
// ScanTarget's doc comment for why the caller's own values are preferred
// over trying to derive them from TruffleHog's output.
//
// This is pure (no subprocess, no network): callers needing real TruffleHog
// output use Scanner.Run / Scanner.RunDiff, which call this after shelling
// out.
func ParseVerifiedHits(output []byte, repoURL, commitSHA string) ([]db.RecordExternalFindingInput, error) {
	var inputs []db.RecordExternalFindingInput
	sc := bufio.NewScanner(bytes.NewReader(output))
	sc.Buffer(make([]byte, 0, 64*1024), maxScanLineBytes)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue // blank line, or a plain-text log line interleaved on the same stream
		}
		var hit truffleHogHit
		if err := json.Unmarshal(line, &hit); err != nil {
			return inputs, fmt.Errorf("trufflehog output line %d: %w", lineNo, err)
		}
		if !hit.Verified {
			// --only-verified should guarantee this already; never report
			// an unverified candidate regardless.
			continue
		}
		inputs = append(inputs, hit.toFindingInput(repoURL, commitSHA))
	}
	if err := sc.Err(); err != nil {
		return inputs, fmt.Errorf("reading trufflehog output: %w", err)
	}
	return inputs, nil
}
