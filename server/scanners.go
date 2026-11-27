package server

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/Autumn-27/artex/checkov"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/dockle"
	"github.com/Autumn-27/artex/grype"
	"github.com/Autumn-27/artex/nuclei"
	"github.com/Autumn-27/artex/schemathesis"
	"github.com/Autumn-27/artex/sqlmap"
	"github.com/Autumn-27/artex/testssl"
	"github.com/Autumn-27/artex/trivy"
	"github.com/Autumn-27/artex/trufflehog"
)

const (
	maxScannerRunRequestBytes = 4 << 10
	scannerCloneTimeout       = 2 * time.Minute
	scannerRunTimeout         = 15 * time.Minute
)

// scannerTool describes one of the nine external scanners (tickets
// 0001-0009) for the UI: what input it needs, and what binary (if any) it
// shells out to, so GET /api/scanners can report availability without
// attempting a run.
type scannerTool struct {
	Tool        string
	Label       string
	Binary      string // "" for a tool with nothing to look up (none today; kept for future HTTP-only providers)
	NeedsRepo   bool   // repo_url (+ optional branch): cloned into a scratch workDir
	NeedsTarget bool   // target_url: a live endpoint/URL, no clone
	NeedsImage  bool   // image: an already-built container image reference
	NeedsSchema bool   // schema_url: an OpenAPI/GraphQL schema path or URL
}

var scannerTools = []scannerTool{
	{Tool: db.ScannerTrivy, Label: "Trivy", Binary: "trivy", NeedsRepo: true},
	{Tool: db.ScannerGrype, Label: "Grype + Syft", Binary: "grype", NeedsRepo: true},
	{Tool: db.ScannerTruffleHog, Label: "TruffleHog", Binary: "trufflehog", NeedsRepo: true},
	{Tool: db.ScannerCheckov, Label: "Checkov", Binary: "checkov", NeedsRepo: true},
	{Tool: db.ScannerDockle, Label: "Dockle", Binary: "dockle", NeedsImage: true},
	{Tool: db.ScannerNuclei, Label: "Nuclei", Binary: "nuclei", NeedsTarget: true},
	{Tool: db.ScannerSqlmap, Label: "sqlmap", Binary: "sqlmap", NeedsTarget: true},
	{Tool: db.ScannerTestssl, Label: "testssl.sh", Binary: "testssl.sh", NeedsTarget: true},
	{Tool: db.ScannerSchemathesis, Label: "Schemathesis", Binary: "schemathesis", NeedsSchema: true},
}

func scannerToolByName(tool string) (scannerTool, bool) {
	for _, t := range scannerTools {
		if t.Tool == tool {
			return t, true
		}
	}
	return scannerTool{}, false
}

type scannerToolDTO struct {
	Tool        string `json:"tool"`
	Label       string `json:"label"`
	Available   bool   `json:"available"`
	NeedsRepo   bool   `json:"needs_repo"`
	NeedsTarget bool   `json:"needs_target"`
	NeedsImage  bool   `json:"needs_image"`
	NeedsSchema bool   `json:"needs_schema"`
}

// pgListScannerTools reports the nine scanners and whether each one's binary
// is actually on this server's PATH — a scanner with available=false would
// just fail immediately if run, so the UI can disable or flag it instead of
// letting an operator discover that by trying.
func (s *Server) pgListScannerTools(w http.ResponseWriter, r *http.Request) {
	out := make([]scannerToolDTO, len(scannerTools))
	for i, t := range scannerTools {
		_, err := exec.LookPath(t.Binary)
		out[i] = scannerToolDTO{
			Tool: t.Tool, Label: t.Label, Available: err == nil,
			NeedsRepo: t.NeedsRepo, NeedsTarget: t.NeedsTarget, NeedsImage: t.NeedsImage, NeedsSchema: t.NeedsSchema,
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tools": out})
}

type scannerRunRequest struct {
	RepoURL   string `json:"repo_url"`
	Branch    string `json:"branch"`
	TargetURL string `json:"target_url"`
	Image     string `json:"image"`
	SchemaURL string `json:"schema_url"`
}

// pgRunScanner starts one scanner_runs row and launches the actual scan in a
// background goroutine (RunScannerJob), the same fire-and-forget shape as
// server/fixer.go's RunFixerJob: the HTTP handler returns as soon as the row
// exists, not when the scan finishes. POST /api/scanners/{tool}/run.
func (s *Server) pgRunScanner(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tool := r.PathValue("tool")
	def, ok := scannerToolByName(tool)
	if !ok {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("unknown scanner tool %q", tool))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxScannerRunRequestBytes)
	var req scannerRunRequest
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	switch {
	case def.NeedsRepo && req.RepoURL == "":
		writeErr(w, http.StatusBadRequest, "repo_url is required for "+def.Label)
		return
	case def.NeedsTarget && req.TargetURL == "":
		writeErr(w, http.StatusBadRequest, "target_url is required for "+def.Label)
		return
	case def.NeedsImage && req.Image == "":
		writeErr(w, http.StatusBadRequest, "image is required for "+def.Label)
		return
	case def.NeedsSchema && req.SchemaURL == "":
		writeErr(w, http.StatusBadRequest, "schema_url is required for "+def.Label)
		return
	}

	run, err := pg.CreateScannerRun(r.Context(), db.ScannerRunInput{
		Tool: tool, RepoURL: req.RepoURL, Branch: req.Branch, TargetURL: req.TargetURL, Image: req.Image, SchemaURL: req.SchemaURL,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// s.ctx, not r.Context(): this job outlives the HTTP response.
	go s.RunScannerJob(s.ctx, run)
	writeJSON(w, http.StatusAccepted, map[string]any{"run": scannerRunDTO(run)})
}

func (s *Server) pgListScannerRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tool := r.URL.Query().Get("tool")
	if tool != "" && !db.ValidScannerTool(tool) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("unknown scanner tool %q", tool))
		return
	}
	runs, err := pg.ListScannerRuns(r.Context(), tool, 50)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	dtos := make([]ScannerRunDTO, len(runs))
	for i, run := range runs {
		dtos[i] = scannerRunDTO(run)
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": dtos})
}

func (s *Server) pgGetScannerRun(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad run id")
		return
	}
	run, err := pg.GetScannerRun(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if run == nil {
		writeErr(w, http.StatusNotFound, "scanner run not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": scannerRunDTO(run)})
}

// ScannerRunDTO mirrors RemediationRunDTO's id/timestamp conversion (server/remediation.go).
type ScannerRunDTO struct {
	ID            string `json:"id"`
	Tool          string `json:"tool"`
	Status        string `json:"status"`
	RepoURL       string `json:"repo_url,omitempty"`
	Branch        string `json:"branch,omitempty"`
	TargetURL     string `json:"target_url,omitempty"`
	Image         string `json:"image,omitempty"`
	SchemaURL     string `json:"schema_url,omitempty"`
	FindingsCount int    `json:"findings_count"`
	Error         string `json:"error,omitempty"`
	CreatedAt     string `json:"created_at"`
	StartedAt     string `json:"started_at,omitempty"`
	FinishedAt    string `json:"finished_at,omitempty"`
}

func scannerRunDTO(r *db.ScannerRun) ScannerRunDTO {
	dto := ScannerRunDTO{
		ID: i64s(r.ID), Tool: r.Tool, Status: r.Status,
		RepoURL: r.RepoURL, Branch: r.Branch, TargetURL: r.TargetURL, Image: r.Image, SchemaURL: r.SchemaURL,
		FindingsCount: r.FindingsCount, Error: r.Error, CreatedAt: rfc3339(r.CreatedAt),
	}
	if r.StartedAt != nil {
		dto.StartedAt = rfc3339(*r.StartedAt)
	}
	if r.FinishedAt != nil {
		dto.FinishedAt = rfc3339(*r.FinishedAt)
	}
	return dto
}

// RunScannerJob drives one scanner_runs row end to end. Repo-based tools
// (trivy/grype/trufflehog/checkov) get a shallow clone into a scratch
// workDir, same runGit/findExecutable helpers server/fixer.go already uses
// for the remediation pipeline; the rest call straight through to their
// package's entry point with the request's target/image/schema. Every path
// finishes the run (success or failure) so it never gets stuck "running" —
// same discipline as RunFixerJob.
func (s *Server) RunScannerJob(ctx context.Context, run *db.ScannerRun) {
	pg := s.m.pg
	fail := func(stage string, err error) {
		log.Printf("[scanner] run %d (%s): %s: %v", run.ID, run.Tool, stage, err)
		if ferr := pg.FinishScannerRun(ctx, run.ID, db.ScannerFailed, 0, fmt.Sprintf("%s: %v", stage, err)); ferr != nil {
			log.Printf("[scanner] run %d: also failed to record failure: %v", run.ID, ferr)
		}
	}
	succeed := func(count int) {
		if err := pg.FinishScannerRun(ctx, run.ID, db.ScannerCompleted, count, ""); err != nil {
			log.Printf("[scanner] run %d: finish: %v", run.ID, err)
		}
	}

	if err := pg.StartScannerRun(ctx, run.ID); err != nil {
		fail("mark running", err)
		return
	}

	ctx, cancel := context.WithTimeout(ctx, scannerRunTimeout)
	defer cancel()

	def, ok := scannerToolByName(run.Tool)
	if !ok {
		fail("resolve tool", fmt.Errorf("unknown tool %q", run.Tool))
		return
	}

	var workDir string
	if def.NeedsRepo {
		gitPath, err := findExecutable("git", "/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git")
		if err != nil {
			fail("locate git", err)
			return
		}
		workDir = filepath.Join(s.m.dir, "scanner-runs", fmt.Sprintf("run-%d", run.ID))
		if err := os.MkdirAll(filepath.Dir(workDir), 0o755); err != nil {
			fail("prepare working directory", err)
			return
		}
		defer os.RemoveAll(workDir)

		cloneCtx, cloneCancel := context.WithTimeout(ctx, scannerCloneTimeout)
		args := []string{"clone", "--depth", "50"}
		if run.Branch != "" {
			args = append(args, "--branch", run.Branch, "--single-branch")
		}
		args = append(args, run.RepoURL, workDir)
		_, err = runGit(cloneCtx, gitPath, "", args...)
		cloneCancel()
		if err != nil {
			fail("clone", err)
			return
		}
	}

	var count int
	var err error
	switch run.Tool {
	case db.ScannerTrivy:
		var results []trivy.ModeResult
		results, err = trivy.Scan(ctx, pg, trivy.Options{WorkDir: workDir, RepoURL: run.RepoURL, CommitSHA: run.Branch})
		for _, m := range results {
			count += m.Findings
			if m.Err != nil {
				log.Printf("[scanner] run %d (trivy): mode %s: %v", run.ID, m.Mode, m.Err)
			}
		}
		if err == nil && count == 0 && len(results) > 0 {
			allFailed := true
			for _, m := range results {
				if m.Err == nil {
					allFailed = false
				}
			}
			if allFailed {
				err = fmt.Errorf("all trivy scan modes failed: %v", results)
			}
		}
	case db.ScannerGrype:
		count, err = (&grype.Scanner{}).Report(ctx, pg, grype.ReportInput{WorkDir: workDir, RepoURL: run.RepoURL, CommitSHA: run.Branch})
	case db.ScannerTruffleHog:
		var findings []*db.ExternalFinding
		findings, err = trufflehog.New().Run(ctx, pg, trufflehog.ScanTarget{WorkDir: workDir, RepoURL: run.RepoURL, CommitSHA: run.Branch})
		count = len(findings)
	case db.ScannerCheckov:
		count, err = checkov.Run(ctx, pg, workDir, run.RepoURL, run.Branch)
	case db.ScannerDockle:
		var findings []*db.ExternalFinding
		findings, err = dockle.Scan(ctx, pg, dockle.Config{Image: run.Image})
		count = len(findings)
	case db.ScannerNuclei:
		count, err = nuclei.Scan(ctx, pg, run.TargetURL)
	case db.ScannerSqlmap:
		var finding *db.ExternalFinding
		_, finding, err = sqlmap.Scan(ctx, pg, run.TargetURL, run.RepoURL, run.Branch, sqlmap.Options{})
		if finding != nil {
			count = 1
		}
	case db.ScannerTestssl:
		count, err = testssl.Run(ctx, pg, testssl.Input{Endpoint: run.TargetURL})
	case db.ScannerSchemathesis:
		var findings []*db.ExternalFinding
		findings, err = schemathesis.RunSchemathesis(ctx, pg, schemathesis.SchemathesisConfig{SchemaPathOrURL: run.SchemaURL})
		count = len(findings)
	default:
		err = fmt.Errorf("unhandled tool %q", run.Tool)
	}
	if err != nil {
		fail("scan", err)
		return
	}
	succeed(count)
}
