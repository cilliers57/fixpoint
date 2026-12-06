package server

import (
	"net/http"

	"github.com/cilliers57/fixpoint/db"
)

const maxRemediationRequestBytes = 4 << 10

type remediateTicketRequest struct {
	RepoURL    string `json:"repo_url"`
	BaseBranch string `json:"base_branch"`
}

// pgRemediateTicket starts a remediation run for one ticket: clone the repo,
// branch, run the fixer agent, commit, push, open a PR. The actual work
// happens in a background goroutine (server/fixer.go's RunFixerJob) — this
// handler returns as soon as the run row is created, not when the job
// finishes. POST /api/tickets/{id}/remediate {"repo_url": "...", "base_branch": "main"}
//
// repo_url is operator-supplied rather than auto-detected: FIXPOINT's pentest
// findings describe a running application (HTTP-level evidence), not a
// source location, so there is no company->repo mapping to look up yet (see
// docs/saas-plan/ARCHITECTURE.md's open-decisions list). base_branch
// defaults to "main" when omitted.
func (s *Server) pgRemediateTicket(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad ticket id")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRemediationRequestBytes)
	var request remediateTicketRequest
	if err := decode(w, r, &request); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if request.RepoURL == "" {
		writeErr(w, http.StatusBadRequest, "repo_url is required")
		return
	}
	if _, ok := parseGitHubRepo(request.RepoURL); !ok {
		writeErr(w, http.StatusBadRequest, "repo_url must be a github.com repository URL")
		return
	}

	ticket, err := pg.GetTicket(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if ticket == nil {
		writeErr(w, http.StatusNotFound, db.ErrTicketNotFound.Error())
		return
	}
	if ticket.FindingID == nil {
		writeErr(w, http.StatusBadRequest, "this ticket has no linked finding to remediate yet (source_type=code_finding isn't wired up)")
		return
	}
	finding, err := pg.GetFinding(*ticket.FindingID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if finding == nil {
		writeErr(w, http.StatusNotFound, "the finding behind this ticket no longer exists")
		return
	}

	run, created, err := pg.CreateRemediationRun(r.Context(), id, request.RepoURL, request.BaseBranch)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if created {
		// s.ctx (the server's own lifetime), not r.Context(): this job
		// outlives the HTTP response by minutes.
		go s.RunFixerJob(s.ctx, run, ticket, finding)
	}
	status := http.StatusOK
	if created {
		status = http.StatusAccepted
	}
	writeJSON(w, status, map[string]any{"run": remediationRunDTO(run), "started": created})
}

func (s *Server) pgListRemediationRuns(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad ticket id")
		return
	}
	runs, err := pg.ListRemediationRunsForTicket(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	dtos := make([]RemediationRunDTO, len(runs))
	for i, run := range runs {
		d := remediationRunDTO(run)
		if pr, err := pg.GetPRTrackingForRun(r.Context(), run.ID); err == nil && pr != nil {
			d.PR = prTrackingDTO(pr)
		}
		dtos[i] = d
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": dtos})
}

// RemediationRunDTO mirrors TicketDTO's id/timestamp conversion (server/tickets.go).
type RemediationRunDTO struct {
	ID         string         `json:"id"`
	TicketID   string         `json:"ticket_id"`
	Status     string         `json:"status"`
	RepoURL    string         `json:"repo_url"`
	BaseBranch string         `json:"base_branch"`
	BranchName string         `json:"branch_name,omitempty"`
	Summary    string         `json:"summary,omitempty"`
	Error      string         `json:"error,omitempty"`
	CreatedAt  string         `json:"created_at"`
	StartedAt  string         `json:"started_at,omitempty"`
	FinishedAt string         `json:"finished_at,omitempty"`
	PR         *PRTrackingDTO `json:"pr,omitempty"`
}

func remediationRunDTO(r *db.RemediationRun) RemediationRunDTO {
	dto := RemediationRunDTO{
		ID:         i64s(r.ID),
		TicketID:   i64s(r.TicketID),
		Status:     r.Status,
		RepoURL:    r.RepoURL,
		BaseBranch: r.BaseBranch,
		BranchName: r.BranchName,
		Summary:    r.Summary,
		Error:      r.Error,
		CreatedAt:  rfc3339(r.CreatedAt),
	}
	if r.StartedAt != nil {
		dto.StartedAt = rfc3339(*r.StartedAt)
	}
	if r.FinishedAt != nil {
		dto.FinishedAt = rfc3339(*r.FinishedAt)
	}
	return dto
}

type PRTrackingDTO struct {
	ID        string `json:"id"`
	PRNumber  int    `json:"pr_number,omitempty"`
	PRURL     string `json:"pr_url"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
}

func prTrackingDTO(p *db.PRTracking) *PRTrackingDTO {
	dto := &PRTrackingDTO{
		ID:        i64s(p.ID),
		PRURL:     p.PRURL,
		Status:    p.Status,
		CreatedAt: rfc3339(p.CreatedAt),
	}
	if p.PRNumber != nil {
		dto.PRNumber = *p.PRNumber
	}
	return dto
}
