package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilliers57/fixpoint/db"
)

// TestRemediateTicketValidation exercises pgRemediateTicket's request
// validation — every case here returns before RunFixerJob is ever spawned,
// so none of it touches git, gh, or the network. (The happy-path case
// further down does spawn the job, deliberately against a repo that cannot
// exist, so the clone fails fast and cleanly instead of reaching anything
// real — see that test's own comment.)
func TestRemediateTicketValidation(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	fid, err := m.pg.AddFinding(0, 0, "remediate-route-test", "test vulnerability", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM findings WHERE id=$1`, fid) }()
	ticket, _, err := m.pg.CreateTicketForFinding(t.Context(), fid, "remediate route test", "high")
	if err != nil {
		t.Fatal(err)
	}

	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	path := func(id string) string { return "/api/tickets/" + id + "/remediate" }
	idStr := i64s(ticket.ID)

	// Missing repo_url.
	if rec := post(path(idStr), `{}`); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "repo_url is required") {
		t.Fatalf("missing repo_url: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// repo_url that isn't a GitHub URL at all.
	if rec := post(path(idStr), `{"repo_url":"not-a-url"}`); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "must be a github.com repository URL") {
		t.Fatalf("bad repo_url: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Ticket that doesn't exist.
	if rec := post(path("999999999"), `{"repo_url":"https://github.com/example/example.git"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("missing ticket: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// TestRemediateTicketHappyPathFailsCleanlyAgainstAFakeRepo exercises the full
// handler-to-background-job wiring without touching anything real: the repo
// URL is syntactically valid but deliberately does not exist, so the job's
// first real step (git clone) fails fast with a normal "repository not
// found" error, and the run is recorded as failed instead of hanging. This
// is as far as this pipeline can be verified without either a real target
// repo and LLM key (the live end-to-end path) or the two already covered
// above.
func TestRemediateTicketHappyPathFailsCleanlyAgainstAFakeRepo(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	fid, err := m.pg.AddFinding(0, 0, "remediate-happy-test", "test vulnerability", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM findings WHERE id=$1`, fid) }()
	ticket, _, err := m.pg.CreateTicketForFinding(t.Context(), fid, "remediate happy test", "high")
	if err != nil {
		t.Fatal(err)
	}

	body := `{"repo_url":"https://github.com/cilliers57/this-repo-does-not-exist-fixpoint-test.git","base_branch":"main"}`
	req := httptest.NewRequest(http.MethodPost, "/api/tickets/"+i64s(ticket.ID)+"/remediate", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response struct {
		Run     RemediationRunDTO `json:"run"`
		Started bool              `json:"started"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode: %v body=%s", err, rec.Body.String())
	}
	if !response.Started || response.Run.Status != db.RemediationPending {
		t.Fatalf("response = %+v, want started=true status=pending", response)
	}

	runID, idErr := strconv.ParseInt(response.Run.ID, 10, 64)
	if idErr != nil {
		t.Fatalf("parse run id %q: %v", response.Run.ID, idErr)
	}
	deadline := time.Now().Add(20 * time.Second)
	var final *db.RemediationRun
	for time.Now().Before(deadline) {
		run, err := m.pg.GetRemediationRun(context.Background(), runID)
		if err != nil {
			t.Fatal(err)
		}
		if run != nil && (run.Status == db.RemediationFailed || run.Status == db.RemediationCompleted) {
			final = run
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if final == nil {
		t.Fatal("remediation run did not reach a terminal state within 20s")
	}
	if final.Status != db.RemediationFailed {
		t.Fatalf("status = %q, want failed (the repo does not exist)", final.Status)
	}
	if final.Error == "" {
		t.Error("want a non-empty error explaining the clone failure")
	}
	t.Logf("run %d failed as expected: %s", final.ID, final.Error)
}
