package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/cilliers57/fixpoint/db"
)

// TestTicketRoutes exercises the HTTP surface end to end: a finding gets a
// ticket (seeded directly through the db layer, mirroring what TicketSync
// does in the background), then GET/PATCH/events are driven over the real
// mux the way a browser would.
func TestTicketRoutes(t *testing.T) {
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

	fid, err := m.pg.AddFinding(0, 0, "ticket-route-test", "route test vulnerability", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM findings WHERE id=$1`, fid) }()
	ticket, _, err := m.pg.CreateTicketForFinding(t.Context(), fid, "route test finding", "high")
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path, body string) *httptest.ResponseRecorder {
		var r *strings.Reader
		if body == "" {
			r = strings.NewReader("")
		} else {
			r = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// GET /api/tickets?status=open finds the seeded ticket.
	rec := do(http.MethodGet, "/api/tickets?status=open", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Tickets []TicketDTO `json:"tickets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v body=%s", err, rec.Body.String())
	}
	wantID := strconv.FormatInt(ticket.ID, 10)
	found := false
	for _, tk := range listResp.Tickets {
		if tk.ID == wantID {
			found = true
			if tk.FindingID != strconv.FormatInt(fid, 10) {
				t.Errorf("finding_id = %q, want %q (string, not a bare number)", tk.FindingID, strconv.FormatInt(fid, 10))
			}
		}
	}
	if !found {
		t.Fatalf("ticket %s missing from status=open list: %+v", wantID, listResp.Tickets)
	}

	idPath := "/api/tickets/" + strconv.FormatInt(ticket.ID, 10)

	// GET /api/tickets/{id}
	rec = do(http.MethodGet, idPath, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("get status=%d body=%s", rec.Code, rec.Body.String())
	}

	// GET a ticket that doesn't exist -> 404.
	rec = do(http.MethodGet, "/api/tickets/999999999", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get missing status=%d body=%s", rec.Code, rec.Body.String())
	}

	// PATCH an invalid status is rejected with 400, before touching the row.
	rec = do(http.MethodPatch, idPath, `{"status":"not_a_real_status"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("patch invalid status code=%d body=%s", rec.Code, rec.Body.String())
	}

	// PATCH status + assignee together, with an explicit actor.
	rec = do(http.MethodPatch, idPath, `{"status":"in_progress","assignee":"remediation","actor":"orchestrator","detail":"picked up automatically"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch status=%d body=%s", rec.Code, rec.Body.String())
	}
	var patched TicketDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &patched); err != nil {
		t.Fatalf("decode patched: %v body=%s", err, rec.Body.String())
	}
	if patched.Status != db.TicketInProgress || patched.Assignee != "remediation" {
		t.Fatalf("patched ticket = %+v, want in_progress/remediation", patched)
	}

	// GET /api/tickets/{id}/events shows both audited transitions.
	rec = do(http.MethodGet, idPath+"/events", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("events status=%d body=%s", rec.Code, rec.Body.String())
	}
	var eventsResp struct {
		Events []TicketEventDTO `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &eventsResp); err != nil {
		t.Fatalf("decode events: %v body=%s", err, rec.Body.String())
	}
	if len(eventsResp.Events) != 2 {
		t.Fatalf("events = %+v, want 2 (status_change + assignment)", eventsResp.Events)
	}

	// PATCH with neither field set is a 400, not a silent no-op.
	rec = do(http.MethodPatch, idPath, `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty patch status=%d body=%s", rec.Code, rec.Body.String())
	}

	// No bearer token -> requireAuth rejects before the handler ever runs.
	req := httptest.NewRequest(http.MethodGet, "/api/tickets", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list status=%d, want 401", rec2.Code)
	}
}

// TestTicketDTOOmitsEmptyMetadataButKeepsRealMetadata exercises ticketDTO's
// vuln_class/metadata handling through the actual HTTP response, not just
// db.Ticket directly: a pentest_finding ticket (no structured side-channel)
// must show neither field at all, while an external_scanner ticket built
// with real vuln_class/metadata must show both, verbatim.
func TestTicketDTOOmitsEmptyMetadataButKeepsRealMetadata(t *testing.T) {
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
	do := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(""))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	fid, err := m.pg.AddFinding(0, 0, "dto-metadata-test", "plain finding", "medium", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM findings WHERE id=$1`, fid) }()
	plainTicket, _, err := m.pg.CreateTicketForFinding(t.Context(), fid, "plain finding", "medium")
	if err != nil {
		t.Fatal(err)
	}

	ef, err := m.pg.RecordExternalFinding(t.Context(), db.RecordExternalFindingInput{
		Worker: "trivy", Title: "dto-metadata-test scanner finding", Severity: "high",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM external_findings WHERE id=$1`, ef.ID) }()
	scannerTicket, _, err := m.pg.CreateTicketForExternalFinding(t.Context(), ef.ID, "dto-metadata-test scanner finding", "high", "notes",
		"vulnerable_dependency", json.RawMessage(`{"cve":"CVE-2099-0003"}`))
	if err != nil {
		t.Fatal(err)
	}

	var plainDTO TicketDTO
	rec := do(http.MethodGet, "/api/tickets/"+strconv.FormatInt(plainTicket.ID, 10))
	if rec.Code != http.StatusOK {
		t.Fatalf("get plain ticket: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &plainDTO); err != nil {
		t.Fatal(err)
	}
	if plainDTO.VulnClass != "" || len(plainDTO.Metadata) != 0 {
		t.Errorf("pentest_finding ticket DTO = %+v, want vuln_class/metadata both omitted", plainDTO)
	}
	if strings.Contains(rec.Body.String(), `"metadata"`) {
		t.Errorf("pentest_finding ticket JSON contains a \"metadata\" key at all: %s", rec.Body.String())
	}

	var scannerDTO TicketDTO
	rec = do(http.MethodGet, "/api/tickets/"+strconv.FormatInt(scannerTicket.ID, 10))
	if rec.Code != http.StatusOK {
		t.Fatalf("get scanner ticket: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &scannerDTO); err != nil {
		t.Fatal(err)
	}
	if scannerDTO.VulnClass != "vulnerable_dependency" {
		t.Errorf("external_scanner ticket vuln_class = %q, want vulnerable_dependency", scannerDTO.VulnClass)
	}
	var meta map[string]string
	if err := json.Unmarshal(scannerDTO.Metadata, &meta); err != nil {
		t.Fatalf("decode metadata: %v (raw: %s)", err, scannerDTO.Metadata)
	}
	if meta["cve"] != "CVE-2099-0003" {
		t.Errorf("external_scanner ticket metadata = %+v, want cve=CVE-2099-0003", meta)
	}
}
