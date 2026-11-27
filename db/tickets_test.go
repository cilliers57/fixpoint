package db

import (
	"errors"
	"sync"
	"testing"
)

func ticketTestDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	fid, err := d.AddFinding(0, 0, "ticket-test", "test vulnerability", "high", "original summary", "original evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, fid)
		d.Close()
	})
	return d, fid
}

func TestCreateTicketForFindingIdempotent(t *testing.T) {
	d, fid := ticketTestDB(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	createdCount := 0
	ids := make([]int64, 0, 8)
	for range 8 {
		wg.Go(func() {
			tk, created, err := d.CreateTicketForFinding(t.Context(), fid, "  SQL injection in /login  ", "high")
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			ids = append(ids, tk.ID)
			if created {
				createdCount++
			}
		})
	}
	wg.Wait()
	if createdCount != 1 {
		t.Fatalf("createdCount = %d, want 1", createdCount)
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("duplicate tickets for one finding: %v", ids)
		}
	}
	got, err := d.GetTicket(t.Context(), ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("ticket not found after create")
	}
	if got.Title != "SQL injection in /login" {
		t.Errorf("title = %q, want trimmed title", got.Title)
	}
	if got.Status != TicketOpen {
		t.Errorf("status = %q, want %q", got.Status, TicketOpen)
	}
	if got.Assignee != "unassigned" {
		t.Errorf("assignee = %q, want unassigned", got.Assignee)
	}
	if got.FindingID == nil || *got.FindingID != fid {
		t.Errorf("finding_id = %v, want %d", got.FindingID, fid)
	}
}

func TestCreateTicketForExternalFindingIdempotent(t *testing.T) {
	d := externalFindingTestDB(t)
	f, err := d.RecordExternalFinding(t.Context(), RecordExternalFindingInput{
		Worker: "trivy", Title: "vulnerable dependency", Severity: "high",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM external_findings WHERE id=$1`, f.ID) })

	var wg sync.WaitGroup
	var mu sync.Mutex
	createdCount := 0
	ids := make([]int64, 0, 8)
	for range 8 {
		wg.Go(func() {
			tk, created, err := d.CreateTicketForExternalFinding(t.Context(), f.ID, "  Vulnerable dependency  ", "high", "Found by trivy.\n\nEvidence: CVE-2099-0001 in lodash@4.17.15", "vulnerable_dependency", nil)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			ids = append(ids, tk.ID)
			if created {
				createdCount++
			}
		})
	}
	wg.Wait()
	if createdCount != 1 {
		t.Fatalf("createdCount = %d, want 1", createdCount)
	}
	for _, id := range ids {
		if id != ids[0] {
			t.Fatalf("duplicate tickets for one external finding: %v", ids)
		}
	}
	got, err := d.GetTicket(t.Context(), ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("ticket not found after create")
	}
	if got.SourceType != "external_scanner" {
		t.Errorf("source_type = %q, want external_scanner", got.SourceType)
	}
	if got.FindingID != nil {
		t.Errorf("finding_id = %v, want nil", got.FindingID)
	}
	if got.ExternalFindingID == nil || *got.ExternalFindingID != f.ID {
		t.Errorf("external_finding_id = %v, want %d", got.ExternalFindingID, f.ID)
	}
	if got.Title != "Vulnerable dependency" {
		t.Errorf("title = %q, want trimmed title", got.Title)
	}
	if got.Notes != "Found by trivy.\n\nEvidence: CVE-2099-0001 in lodash@4.17.15" {
		t.Errorf("notes = %q, want the scanner's summary/evidence", got.Notes)
	}
	if got.VulnClass != "vulnerable_dependency" {
		t.Errorf("vuln_class = %q, want vulnerable_dependency", got.VulnClass)
	}
	if string(got.Metadata) != "{}" {
		t.Errorf("metadata = %s, want the nil input defaulted to {}", got.Metadata)
	}
}

func TestCreateTicketForFindingInvalidSeverity(t *testing.T) {
	d, fid := ticketTestDB(t)
	if _, _, err := d.CreateTicketForFinding(t.Context(), fid, "x", "catastrophic"); !errors.Is(err, ErrTicketInvalidSeverity) {
		t.Fatalf("err = %v, want ErrTicketInvalidSeverity", err)
	}
}

func TestUpdateTicketStatusWritesEvent(t *testing.T) {
	d, fid := ticketTestDB(t)
	tk, _, err := d.CreateTicketForFinding(t.Context(), fid, "finding", "medium")
	if err != nil {
		t.Fatal(err)
	}
	updated, err := d.UpdateTicketStatus(t.Context(), tk.ID, TicketInProgress, "remediation", "agent picked this up")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != TicketInProgress {
		t.Errorf("status = %q, want %q", updated.Status, TicketInProgress)
	}
	events, err := d.ListTicketEvents(t.Context(), tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("len(events) = %d, want 1", len(events))
	}
	e := events[0]
	if e.EventType != "status_change" || e.Actor != "remediation" {
		t.Errorf("event = %+v, want status_change by remediation", e)
	}
	if e.FromStatus == nil || *e.FromStatus != TicketOpen {
		t.Errorf("from_status = %v, want %q", e.FromStatus, TicketOpen)
	}
	if e.ToStatus == nil || *e.ToStatus != TicketInProgress {
		t.Errorf("to_status = %v, want %q", e.ToStatus, TicketInProgress)
	}
}

func TestUpdateTicketStatusInvalid(t *testing.T) {
	d, fid := ticketTestDB(t)
	tk, _, err := d.CreateTicketForFinding(t.Context(), fid, "finding", "low")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateTicketStatus(t.Context(), tk.ID, "not_a_status", "operator", ""); !errors.Is(err, ErrTicketInvalidStatus) {
		t.Fatalf("err = %v, want ErrTicketInvalidStatus", err)
	}
	if _, err := d.UpdateTicketStatus(t.Context(), 999999999, TicketResolved, "operator", ""); !errors.Is(err, ErrTicketNotFound) {
		t.Errorf("err = %v, want ErrTicketNotFound", err)
	}
}

func TestAssignTicketWritesEvent(t *testing.T) {
	d, fid := ticketTestDB(t)
	tk, _, err := d.CreateTicketForFinding(t.Context(), fid, "finding", "critical")
	if err != nil {
		t.Fatal(err)
	}
	updated, err := d.AssignTicket(t.Context(), tk.ID, "remediation", "orchestrator")
	if err != nil {
		t.Fatal(err)
	}
	if updated.Assignee != "remediation" {
		t.Errorf("assignee = %q, want remediation", updated.Assignee)
	}
	events, err := d.ListTicketEvents(t.Context(), tk.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventType != "assignment" {
		t.Fatalf("events = %+v, want one assignment event", events)
	}
}

func TestListTicketsFilters(t *testing.T) {
	d, fid1 := ticketTestDB(t)
	fid2, err := d.AddFinding(0, 0, "ticket-test-2", "test vulnerability 2", "low", "summary 2", "evidence 2", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, fid2) })

	high, _, err := d.CreateTicketForFinding(t.Context(), fid1, "high severity finding", "high")
	if err != nil {
		t.Fatal(err)
	}
	low, _, err := d.CreateTicketForFinding(t.Context(), fid2, "low severity finding", "low")
	if err != nil {
		t.Fatal(err)
	}

	got, err := d.ListTickets(t.Context(), TicketFilter{Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if !containsTicketID(got, high.ID) || containsTicketID(got, low.ID) {
		t.Errorf("severity=high filter = %+v, want only ticket %d", got, high.ID)
	}

	if _, err := d.UpdateTicketStatus(t.Context(), low.ID, TicketResolved, "operator", "fixed"); err != nil {
		t.Fatal(err)
	}
	got, err = d.ListTickets(t.Context(), TicketFilter{Status: TicketResolved})
	if err != nil {
		t.Fatal(err)
	}
	if !containsTicketID(got, low.ID) || containsTicketID(got, high.ID) {
		t.Errorf("status=resolved filter = %+v, want only ticket %d", got, low.ID)
	}
}

func TestListFindingsMissingTickets(t *testing.T) {
	d, fid1 := ticketTestDB(t)
	fid2, err := d.AddFinding(0, 0, "unticketed-finding", "test vulnerability", "", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, fid2) })

	// fid1 gets a ticket; fid2 does not, and has an unset ("") severity.
	if _, _, err := d.CreateTicketForFinding(t.Context(), fid1, "already ticketed", "high"); err != nil {
		t.Fatal(err)
	}

	missing, err := d.ListFindingsMissingTickets(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var found *FindingForTicketSync
	for i := range missing {
		if missing[i].ID == fid2 {
			found = &missing[i]
		}
		if missing[i].ID == fid1 {
			t.Fatalf("finding %d already has a ticket but was listed as missing one", fid1)
		}
	}
	if found == nil {
		t.Fatalf("finding %d missing from ListFindingsMissingTickets: %+v", fid2, missing)
	}
	if found.Severity != "medium" {
		t.Errorf("severity fallback = %q, want medium for an unset severity", found.Severity)
	}
	// AddFinding's 4th arg is name, which COALESCE prefers over vulnclass
	// (3rd arg) whenever it's non-empty — see the fallback comment on
	// findings.name in db/schema.sql.
	if found.Title != "test vulnerability" {
		t.Errorf("title = %q, want \"test vulnerability\" (name, preferred over vulnclass)", found.Title)
	}
}

func containsTicketID(ts []*Ticket, id int64) bool {
	for _, t := range ts {
		if t.ID == id {
			return true
		}
	}
	return false
}
