package server

import (
	"context"
	"testing"

	"github.com/cilliers57/fixpoint/db"
)

// TestTicketSyncCoversBothFindingSources exercises TicketSync.step directly
// (not the ticker loop) against both finding sources: FIXPOINT's own pentest
// findings and an external scanner's standalone result
// (db/external_findings.go) — the batch this ticket (0000) exists to unblock.
func TestTicketSyncCoversBothFindingSources(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, td, td, td)
	defer stopTestServer(t, s, cancel)

	fid, err := m.pg.AddFinding(0, 0, "ticket-sync-test", "sync test vulnerability", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM findings WHERE id=$1`, fid) }()

	ef, err := m.pg.RecordExternalFinding(t.Context(), db.RecordExternalFindingInput{
		Worker: "trivy", Title: "ticket-sync external test", Severity: "medium",
		Summary: "a vulnerable dependency", Evidence: "CVE-2099-0003 in example@2.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.pg.Exec(`DELETE FROM external_findings WHERE id=$1`, ef.ID) }()

	ts := newTicketSync(s)
	ts.step(t.Context())

	tk, err := m.pg.GetTicketByFindingID(t.Context(), fid)
	if err != nil {
		t.Fatal(err)
	}
	if tk == nil {
		t.Fatal("TicketSync.step did not create a ticket for the pentest finding")
	}

	etk, err := m.pg.GetTicketByExternalFindingID(t.Context(), ef.ID)
	if err != nil {
		t.Fatal(err)
	}
	if etk == nil {
		t.Fatal("TicketSync.step did not create a ticket for the external finding")
	}
	if etk.SourceType != "external_scanner" {
		t.Errorf("source_type = %q, want external_scanner", etk.SourceType)
	}
	if etk.Notes != "Found by trivy.\n\na vulnerable dependency\n\nEvidence: CVE-2099-0003 in example@2.0.0" {
		t.Errorf("notes = %q, want the finding's summary/evidence", etk.Notes)
	}

	// Re-running step is idempotent: no duplicate tickets for either source.
	ts.step(t.Context())
	tk2, err := m.pg.GetTicketByFindingID(t.Context(), fid)
	if err != nil {
		t.Fatal(err)
	}
	if tk2.ID != tk.ID {
		t.Fatalf("re-running step created a second ticket for the pentest finding: %d != %d", tk2.ID, tk.ID)
	}
	etk2, err := m.pg.GetTicketByExternalFindingID(t.Context(), ef.ID)
	if err != nil {
		t.Fatal(err)
	}
	if etk2.ID != etk.ID {
		t.Fatalf("re-running step created a second ticket for the external finding: %d != %d", etk2.ID, etk.ID)
	}
}
