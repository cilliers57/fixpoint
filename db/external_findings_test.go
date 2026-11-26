package db

import (
	"errors"
	"testing"
)

func externalFindingTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestRecordExternalFindingRoundTrip(t *testing.T) {
	d := externalFindingTestDB(t)
	in := RecordExternalFindingInput{
		Worker:    "trivy",
		VulnClass: "vulnerable_dependency",
		Title:     "  CVE-2024-TEST in example-lib  ",
		Severity:  "high",
		Summary:   "a test vulnerability",
		Evidence:  "trivy fs --scanners vuln output",
		RepoURL:   "https://example.invalid/acme/widget",
		CommitSHA: "deadbeef",
	}
	f, err := d.RecordExternalFinding(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM external_findings WHERE id=$1`, f.ID) })

	if f.Worker != "trivy" {
		t.Errorf("worker = %q, want trivy", f.Worker)
	}
	if f.Title != "CVE-2024-TEST in example-lib" {
		t.Errorf("title = %q, want trimmed title", f.Title)
	}
	if string(f.Metadata) != "{}" {
		t.Errorf("metadata = %q, want {} default", f.Metadata)
	}

	got, err := d.GetExternalFinding(t.Context(), f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != f.ID {
		t.Fatalf("GetExternalFinding(%d) = %+v, want a match", f.ID, got)
	}
}

func TestRecordExternalFindingInvalidSeverity(t *testing.T) {
	d := externalFindingTestDB(t)
	_, err := d.RecordExternalFinding(t.Context(), RecordExternalFindingInput{
		Worker: "trivy", Title: "x", Severity: "catastrophic",
	})
	if !errors.Is(err, ErrExternalFindingInvalidSeverity) {
		t.Fatalf("err = %v, want ErrExternalFindingInvalidSeverity", err)
	}
}

func TestRecordExternalFindingRequiresWorker(t *testing.T) {
	d := externalFindingTestDB(t)
	_, err := d.RecordExternalFinding(t.Context(), RecordExternalFindingInput{
		Worker: "  ", Title: "x", Severity: "low",
	})
	if err == nil {
		t.Fatal("want an error for a blank worker, got nil")
	}
}

func TestListExternalFindingsMissingTickets(t *testing.T) {
	d := externalFindingTestDB(t)
	f, err := d.RecordExternalFinding(t.Context(), RecordExternalFindingInput{
		Worker: "grype", Title: "listed finding", Severity: "medium",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM external_findings WHERE id=$1`, f.ID) })

	missing, err := d.ListExternalFindingsMissingTickets(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range missing {
		if m.ID == f.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("ListExternalFindingsMissingTickets did not include finding %d", f.ID)
	}

	if _, _, err := d.CreateTicketForExternalFinding(t.Context(), f.ID, f.Title, f.Severity); err != nil {
		t.Fatal(err)
	}

	missing, err = d.ListExternalFindingsMissingTickets(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range missing {
		if m.ID == f.ID {
			t.Fatalf("finding %d still listed as missing a ticket after creating one", f.ID)
		}
	}
}
