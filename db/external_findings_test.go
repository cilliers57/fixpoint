package db

import (
	"encoding/json"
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
		Summary: "a vulnerable dependency", Evidence: "CVE-2099-0002 in example@1.0.0",
		VulnClass: "vulnerable_dependency", Metadata: json.RawMessage(`{"cve":"CVE-2099-0002"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM external_findings WHERE id=$1`, f.ID) })

	missing, err := d.ListExternalFindingsMissingTickets(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var match *ExternalFindingForTicketSync
	for i, m := range missing {
		if m.ID == f.ID {
			match = &missing[i]
		}
	}
	if match == nil {
		t.Fatalf("ListExternalFindingsMissingTickets did not include finding %d", f.ID)
	}
	if match.Worker != "grype" || match.Summary != "a vulnerable dependency" || match.Evidence != "CVE-2099-0002 in example@1.0.0" {
		t.Errorf("listed fields = %+v, want worker/summary/evidence carried through", match)
	}
	if match.VulnClass != "vulnerable_dependency" || !jsonEqual(t, string(match.Metadata), `{"cve":"CVE-2099-0002"}`) {
		t.Errorf("listed fields = %+v, want vuln_class/metadata carried through too", match)
	}

	if _, _, err := d.CreateTicketForExternalFinding(t.Context(), f.ID, f.Title, f.Severity, ExternalFindingNotes(*match), match.VulnClass, match.Metadata); err != nil {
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

	ticket, err := d.GetTicketByExternalFindingID(t.Context(), f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ticket == nil || ticket.Notes != "Found by grype.\n\na vulnerable dependency\n\nEvidence: CVE-2099-0002 in example@1.0.0" {
		t.Fatalf("ticket notes = %+v, want the finding's summary/evidence", ticket)
	}
	if ticket.VulnClass != "vulnerable_dependency" || !jsonEqual(t, string(ticket.Metadata), `{"cve":"CVE-2099-0002"}`) {
		t.Fatalf("ticket vuln_class/metadata = %q/%s, want the finding's values carried through onto the ticket itself", ticket.VulnClass, ticket.Metadata)
	}
}

func TestExternalFindingNotes(t *testing.T) {
	cases := []struct {
		name string
		in   ExternalFindingForTicketSync
		want string
	}{
		{
			name: "summary and evidence",
			in:   ExternalFindingForTicketSync{Worker: "trivy", Summary: "a bug", Evidence: "proof"},
			want: "Found by trivy.\n\na bug\n\nEvidence: proof",
		},
		{
			name: "summary only",
			in:   ExternalFindingForTicketSync{Worker: "dockle", Summary: "a bug"},
			want: "Found by dockle.\n\na bug",
		},
		{
			name: "evidence only",
			in:   ExternalFindingForTicketSync{Worker: "nuclei", Evidence: "proof"},
			want: "Found by nuclei.\n\nEvidence: proof",
		},
		{
			name: "neither",
			in:   ExternalFindingForTicketSync{Worker: "testssl"},
			want: "Found by testssl.",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ExternalFindingNotes(c.in); got != c.want {
				t.Errorf("ExternalFindingNotes(%+v) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}
