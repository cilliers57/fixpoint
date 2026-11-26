package db

import (
	"strconv"
	"sync"
	"testing"
)

func remediationTestDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	fid, err := d.AddFinding(0, 0, "remediation-test", "test vulnerability", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	tk, _, err := d.CreateTicketForFinding(t.Context(), fid, "remediation test ticket", "high")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE id=$1`, fid) })
	return d, tk.ID
}

func TestCreateRemediationRunIdempotentWhileActive(t *testing.T) {
	d, ticketID := remediationTestDB(t)
	var wg sync.WaitGroup
	var mu sync.Mutex
	createdCount := 0
	ids := make([]int64, 0, 8)
	for range 8 {
		wg.Go(func() {
			r, created, err := d.CreateRemediationRun(t.Context(), ticketID, "https://github.com/example/example.git", "main")
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			ids = append(ids, r.ID)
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
			t.Fatalf("duplicate active runs for one ticket: %v", ids)
		}
	}

	// Once the run reaches a terminal state, a new attempt is allowed again
	// (the partial unique index only covers pending/running).
	if err := d.FinishRemediationRun(t.Context(), ids[0], RemediationFailed, "", "checkout failed"); err != nil {
		t.Fatal(err)
	}
	r2, created, err := d.CreateRemediationRun(t.Context(), ticketID, "https://github.com/example/example.git", "main")
	if err != nil {
		t.Fatal(err)
	}
	if !created || r2.ID == ids[0] {
		t.Fatalf("retry after a terminal run: created=%v id=%d (want a new row, not %d)", created, r2.ID, ids[0])
	}
}

func TestRemediationRunLifecycle(t *testing.T) {
	d, ticketID := remediationTestDB(t)
	r, created, err := d.CreateRemediationRun(t.Context(), ticketID, "https://github.com/example/example.git", "")
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("want created=true for the first run")
	}
	if r.BaseBranch != "main" {
		t.Errorf("base_branch = %q, want default main", r.BaseBranch)
	}
	if r.Status != RemediationPending {
		t.Errorf("status = %q, want pending", r.Status)
	}

	if err := d.StartRemediationRun(t.Context(), r.ID, "fix/ticket-"+strconv.FormatInt(ticketID, 10)); err != nil {
		t.Fatal(err)
	}
	running, err := d.GetRemediationRun(t.Context(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if running.Status != RemediationRunning || running.StartedAt == nil {
		t.Fatalf("after start: %+v", running)
	}

	if err := d.FinishRemediationRun(t.Context(), r.ID, RemediationCompleted, "patched the SQL injection", ""); err != nil {
		t.Fatal(err)
	}
	done, err := d.GetRemediationRun(t.Context(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != RemediationCompleted || done.FinishedAt == nil || done.Summary == "" {
		t.Fatalf("after finish: %+v", done)
	}

	if _, err := d.ActiveRemediationRunForTicket(t.Context(), ticketID); err != nil {
		t.Fatal(err)
	}
	active, err := d.ActiveRemediationRunForTicket(t.Context(), ticketID)
	if err != nil {
		t.Fatal(err)
	}
	if active != nil {
		t.Errorf("active run after completion = %+v, want nil", active)
	}
}

func TestFinishRemediationRunInvalidStatus(t *testing.T) {
	d, ticketID := remediationTestDB(t)
	r, _, err := d.CreateRemediationRun(t.Context(), ticketID, "https://github.com/example/example.git", "main")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.FinishRemediationRun(t.Context(), r.ID, "pending", "", ""); err == nil {
		t.Fatal("want error finishing into a non-terminal status")
	}
}

func TestRecoverRemediationRuns(t *testing.T) {
	d, ticketID := remediationTestDB(t)
	r, _, err := d.CreateRemediationRun(t.Context(), ticketID, "https://github.com/example/example.git", "main")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.StartRemediationRun(t.Context(), r.ID, "fix/branch"); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverRemediationRuns(t.Context()); err != nil {
		t.Fatal(err)
	}
	recovered, err := d.GetRemediationRun(t.Context(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Status != RemediationStopped || recovered.FinishedAt == nil {
		t.Fatalf("recovered run = %+v, want stopped+finished", recovered)
	}
}

func TestPRTrackingLifecycle(t *testing.T) {
	d, ticketID := remediationTestDB(t)
	r, _, err := d.CreateRemediationRun(t.Context(), ticketID, "https://github.com/example/example.git", "main")
	if err != nil {
		t.Fatal(err)
	}
	pr, err := d.CreatePRTracking(t.Context(), r.ID, 42, "https://github.com/example/example/pull/42")
	if err != nil {
		t.Fatal(err)
	}
	if pr.Status != PRStatusOpen || pr.PRNumber == nil || *pr.PRNumber != 42 {
		t.Fatalf("created pr_tracking = %+v", pr)
	}

	if err := d.SetPRStatus(t.Context(), pr.ID, PRStatusMerged); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetPRTrackingForRun(t.Context(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Status != PRStatusMerged {
		t.Fatalf("got = %+v, want merged", got)
	}

	if err := d.SetPRStatus(t.Context(), pr.ID, "not_a_status"); err == nil {
		t.Fatal("want error for an invalid PR status")
	}
}
