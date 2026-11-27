package db

import "testing"

func scannerRunTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestScannerRunLifecycle(t *testing.T) {
	d := scannerRunTestDB(t)
	r, err := d.CreateScannerRun(t.Context(), ScannerRunInput{
		Tool: ScannerTrivy, RepoURL: "https://github.com/example/example.git", Branch: "main",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scanner_runs WHERE id=$1`, r.ID) })
	if r.Status != ScannerPending {
		t.Errorf("status = %q, want pending", r.Status)
	}

	if err := d.StartScannerRun(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	running, err := d.GetScannerRun(t.Context(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if running.Status != ScannerRunning || running.StartedAt == nil {
		t.Fatalf("after start: %+v", running)
	}

	if err := d.FinishScannerRun(t.Context(), r.ID, ScannerCompleted, 3, ""); err != nil {
		t.Fatal(err)
	}
	done, err := d.GetScannerRun(t.Context(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != ScannerCompleted || done.FinishedAt == nil || done.FindingsCount != 3 {
		t.Fatalf("after finish: %+v", done)
	}
}

func TestCreateScannerRunInvalidTool(t *testing.T) {
	d := scannerRunTestDB(t)
	if _, err := d.CreateScannerRun(t.Context(), ScannerRunInput{Tool: "not-a-real-tool"}); err == nil {
		t.Fatal("want an error for an invalid tool")
	}
}

func TestFinishScannerRunInvalidStatus(t *testing.T) {
	d := scannerRunTestDB(t)
	r, err := d.CreateScannerRun(t.Context(), ScannerRunInput{Tool: ScannerDockle, Image: "example:latest"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scanner_runs WHERE id=$1`, r.ID) })
	if err := d.FinishScannerRun(t.Context(), r.ID, "pending", 0, ""); err == nil {
		t.Fatal("want error finishing into a non-terminal status")
	}
}

func TestListScannerRunsFiltersByTool(t *testing.T) {
	d := scannerRunTestDB(t)
	r1, err := d.CreateScannerRun(t.Context(), ScannerRunInput{Tool: ScannerNuclei, TargetURL: "https://example.test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scanner_runs WHERE id=$1`, r1.ID) })
	r2, err := d.CreateScannerRun(t.Context(), ScannerRunInput{Tool: ScannerSqlmap, TargetURL: "https://example.test?id=1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scanner_runs WHERE id=$1`, r2.ID) })

	nucleiRuns, err := d.ListScannerRuns(t.Context(), ScannerNuclei, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range nucleiRuns {
		if r.Tool != ScannerNuclei {
			t.Fatalf("ListScannerRuns(%q) returned a %q run", ScannerNuclei, r.Tool)
		}
	}
	found := false
	for _, r := range nucleiRuns {
		if r.ID == r1.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("ListScannerRuns(%q) did not include run %d", ScannerNuclei, r1.ID)
	}

	all, err := d.ListScannerRuns(t.Context(), "", 50)
	if err != nil {
		t.Fatal(err)
	}
	var sawR1, sawR2 bool
	for _, r := range all {
		if r.ID == r1.ID {
			sawR1 = true
		}
		if r.ID == r2.ID {
			sawR2 = true
		}
	}
	if !sawR1 || !sawR2 {
		t.Fatalf("ListScannerRuns(\"\") missing a run: sawR1=%v sawR2=%v", sawR1, sawR2)
	}
}

func TestRecoverScannerRuns(t *testing.T) {
	d := scannerRunTestDB(t)
	r, err := d.CreateScannerRun(t.Context(), ScannerRunInput{Tool: ScannerTestssl, TargetURL: "example.test:443"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM scanner_runs WHERE id=$1`, r.ID) })
	if err := d.StartScannerRun(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecoverScannerRuns(t.Context()); err != nil {
		t.Fatal(err)
	}
	recovered, err := d.GetScannerRun(t.Context(), r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Status != ScannerFailed || recovered.FinishedAt == nil {
		t.Fatalf("recovered run = %+v, want failed+finished", recovered)
	}
}
