package db

import "testing"

func deployTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	return d
}

func TestDeploymentLifecycleHealthy(t *testing.T) {
	d := deployTestDB(t)
	dep, err := d.CreateDeployment(t.Context(), nil, "https://github.com/example/example.git", "abc123", "release", "staging", 0)
	if err != nil {
		t.Fatal(err)
	}
	if dep.Status != DeploymentMonitoring {
		t.Errorf("status = %q, want monitoring", dep.Status)
	}
	if dep.Environment != "staging" {
		t.Errorf("environment = %q, want staging", dep.Environment)
	}
	if dep.Branch != "release" {
		t.Errorf("branch = %q, want release", dep.Branch)
	}

	active, err := d.ListActiveDeployments(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !containsDeploymentID(active, dep.ID) {
		t.Fatalf("deployment %d missing from active list", dep.ID)
	}

	if _, err := d.RecordHealthCheck(t.Context(), dep.ID, "mock", "mock.status", nil, HealthOutcomeHealthy, "all good"); err != nil {
		t.Fatal(err)
	}
	checks, err := d.ListHealthChecks(t.Context(), dep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Outcome != HealthOutcomeHealthy {
		t.Fatalf("checks = %+v", checks)
	}

	ok, err := d.SetDeploymentStatus(t.Context(), dep.ID, DeploymentHealthy)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("want ok=true transitioning monitoring -> healthy")
	}
	// A second attempt to terminate an already-terminal deployment is a no-op,
	// not an error — this is what makes triggerRollback race-safe across ticks.
	ok, err = d.SetDeploymentStatus(t.Context(), dep.ID, DeploymentRolledBack)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("want ok=false: status was already terminal")
	}

	active, err = d.ListActiveDeployments(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if containsDeploymentID(active, dep.ID) {
		t.Fatalf("healthy deployment %d still listed as active", dep.ID)
	}
}

func TestListAllDeploymentsIncludesTerminalOnes(t *testing.T) {
	d := deployTestDB(t)
	active, err := d.CreateDeployment(t.Context(), nil, "https://github.com/example/example.git", "sha-active", "main", "staging", 0)
	if err != nil {
		t.Fatal(err)
	}
	rolledBack, err := d.CreateDeployment(t.Context(), nil, "https://github.com/example/example.git", "sha-rolled-back", "main", "staging", 0)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := d.SetDeploymentStatus(t.Context(), rolledBack.ID, DeploymentRolledBack); err != nil || !ok {
		t.Fatalf("SetDeploymentStatus: ok=%v err=%v", ok, err)
	}

	activeOnly, err := d.ListActiveDeployments(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !containsDeploymentID(activeOnly, active.ID) || containsDeploymentID(activeOnly, rolledBack.ID) {
		t.Fatalf("ListActiveDeployments = %+v, want only the still-monitoring one", activeOnly)
	}

	all, err := d.ListAllDeployments(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !containsDeploymentID(all, active.ID) || !containsDeploymentID(all, rolledBack.ID) {
		t.Fatalf("ListAllDeployments = %+v, want both", all)
	}
}

func TestDeploymentRollbackEventLifecycle(t *testing.T) {
	d := deployTestDB(t)
	dep, err := d.CreateDeployment(t.Context(), nil, "https://github.com/example/example.git", "deadbeef", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	event, err := d.CreateRollbackEvent(t.Context(), dep.ID, "critical error rate")
	if err != nil {
		t.Fatal(err)
	}
	if event.Outcome != RollbackPending {
		t.Errorf("outcome = %q, want pending", event.Outcome)
	}

	if err := d.FinishRollbackEvent(t.Context(), event.ID, RollbackSucceeded, "abcdef0123456", "https://github.com/example/example/pull/7", ""); err != nil {
		t.Fatal(err)
	}
	events, err := d.ListRollbackEvents(t.Context(), dep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Outcome != RollbackSucceeded || events[0].RevertPRURL == "" {
		t.Fatalf("events = %+v", events)
	}

	if err := d.FinishRollbackEvent(t.Context(), event.ID, "not_a_status", "", "", ""); err == nil {
		t.Fatal("want error for an invalid rollback outcome")
	}
}

func TestRecordHealthCheckInvalidOutcome(t *testing.T) {
	d := deployTestDB(t)
	dep, err := d.CreateDeployment(t.Context(), nil, "https://github.com/example/example.git", "sha1", "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.RecordHealthCheck(t.Context(), dep.ID, "mock", "m", nil, "not_a_real_outcome", ""); err == nil {
		t.Fatal("want error for an invalid health check outcome")
	}
}

func containsDeploymentID(ds []*Deployment, id int64) bool {
	for _, d := range ds {
		if d.ID == id {
			return true
		}
	}
	return false
}
