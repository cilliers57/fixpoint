package checkov

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilliers57/fixpoint/db"
)

// fakeStore is an in-memory Store so these tests never need a real Postgres
// connection. db.DB.RecordExternalFinding's own validation/defaulting
// behavior is covered by db/external_findings_test.go; these tests only
// assert on what this package itself computed and handed to Store.
type fakeStore struct {
	calls []db.RecordExternalFindingInput
	err   error
}

func (f *fakeStore) RecordExternalFinding(ctx context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error) {
	if f.err != nil {
		return nil, f.err
	}
	f.calls = append(f.calls, in)
	return &db.ExternalFinding{
		ID:        int64(len(f.calls)),
		Worker:    in.Worker,
		VulnClass: in.VulnClass,
		Title:     in.Title,
		Severity:  in.Severity,
	}, nil
}

func fakeRunner(output string, err error) commandRunner {
	return func(ctx context.Context, workDir string) ([]byte, error) {
		return []byte(output), err
	}
}

func TestRunRecordsOneFindingPerFailedCheck(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "x" "y" {}`), 0o644); err != nil {
		t.Fatal(err)
	}

	store := &fakeStore{}
	n, err := run(context.Background(), store, dir, "https://example.invalid/acme/widget", "deadbeef", fakeRunner(sampleCheckovJSON, nil))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if n != 2 {
		t.Fatalf("run returned %d, want 2", n)
	}
	if len(store.calls) != 2 {
		t.Fatalf("store got %d calls, want 2", len(store.calls))
	}
	for _, c := range store.calls {
		if c.Worker != Worker {
			t.Errorf("Worker = %q, want %q", c.Worker, Worker)
		}
		if c.VulnClass != VulnClass {
			t.Errorf("VulnClass = %q, want %q", c.VulnClass, VulnClass)
		}
	}
}

func TestRunSkipsInvokingCheckovWhenNoIaCFiles(t *testing.T) {
	dir := t.TempDir() // no IaC files at all
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	calledRunner := false
	runner := func(ctx context.Context, workDir string) ([]byte, error) {
		calledRunner = true
		return []byte(sampleCheckovJSON), nil
	}

	store := &fakeStore{}
	n, err := run(context.Background(), store, dir, "", "", runner)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if n != 0 {
		t.Fatalf("run returned %d, want 0", n)
	}
	if calledRunner {
		t.Fatal("run invoked the checkov runner on a directory with no IaC files")
	}
	if len(store.calls) != 0 {
		t.Fatalf("store got %d calls, want 0", len(store.calls))
	}
}

func TestRunPropagatesRunnerError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "x" "y" {}`), 0o644); err != nil {
		t.Fatal(err)
	}

	wantErr := errors.New("checkov exploded")
	store := &fakeStore{}
	if _, err := run(context.Background(), store, dir, "", "", fakeRunner("", wantErr)); !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want wrapping %v", err, wantErr)
	}
}

func TestRunPropagatesStoreError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "x" "y" {}`), 0o644); err != nil {
		t.Fatal(err)
	}

	wantErr := errors.New("db unavailable")
	store := &fakeStore{err: wantErr}
	if _, err := run(context.Background(), store, dir, "", "", fakeRunner(sampleCheckovJSON, nil)); !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want wrapping %v", err, wantErr)
	}
}

func TestRunPropagatesParseError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(`resource "x" "y" {}`), 0o644); err != nil {
		t.Fatal(err)
	}

	store := &fakeStore{}
	if _, err := run(context.Background(), store, dir, "", "", fakeRunner("not valid json", nil)); err == nil {
		t.Fatal("want an error when the runner's output isn't valid JSON, got nil")
	}
}
