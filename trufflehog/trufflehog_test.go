package trufflehog

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cilliers57/fixpoint/db"
)

// fakeRecorder is a Recorder that never touches a real database, so these
// tests never need a live Postgres connection (house rule: hermetic tests).
type fakeRecorder struct {
	inputs     []db.RecordExternalFindingInput
	failWith   error            // if set, every call fails with this error
	failTitles map[string]error // if set, only calls for these titles fail
}

func (f *fakeRecorder) RecordExternalFinding(ctx context.Context, in db.RecordExternalFindingInput) (*db.ExternalFinding, error) {
	f.inputs = append(f.inputs, in)
	if f.failTitles != nil {
		if err, ok := f.failTitles[in.Title]; ok {
			return nil, err
		}
	}
	if f.failWith != nil {
		return nil, f.failWith
	}
	return &db.ExternalFinding{ID: int64(len(f.inputs)), Worker: in.Worker, VulnClass: in.VulnClass, Title: in.Title}, nil
}

// fakeRun returns a commandRunner that records every invocation and always
// returns a fixed output/error — a stand-in for the real trufflehog binary
// so unit tests never shell out to it.
type recordedCall struct {
	binary string
	args   []string
}

func fakeRun(out []byte, err error) (*[]recordedCall, commandRunner) {
	calls := &[]recordedCall{}
	return calls, func(ctx context.Context, binary string, args ...string) ([]byte, error) {
		*calls = append(*calls, recordedCall{binary: binary, args: append([]string(nil), args...)})
		return out, err
	}
}

func TestScanner_Run_InvokesGitAndRecordsEachVerifiedHit(t *testing.T) {
	calls, run := fakeRun(fixtureOutput(gitHitFixture, filesystemHitFixture, unverifiedHitFixture), nil)
	s := &Scanner{run: run}
	rec := &fakeRecorder{}

	results, err := s.Run(context.Background(), rec, ScanTarget{
		WorkDir:   "/work/repo",
		RepoURL:   "https://github.com/example/repo.git",
		CommitSHA: "headsha",
	})
	if err != nil {
		t.Fatalf("Run: unexpected error: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	if len(rec.inputs) != 2 {
		t.Fatalf("recorder got %d calls, want 2", len(rec.inputs))
	}
	for _, in := range rec.inputs {
		if in.Worker != Worker {
			t.Errorf("recorded Worker = %q, want %q", in.Worker, Worker)
		}
	}

	if len(*calls) != 1 {
		t.Fatalf("got %d subprocess calls, want 1", len(*calls))
	}
	call := (*calls)[0]
	if call.binary != "trufflehog" {
		t.Errorf("binary = %q, want %q", call.binary, "trufflehog")
	}
	wantArgs := []string{"git", "file:///work/repo", "--json", "--only-verified"}
	if strings.Join(call.args, " ") != strings.Join(wantArgs, " ") {
		t.Errorf("args = %v, want %v", call.args, wantArgs)
	}
}

func TestScanner_RunDiff_InvokesFilesystemSubcommand(t *testing.T) {
	calls, run := fakeRun(fixtureOutput(filesystemHitFixture), nil)
	s := &Scanner{run: run}
	rec := &fakeRecorder{}

	results, err := s.RunDiff(context.Background(), rec, ScanTarget{
		WorkDir:   "/work/tree",
		RepoURL:   "https://github.com/example/repo.git",
		CommitSHA: "headsha",
	})
	if err != nil {
		t.Fatalf("RunDiff: unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}

	call := (*calls)[0]
	wantArgs := []string{"filesystem", "/work/tree", "--json", "--only-verified"}
	if strings.Join(call.args, " ") != strings.Join(wantArgs, " ") {
		t.Errorf("args = %v, want %v", call.args, wantArgs)
	}
}

func TestScanner_Run_CommandErrorNeverCallsRecorder(t *testing.T) {
	_, run := fakeRun(nil, errors.New("exec: trufflehog: not found"))
	s := &Scanner{run: run}
	rec := &fakeRecorder{}

	results, err := s.Run(context.Background(), rec, ScanTarget{WorkDir: "/work/repo"})
	if err == nil {
		t.Fatal("Run: want error when the subprocess fails")
	}
	if !strings.Contains(err.Error(), "trufflehog git scan") {
		t.Errorf("error = %q, want it to identify the git scan step", err.Error())
	}
	if results != nil {
		t.Errorf("results = %v, want nil on a command error", results)
	}
	if len(rec.inputs) != 0 {
		t.Errorf("recorder got %d calls, want 0 — a failed scan must not record anything", len(rec.inputs))
	}
}

func TestScanner_Run_RecorderErrorsAreJoinedButDontStopOtherRecordings(t *testing.T) {
	_, run := fakeRun(fixtureOutput(gitHitFixture, filesystemHitFixture), nil)
	s := &Scanner{run: run}
	rec := &fakeRecorder{failTitles: map[string]error{}}
	// Fail the git-sourced hit's title specifically (built deterministically
	// from the fixture's detector + location), leave the filesystem hit
	// recording successfully.
	failing := "Verified AWS secret in config/secrets.yml:42"
	rec.failTitles[failing] = errors.New("db: connection reset")

	results, err := s.Run(context.Background(), rec, ScanTarget{WorkDir: "/work/repo"})
	if err == nil {
		t.Fatal("Run: want a non-nil error when one recording fails")
	}
	if !strings.Contains(err.Error(), "connection reset") {
		t.Errorf("error = %q, want it to wrap the underlying recorder error", err.Error())
	}
	if len(rec.inputs) != 2 {
		t.Fatalf("recorder got %d calls, want 2 (both hits attempted)", len(rec.inputs))
	}
	if len(results) != 1 {
		t.Fatalf("got %d successful results, want 1 (the one that didn't fail)", len(results))
	}
}

func TestScanner_BinaryPathOverride(t *testing.T) {
	calls, run := fakeRun(fixtureOutput(), nil)
	s := &Scanner{BinaryPath: "/opt/tools/trufflehog", run: run}
	if _, err := s.Run(context.Background(), &fakeRecorder{}, ScanTarget{WorkDir: "/work"}); err != nil {
		t.Fatalf("Run: unexpected error: %v", err)
	}
	if (*calls)[0].binary != "/opt/tools/trufflehog" {
		t.Errorf("binary = %q, want the overridden path", (*calls)[0].binary)
	}
}

func TestScanner_ZeroValueUsesDefaultBinaryName(t *testing.T) {
	s := &Scanner{}
	if got := s.binary(); got != BinaryName {
		t.Errorf("binary() = %q, want %q", got, BinaryName)
	}
}
