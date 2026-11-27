package trufflehog

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestRun_RealBinarySmoke exercises Scanner.Run against the real trufflehog
// binary. It is skipped whenever trufflehog isn't installed, so it never
// requires that binary on a machine running "go test" (CI included) — see
// the hermetic-test house rule. It also skips without git, which it uses
// only to build a disposable fixture repo.
func TestRun_RealBinarySmoke(t *testing.T) {
	if _, err := exec.LookPath(BinaryName); err != nil {
		t.Skipf("%s not on PATH, skipping real-binary smoke test: %v", BinaryName, err)
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git not on PATH, skipping real-binary smoke test: %v", err)
	}

	dir := t.TempDir()
	runGitCmd(t, dir, "init", "-q")
	runGitCmd(t, dir, "config", "user.email", "test@example.test")
	runGitCmd(t, dir, "config", "user.name", "Fixpoint Test")
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("no secrets here\n"), 0o644); err != nil {
		t.Fatalf("write fixture file: %v", err)
	}
	runGitCmd(t, dir, "add", ".")
	runGitCmd(t, dir, "commit", "-q", "-m", "initial commit")

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	rec := &fakeRecorder{}
	results, err := New().Run(ctx, rec, ScanTarget{
		WorkDir:   dir,
		RepoURL:   "https://example.test/smoke-repo.git",
		CommitSHA: "smoke-test",
	})
	if err != nil {
		t.Fatalf("Run against real trufflehog binary: %v", err)
	}
	// The fixture repo has no secrets in it, so there should be nothing to
	// verify and nothing recorded. This mainly checks that the real
	// binary's --json output round-trips through ParseVerifiedHits without
	// error, not any particular detection behavior.
	if len(results) != 0 {
		t.Errorf("got %d results scanning a repo with no secrets, want 0: %+v", len(results), results)
	}
	if len(rec.inputs) != 0 {
		t.Errorf("recorder got %d calls scanning a repo with no secrets, want 0", len(rec.inputs))
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}
