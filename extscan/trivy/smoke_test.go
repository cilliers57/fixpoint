package trivy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestScanRealBinary is a smoke test against the real trivy binary — it
// catches schema drift between an installed trivy's actual output and the
// shapes parse.go assumes, which the hermetic tests above (fixed sample
// JSON, no process execution) cannot catch on their own.
//
// It never runs on a machine without trivy on PATH, matching this repo's
// existing pattern for other third-party tools the test-running machine
// (including CI) is not guaranteed to have installed.
//
// Only the trivy process itself is real: the db.DB side is still a fake
// recorder, so this test needs no Postgres connection either.
func TestScanRealBinary(t *testing.T) {
	if _, err := exec.LookPath("trivy"); err != nil {
		t.Skip("trivy not found on PATH; skipping real-binary smoke test")
	}

	dir := t.TempDir()
	// AWS's own published example access key ID — used throughout AWS's
	// docs to illustrate the format, recognizable to trivy's bundled
	// secret-detection rules, and not an actual credential.
	const fixture = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
	if err := os.WriteFile(filepath.Join(dir, "example.env"), []byte(fixture), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	rec := &fakeRecorder{}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	results, err := Scan(ctx, rec, Options{WorkDir: dir, RepoURL: "https://example.invalid/acme/widget", CommitSHA: "deadbeef"})
	if err != nil {
		// Tolerated, not failed: vuln and config mode both need network
		// access this sandbox may not have (trivy's vulnerability DB and,
		// on some versions, its check bundle are fetched over the network
		// on first use). Logged for visibility; the hard assertions below
		// are all on the "secret" mode, which is local pattern matching
		// with no such dependency.
		t.Logf("Scan returned a top-level error (tolerated — see comment): %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("len(results) = %d, want 3 (one per mode)", len(results))
	}

	var secretRes *ModeResult
	for i := range results {
		t.Logf("mode %s: findings=%d err=%v", results[i].Mode, results[i].Findings, results[i].Err)
		if results[i].Mode == "secret" {
			secretRes = &results[i]
		}
	}
	if secretRes == nil {
		t.Fatal(`no "secret" mode result`)
	}
	if secretRes.Err != nil {
		t.Fatalf("secret mode failed against the real trivy binary: %v", secretRes.Err)
	}
	if secretRes.Findings < 1 {
		t.Fatalf("secret mode found %d findings in a file with a known AWS-key-shaped string, want >= 1", secretRes.Findings)
	}

	foundSecretClass := false
	for _, in := range rec.calls {
		if in.VulnClass == VulnClassSecret {
			foundSecretClass = true
			if in.Worker != Worker {
				t.Errorf("recorded secret finding Worker = %q, want %q", in.Worker, Worker)
			}
		}
	}
	if !foundSecretClass {
		t.Error("no recorded finding had VulnClass = hardcoded_secret")
	}
}
