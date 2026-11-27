package checkov

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestCheckovBinarySmoke only runs when a real checkov binary is on PATH --
// it is skipped everywhere else, including CI, which (like this batch's
// other scanner-integration tickets) can't assume trivy/sqlmap/checkov/etc.
// are installed on the machine running `go test`. It exercises the real
// subprocess + real JSON parsing path end to end against an intentionally
// unhardened Terraform resource, with a fakeStore standing in for the
// database.
func TestCheckovBinarySmoke(t *testing.T) {
	if _, err := exec.LookPath("checkov"); err != nil {
		t.Skip("checkov not installed, skipping real-binary smoke test")
	}

	dir := t.TempDir()
	tf := `resource "aws_s3_bucket" "example" {
  bucket = "checkov-smoke-test-bucket"
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(tf), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	store := &fakeStore{}
	n, err := Run(ctx, store, dir, "https://example.invalid/acme/widget", "deadbeef")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if n == 0 {
		t.Fatal("Run recorded 0 findings for a minimal, unhardened S3 bucket resource -- want at least one real checkov rule to fire")
	}
	if len(store.calls) != n {
		t.Fatalf("store got %d calls, want %d", len(store.calls), n)
	}
}
