package sqlmap

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"testing"
	"time"
)

// TestDetectRealSqlmapBinarySmoke exercises the real sqlmap binary against
// a local, loopback-only HTTP server -- never a real network call to a
// third party. It is skipped whenever sqlmap isn't on PATH (CI included),
// per ticket 0007's requirement that no test depend on the real binary
// being installed.
//
// The local handler has no real database behind it, so this only proves
// that our subprocess invocation and output parsing survive a real sqlmap
// run end to end -- it is not expected to, and does not require, an actual
// confirmed injection.
func TestDetectRealSqlmapBinarySmoke(t *testing.T) {
	if _, err := exec.LookPath("sqlmap"); err != nil {
		t.Skip("sqlmap not found on PATH, skipping real-binary smoke test")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		fmt.Fprintf(w, "<html><body><p>item %s</p></body></html>", html.EscapeString(id))
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	result, err := Detect(ctx, srv.URL+"/?id=1", Options{
		Timeout:   90 * time.Second,
		ExtraArgs: []string{"--level=1", "--risk=1", "--technique=B"},
	})
	if err != nil {
		t.Fatalf("Detect against local smoke-test server: %v", err)
	}
	t.Logf("real sqlmap run against non-vulnerable local server: Confirmed=%v", result.Confirmed)
}
