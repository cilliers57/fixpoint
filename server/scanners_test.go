package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cilliers57/fixpoint/db"
)

func scannerTestServer(t *testing.T) (*Server, func(method, path, body string) *httptest.ResponseRecorder) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	do := func(method, path, body string) *httptest.ResponseRecorder {
		var r *strings.Reader
		if body == "" {
			r = strings.NewReader("")
		} else {
			r = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	return s, do
}

func TestListScannerToolsReportsAllNine(t *testing.T) {
	_, do := scannerTestServer(t)
	rec := do("GET", "/api/scanners", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Tools []scannerToolDTO `json:"tools"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Tools) != 9 {
		t.Fatalf("got %d tools, want 9: %+v", len(out.Tools), out.Tools)
	}
	seen := map[string]bool{}
	for _, tool := range out.Tools {
		seen[tool.Tool] = true
	}
	for _, want := range []string{"trivy", "grype", "trufflehog", "checkov", "dockle", "nuclei", "sqlmap", "testssl", "schemathesis"} {
		if !seen[want] {
			t.Errorf("missing tool %q in response: %+v", want, out.Tools)
		}
	}
}

func TestRunScannerValidatesRequiredInput(t *testing.T) {
	_, do := scannerTestServer(t)

	if rec := do("POST", "/api/scanners/not-a-tool/run", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown tool: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec := do("POST", "/api/scanners/trivy/run", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("trivy without repo_url: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec := do("POST", "/api/scanners/nuclei/run", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("nuclei without target_url: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec := do("POST", "/api/scanners/dockle/run", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("dockle without repo or image: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec := do("POST", "/api/scanners/dockle/run", `{"repo_url":"https://github.com/a/a.git"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("dockle with repo but no image: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec := do("POST", "/api/scanners/dockle/run", `{"image":"acme/widget:latest"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("dockle with image but no repo: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec := do("POST", "/api/scanners/schemathesis/run", `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("schemathesis without schema_url: status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

// TestRunScannerAcceptsAndEventuallyFails exercises the full create -> 202 ->
// background job -> terminal status path for a target-based tool (no clone
// step, so it reaches the scan itself fastest). The scan itself fails
// because nuclei isn't installed in this test environment — that's the
// point: it proves the job always reaches a terminal state and reports a
// clear error, the same guarantee RunFixerJob gives remediation runs.
func TestRunScannerAcceptsAndEventuallyFails(t *testing.T) {
	s, do := scannerTestServer(t)

	rec := do("POST", "/api/scanners/nuclei/run", `{"target_url":"https://example.test"}`)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Run ScannerRunDTO `json:"run"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Run.Status != db.ScannerPending {
		t.Fatalf("initial status = %q, want pending", created.Run.Status)
	}

	deadline := time.Now().Add(5 * time.Second)
	var final ScannerRunDTO
	for time.Now().Before(deadline) {
		getRec := do("GET", "/api/scanners/runs/"+created.Run.ID, "")
		if getRec.Code != http.StatusOK {
			t.Fatalf("get run: status = %d, body = %s", getRec.Code, getRec.Body.String())
		}
		var got struct {
			Run ScannerRunDTO `json:"run"`
		}
		if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		final = got.Run
		if final.Status == db.ScannerCompleted || final.Status == db.ScannerFailed {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if final.Status != db.ScannerFailed {
		t.Fatalf("final status = %q, want failed (nuclei is not installed in this environment)", final.Status)
	}
	if final.Error == "" {
		t.Error("want a non-empty error message on a failed run")
	}

	listRec := do("GET", "/api/scanners/runs?tool=nuclei", "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("list runs: status = %d, body = %s", listRec.Code, listRec.Body.String())
	}
	var list struct {
		Runs []ScannerRunDTO `json:"runs"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range list.Runs {
		if r.ID == created.Run.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("run %s not found in ?tool=nuclei listing: %+v", created.Run.ID, list.Runs)
	}
	_ = s
}

func TestRunScannerBatchFansOutToolsAndRepos(t *testing.T) {
	_, do := scannerTestServer(t)

	body := `{
		"tools": ["trivy", "checkov", "nuclei", "not-a-tool"],
		"repos": [{"repo_url": "https://github.com/a/a.git"}, {"repo_url": "https://github.com/b/b.git"}]
	}`
	rec := do("POST", "/api/scanners/run-batch", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Created []ScannerRunDTO     `json:"created"`
		Errors  []scannerBatchError `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	// trivy x 2 repos + checkov x 2 repos = 4; nuclei needs a target_url we
	// didn't send, so it's an error, not a created run; not-a-tool is also an error.
	if len(out.Created) != 4 {
		t.Fatalf("created = %d, want 4: %+v", len(out.Created), out.Created)
	}
	if len(out.Errors) != 2 {
		t.Fatalf("errors = %d, want 2: %+v", len(out.Errors), out.Errors)
	}
	seen := map[string]int{}
	for _, c := range out.Created {
		seen[c.Tool]++
	}
	if seen["trivy"] != 2 || seen["checkov"] != 2 {
		t.Fatalf("per-tool counts = %+v, want trivy=2 checkov=2", seen)
	}

	for _, c := range out.Created {
		deadline := time.Now().Add(20 * time.Second)
		var final ScannerRunDTO
		for time.Now().Before(deadline) {
			getRec := do("GET", "/api/scanners/runs/"+c.ID, "")
			if getRec.Code != http.StatusOK {
				t.Fatalf("get run: status = %d, body = %s", getRec.Code, getRec.Body.String())
			}
			var got struct {
				Run ScannerRunDTO `json:"run"`
			}
			if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			final = got.Run
			if final.Status == db.ScannerCompleted || final.Status == db.ScannerFailed {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if final.Status != db.ScannerCompleted && final.Status != db.ScannerFailed {
			t.Fatalf("run %s (%s) did not reach a terminal state: %+v", c.ID, c.Tool, final)
		}
	}
}

// Dockle is the one scanner that needs two inputs at once (a repo, to check
// for a Dockerfile, and an image, to actually lint) — this exercises the
// fan-out logic that TestRunScannerBatchFansOutToolsAndRepos's single-need
// tools don't: a repo-based tool whose job must also carry a shared,
// non-repo field (image) onto every fanned-out run.
func TestRunScannerBatchDockleNeedsRepoAndImage(t *testing.T) {
	_, do := scannerTestServer(t)

	// Image alone, no repo: NeedsRepo's branch runs with zero repos and reports it.
	rec := do("POST", "/api/scanners/run-batch", `{"tools": ["dockle"], "image": "acme/widget:latest"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("image-only: status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Repo alone, no image: the NeedsImage check fires before the repo fan-out runs at all.
	rec = do("POST", "/api/scanners/run-batch", `{"tools": ["dockle"], "repos": [{"repo_url": "https://github.com/a/a.git"}]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("repo-only: status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Both given: one job per repo, each carrying the one shared image.
	body := `{
		"tools": ["dockle"],
		"repos": [{"repo_url": "https://github.com/a/a.git"}, {"repo_url": "https://github.com/b/b.git"}],
		"image": "acme/widget:latest"
	}`
	rec = do("POST", "/api/scanners/run-batch", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("both given: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Created []ScannerRunDTO     `json:"created"`
		Errors  []scannerBatchError `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Created) != 2 || len(out.Errors) != 0 {
		t.Fatalf("created = %d, errors = %d, want 2 created / 0 errors: %+v / %+v", len(out.Created), len(out.Errors), out.Created, out.Errors)
	}
	for _, c := range out.Created {
		if c.Image != "acme/widget:latest" {
			t.Errorf("run %s: image = %q, want the shared image carried onto every repo-fanned-out job", c.ID, c.Image)
		}
		if c.RepoURL == "" {
			t.Errorf("run %s: repo_url is empty", c.ID)
		}
	}

	for _, c := range out.Created {
		deadline := time.Now().Add(20 * time.Second)
		var final ScannerRunDTO
		for time.Now().Before(deadline) {
			getRec := do("GET", "/api/scanners/runs/"+c.ID, "")
			if getRec.Code != http.StatusOK {
				t.Fatalf("get run: status = %d, body = %s", getRec.Code, getRec.Body.String())
			}
			var got struct {
				Run ScannerRunDTO `json:"run"`
			}
			if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			final = got.Run
			if final.Status == db.ScannerCompleted || final.Status == db.ScannerFailed {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if final.Status != db.ScannerCompleted && final.Status != db.ScannerFailed {
			t.Fatalf("run %s (dockle) did not reach a terminal state: %+v", c.ID, final)
		}
	}
}

// A batch can mix tools from different need-categories in one call (the
// wizard's whole point); this proves a job never carries a field that
// belongs to a DIFFERENT tool in the same batch — e.g. dockle's image must
// never leak onto schemathesis's run just because they were launched together.
func TestRunScannerBatchDoesNotLeakFieldsBetweenTools(t *testing.T) {
	_, do := scannerTestServer(t)

	body := `{
		"tools": ["dockle", "nuclei", "schemathesis"],
		"repos": [{"repo_url": "https://github.com/a/a.git"}],
		"target_url": "https://example.test",
		"image": "acme/widget:latest",
		"schema_url": "https://example.test/openapi.json"
	}`
	rec := do("POST", "/api/scanners/run-batch", body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Created []ScannerRunDTO     `json:"created"`
		Errors  []scannerBatchError `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Created) != 3 || len(out.Errors) != 0 {
		t.Fatalf("created = %d, errors = %d, want 3 created / 0 errors: %+v / %+v", len(out.Created), len(out.Errors), out.Created, out.Errors)
	}
	byTool := map[string]ScannerRunDTO{}
	for _, c := range out.Created {
		byTool[c.Tool] = c
	}
	if dockleRun := byTool["dockle"]; dockleRun.RepoURL == "" || dockleRun.Image == "" || dockleRun.TargetURL != "" || dockleRun.SchemaURL != "" {
		t.Errorf("dockle run = %+v, want only repo_url+image populated", dockleRun)
	}
	if nucleiRun := byTool["nuclei"]; nucleiRun.TargetURL == "" || nucleiRun.RepoURL != "" || nucleiRun.Image != "" || nucleiRun.SchemaURL != "" {
		t.Errorf("nuclei run = %+v, want only target_url populated (no leaked image/repo/schema from the other tools in this batch)", nucleiRun)
	}
	if schemaRun := byTool["schemathesis"]; schemaRun.SchemaURL == "" || schemaRun.RepoURL != "" || schemaRun.Image != "" || schemaRun.TargetURL != "" {
		t.Errorf("schemathesis run = %+v, want only schema_url populated (no leaked image/repo/target from the other tools in this batch)", schemaRun)
	}

	for _, c := range out.Created {
		deadline := time.Now().Add(20 * time.Second)
		var final ScannerRunDTO
		for time.Now().Before(deadline) {
			getRec := do("GET", "/api/scanners/runs/"+c.ID, "")
			if getRec.Code != http.StatusOK {
				t.Fatalf("get run: status = %d, body = %s", getRec.Code, getRec.Body.String())
			}
			var got struct {
				Run ScannerRunDTO `json:"run"`
			}
			if err := json.Unmarshal(getRec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			final = got.Run
			if final.Status == db.ScannerCompleted || final.Status == db.ScannerFailed {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if final.Status != db.ScannerCompleted && final.Status != db.ScannerFailed {
			t.Fatalf("run %s (%s) did not reach a terminal state: %+v", c.ID, c.Tool, final)
		}
	}
}

func TestRunScannerBatchRequiresAtLeastOneTool(t *testing.T) {
	_, do := scannerTestServer(t)
	rec := do("POST", "/api/scanners/run-batch", `{"tools":[]}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}
