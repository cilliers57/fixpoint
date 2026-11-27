package sqlmap

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// confirmedSample is a realistic (trimmed) sample of sqlmap's own --batch
// CLI output for a target it confirms is injectable. No live process, no
// network: this is a fixed string, per ticket 0007's hermetic-test
// requirement.
const confirmedSample = `
        ___
       __H__
 ___ ___[.]_____ ___ ___  {1.7.11#stable}
|_ -| . [,]     | .'| . |
|___|_  [']_|_|_|__,|  _|
      |_|V...       |_|   https://sqlmap.org

[!] legal disclaimer: Usage of sqlmap for attacking targets without prior mutual consent is illegal. It is the end user's responsibility to obey all applicable local, state and federal laws. Developers assume no liability and are not responsible for any misuse or damage caused by this program

[*] starting @ 11:22:30 /2026-11-26/

[11:22:30] [INFO] testing connection to the target URL
[11:22:31] [INFO] testing if the target URL content is stable
[11:22:31] [INFO] target URL content is stable
[11:22:31] [INFO] testing if GET parameter 'id' is dynamic
[11:22:32] [INFO] GET parameter 'id' appears to be dynamic
[11:22:33] [WARNING] heuristic (basic) test shows that GET parameter 'id' might be injectable (possible DBMS: 'MySQL')
[11:22:33] [INFO] testing for SQL injection on GET parameter 'id'
[11:22:34] [INFO] testing 'AND boolean-based blind - WHERE or HAVING clause'
[11:22:40] [INFO] GET parameter 'id' appears to be 'AND boolean-based blind - WHERE or HAVING clause' injectable
[11:22:41] [INFO] testing 'Generic UNION query (NULL) - 1 to 20 columns'
[11:22:50] [INFO] GET parameter 'id' is 'Generic UNION query (NULL) - 3 columns' injectable
GET parameter 'id' is vulnerable. Do you want to keep testing the others (if any)? [y/N] N
sqlmap identified the following injection point(s) with a total of 56 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 4219=4219

    Type: UNION query
    Title: Generic UNION query (NULL) - 3 columns
    Payload: id=1 UNION ALL SELECT NULL,CONCAT(0x7171717171,0x4a675271466c64534e614c6974),NULL-- -
---
[11:22:55] [INFO] the back-end DBMS is MySQL
web server operating system: Linux Ubuntu
web application technology: Apache 2.4.41
back-end DBMS: MySQL >= 5.0.12 (MariaDB fork)
[11:22:55] [INFO] fetched data logged to text files under '/tmp/sqlmap-output-abc123/results'

[*] ending @ 11:22:55 /2026-11-26/
`

// notConfirmedSample is a realistic sample of sqlmap's output when no
// parameter turns out to be injectable.
const notConfirmedSample = `
        ___
       __H__
 ___ ___[']_____ ___ ___  {1.7.11#stable}
|_ -| . [(]     | .'| . |
|___|_  [,]_|_|_|__,|  _|
      |_|V...       |_|   https://sqlmap.org

[!] legal disclaimer: Usage of sqlmap for attacking targets without prior mutual consent is illegal. It is the end user's responsibility to obey all applicable local, state and federal laws. Developers assume no liability and are not responsible for any misuse or damage caused by this program

[*] starting @ 11:30:10 /2026-11-26/

[11:30:10] [INFO] testing connection to the target URL
[11:30:11] [INFO] testing if the target URL content is stable
[11:30:11] [INFO] target URL content is stable
[11:30:11] [INFO] testing if GET parameter 'id' is dynamic
[11:30:12] [WARNING] GET parameter 'id' does not appear to be dynamic
[11:30:12] [WARNING] heuristic (basic) test shows that GET parameter 'id' might not be injectable
[11:30:12] [INFO] testing for SQL injection on GET parameter 'id'
[11:30:13] [INFO] testing 'AND boolean-based blind - WHERE or HAVING clause'
[11:30:35] [WARNING] GET parameter 'id' does not seem to be injectable
[11:30:35] [CRITICAL] all tested parameters do not appear to be injectable. Try to increase values for '--level'/'--risk' options if you wish to perform more tests as per the user's l rule

[*] ending @ 11:30:35 /2026-11-26/
`

func TestParseSqlmapOutputConfirmed(t *testing.T) {
	result := parseSqlmapOutput(confirmedSample)
	if !result.Confirmed {
		t.Fatal("Confirmed = false, want true for a sample with sqlmap's injection-point banner")
	}
	if result.Severity != "critical" {
		t.Errorf("Severity = %q, want critical", result.Severity)
	}
	if !strings.Contains(result.Title, "id") {
		t.Errorf("Title = %q, want it to mention the vulnerable parameter %q", result.Title, "id")
	}
	if !strings.Contains(result.Title, "boolean-based blind") {
		t.Errorf("Title = %q, want it to mention the confirming technique", result.Title)
	}
	for _, want := range []string{"Parameter: id (GET)", "Type: boolean-based blind", "Payload: id=1 AND 4219=4219", "Back-end DBMS: MySQL"} {
		if !strings.Contains(result.Evidence, want) {
			t.Errorf("Evidence = %q, want it to contain %q", result.Evidence, want)
		}
	}
	// The UNION payload's dumped-looking hex blob should survive as payload
	// detail (it's the payload itself, not extracted row data) -- but
	// nothing resembling sqlmap's ASCII dump-table framing should appear.
	if strings.Contains(result.Evidence, "+--") {
		t.Errorf("Evidence = %q, should not contain ASCII table framing", result.Evidence)
	}
}

func TestParseSqlmapOutputNotConfirmed(t *testing.T) {
	result := parseSqlmapOutput(notConfirmedSample)
	if result.Confirmed {
		t.Fatalf("Confirmed = true, want false for a sample with no injection-point banner (result: %+v)", result)
	}
	if result.Evidence != "" {
		t.Errorf("Evidence = %q, want empty for an unconfirmed result", result.Evidence)
	}
	if result.Title != "" {
		t.Errorf("Title = %q, want empty for an unconfirmed result", result.Title)
	}
}

func TestParseSqlmapOutputEmpty(t *testing.T) {
	result := parseSqlmapOutput("")
	if result.Confirmed {
		t.Fatal("Confirmed = true for empty output, want false")
	}
}

func TestRedactAndTruncateRedactsDumpedTable(t *testing.T) {
	in := "Parameter: id (GET)\n" +
		"Type: boolean-based blind\n" +
		"+----+----------+\n" +
		"| id | username |\n" +
		"+----+----------+\n" +
		"| 1  | admin    |\n" +
		"+----+----------+\n"
	got := redactAndTruncate(in)
	if strings.Contains(got, "admin") {
		t.Errorf("redactAndTruncate(%q) = %q, dumped row data leaked through", in, got)
	}
	if !strings.Contains(got, "[redacted: extracted data omitted]") {
		t.Errorf("redactAndTruncate(%q) = %q, want a redaction marker", in, got)
	}
	if !strings.Contains(got, "Parameter: id (GET)") {
		t.Errorf("redactAndTruncate(%q) = %q, want non-tabular detail preserved", in, got)
	}
}

func TestRedactAndTruncateCapsLength(t *testing.T) {
	got := redactAndTruncate(strings.Repeat("x", maxEvidenceLen*2))
	if len(got) > maxEvidenceLen+len("... [truncated]") {
		t.Errorf("redactAndTruncate output length = %d, want capped near %d", len(got), maxEvidenceLen)
	}
	if !strings.HasSuffix(got, "... [truncated]") {
		t.Errorf("redactAndTruncate(long input) = %q, want a truncation marker", got)
	}
}

// TestFindingInputFromConfirmedResult is the hermetic test for the
// scanner-output -> RecordExternalFinding-input mapping itself (ticket
// 0007's acceptance criterion): parse a fixed sqlmap sample, build the
// db.RecordExternalFindingInput Scan would send, and check it against what
// db.RecordExternalFinding (db/external_findings.go) expects -- no live
// process and no live database.
func TestFindingInputFromConfirmedResult(t *testing.T) {
	result := parseSqlmapOutput(confirmedSample)
	if !result.Confirmed {
		t.Fatal("sample fixture should parse as confirmed")
	}

	in := findingInput("https://example.invalid/items?id=1", "https://example.invalid/acme/widget", "deadbeef", result)

	if in.Worker != Worker {
		t.Errorf("Worker = %q, want %q", in.Worker, Worker)
	}
	if in.VulnClass != VulnClass {
		t.Errorf("VulnClass = %q, want %q", in.VulnClass, VulnClass)
	}
	if in.Severity != "critical" {
		t.Errorf("Severity = %q, want critical", in.Severity)
	}
	if in.RepoURL != "https://example.invalid/acme/widget" {
		t.Errorf("RepoURL = %q, want it forwarded as given", in.RepoURL)
	}
	if in.CommitSHA != "deadbeef" {
		t.Errorf("CommitSHA = %q, want it forwarded as given", in.CommitSHA)
	}
	if !strings.Contains(in.Summary, "https://example.invalid/items?id=1") {
		t.Errorf("Summary = %q, want it to mention the target URL", in.Summary)
	}
	if in.Evidence == "" {
		t.Error("Evidence is empty, want sqlmap's proof-of-exploit detail")
	}
	if in.Title == "" {
		t.Error("Title is empty")
	}
}

// fakeRunner is a Runner that returns canned output/error instead of
// shelling out, and records the args it was called with.
type fakeRunner struct {
	output   string
	err      error
	lastArgs []string
}

func (f *fakeRunner) Run(_ context.Context, _ string, args []string) (string, error) {
	f.lastArgs = args
	return f.output, f.err
}

func TestDetectConfirmedViaFakeRunner(t *testing.T) {
	fr := &fakeRunner{output: confirmedSample}
	result, err := Detect(context.Background(), "https://example.invalid/items?id=1", Options{Runner: fr})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if !result.Confirmed {
		t.Fatal("Confirmed = false, want true")
	}

	wantArgs := []string{"--batch", "-u", "https://example.invalid/items?id=1"}
	for _, want := range wantArgs {
		found := false
		for _, got := range fr.lastArgs {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("args %v missing %q", fr.lastArgs, want)
		}
	}
	if fr.lastArgs[0] != "--batch" {
		t.Errorf("args[0] = %q, want --batch first", fr.lastArgs[0])
	}
	hasOutputDirFlag := false
	for _, a := range fr.lastArgs {
		if a == "--output-dir" {
			hasOutputDirFlag = true
		}
	}
	if !hasOutputDirFlag {
		t.Errorf("args %v missing --output-dir", fr.lastArgs)
	}
}

func TestDetectNotConfirmedViaFakeRunner(t *testing.T) {
	fr := &fakeRunner{output: notConfirmedSample}
	result, err := Detect(context.Background(), "https://example.invalid/items?id=1", Options{Runner: fr})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	if result.Confirmed {
		t.Fatal("Confirmed = true, want false")
	}
}

func TestDetectEmptyTargetURL(t *testing.T) {
	_, err := Detect(context.Background(), "   ", Options{Runner: &fakeRunner{}})
	if !errors.Is(err, ErrEmptyTargetURL) {
		t.Fatalf("err = %v, want ErrEmptyTargetURL", err)
	}
}

func TestDetectPropagatesRunnerErrorWhenInconclusive(t *testing.T) {
	fr := &fakeRunner{output: "connection refused, giving up", err: errors.New("exit status 1")}
	_, err := Detect(context.Background(), "https://example.invalid/items?id=1", Options{Runner: fr})
	if err == nil {
		t.Fatal("want an error when the runner fails and the output has no definitive verdict, got nil")
	}
}

func TestDetectIgnoresRunnerErrorWhenConfirmed(t *testing.T) {
	// Some sqlmap versions can exit non-zero even on a run that did confirm
	// an injection point (e.g. an unrelated warning at the very end). The
	// confirmed verdict in the output should win over a non-nil process
	// error.
	fr := &fakeRunner{output: confirmedSample, err: errors.New("exit status 1")}
	result, err := Detect(context.Background(), "https://example.invalid/items?id=1", Options{Runner: fr})
	if err != nil {
		t.Fatalf("Detect: %v, want nil error when output confirms injection despite a process error", err)
	}
	if !result.Confirmed {
		t.Fatal("Confirmed = false, want true")
	}
}

func TestDetectDefaultsAndCustomOutputDirNotRemoved(t *testing.T) {
	fr := &fakeRunner{output: notConfirmedSample}
	dir := t.TempDir()
	_, err := Detect(context.Background(), "https://example.invalid/items?id=1", Options{
		Runner:    fr,
		OutputDir: dir,
		Timeout:   time.Second,
	})
	if err != nil {
		t.Fatalf("Detect: %v", err)
	}
	found := false
	for _, a := range fr.lastArgs {
		if a == dir {
			found = true
		}
	}
	if !found {
		t.Errorf("args %v should include the caller-supplied --output-dir %q", fr.lastArgs, dir)
	}
}
