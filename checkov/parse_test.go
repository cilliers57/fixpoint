package checkov

import (
	"encoding/json"
	"strings"
	"testing"
)

// sampleCheckovJSON is a realistic fixed sample of what
// `checkov -d <dir> -o json` prints when it matches more than one IaC
// framework in the same directory (an array of per-framework report
// objects). It carries one check with a severity Checkov set directly and
// one with severity left null, the way the open-source CLI does for most
// checks absent a connected Bridgecrew/Prisma Cloud account -- plus a
// passed_checks entry, to confirm those are ignored.
const sampleCheckovJSON = `[
  {
    "check_type": "terraform",
    "results": {
      "passed_checks": [
        {
          "check_id": "CKV_AWS_1",
          "check_name": "some passing check",
          "file_path": "/main.tf"
        }
      ],
      "failed_checks": [
        {
          "check_id": "CKV_AWS_18",
          "bc_check_id": "BC_AWS_LOGGING_13",
          "check_name": "Ensure the S3 bucket has access logging enabled",
          "check_result": {"result": "FAILED", "evaluated_keys": ["logging"]},
          "file_path": "/main.tf",
          "file_abs_path": "/workdir/main.tf",
          "file_line_range": [1, 12],
          "resource": "aws_s3_bucket.example",
          "severity": "HIGH",
          "guideline": "https://docs.bridgecrew.io/docs/s3_13-enable-logging"
        }
      ],
      "skipped_checks": [],
      "parsing_errors": []
    },
    "summary": {
      "passed": 1,
      "failed": 1,
      "skipped": 0,
      "parsing_errors": 0,
      "resource_count": 1,
      "checkov_version": "3.2.100"
    }
  },
  {
    "check_type": "dockerfile",
    "results": {
      "passed_checks": [],
      "failed_checks": [
        {
          "check_id": "CKV_DOCKER_2",
          "bc_check_id": null,
          "check_name": "Ensure that HEALTHCHECK instructions have been added to container images",
          "check_result": {"result": "FAILED"},
          "file_path": "/Dockerfile",
          "file_abs_path": "/workdir/Dockerfile",
          "file_line_range": [1, 1],
          "resource": "/Dockerfile.",
          "severity": null,
          "guideline": "https://docs.bridgecrew.io/docs/ensure-that-healthcheck-instructions-have-been-added-to-container-images"
        }
      ],
      "skipped_checks": [],
      "parsing_errors": []
    },
    "summary": {
      "passed": 0,
      "failed": 1,
      "skipped": 0,
      "parsing_errors": 0,
      "resource_count": 1,
      "checkov_version": "3.2.100"
    }
  }
]`

func TestParseResultsMapsFailedChecks(t *testing.T) {
	got, err := ParseResults([]byte(sampleCheckovJSON), "https://example.invalid/acme/widget", "deadbeef")
	if err != nil {
		t.Fatalf("ParseResults: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("ParseResults returned %d findings, want 2", len(got))
	}

	tf, docker := got[0], got[1]

	if tf.Worker != Worker {
		t.Errorf("Worker = %q, want %q", tf.Worker, Worker)
	}
	if tf.VulnClass != VulnClass {
		t.Errorf("VulnClass = %q, want %q", tf.VulnClass, VulnClass)
	}
	if tf.Title != "CKV_AWS_18: Ensure the S3 bucket has access logging enabled" {
		t.Errorf("tf title = %q", tf.Title)
	}
	if tf.Severity != "high" {
		t.Errorf("tf severity = %q, want high (explicit HIGH in sample)", tf.Severity)
	}
	if tf.RepoURL != "https://example.invalid/acme/widget" || tf.CommitSHA != "deadbeef" {
		t.Errorf("tf RepoURL/CommitSHA not passed through: %q / %q", tf.RepoURL, tf.CommitSHA)
	}
	if !strings.Contains(tf.Evidence, "CKV_AWS_18") || !strings.Contains(tf.Evidence, "lines=1-12") {
		t.Errorf("tf evidence missing expected detail: %q", tf.Evidence)
	}

	var tfMeta map[string]any
	if err := json.Unmarshal(tf.Metadata, &tfMeta); err != nil {
		t.Fatalf("tf metadata did not round-trip as JSON: %v", err)
	}
	if tfMeta["check_id"] != "CKV_AWS_18" {
		t.Errorf("tf metadata check_id = %v, want CKV_AWS_18", tfMeta["check_id"])
	}

	if docker.Title != "CKV_DOCKER_2: Ensure that HEALTHCHECK instructions have been added to container images" {
		t.Errorf("docker title = %q", docker.Title)
	}
	if docker.Severity != "medium" {
		t.Errorf("docker severity = %q, want medium (sample leaves severity null, like open-source checkov usually does)", docker.Severity)
	}
	if !strings.Contains(docker.Evidence, "CKV_DOCKER_2") {
		t.Errorf("docker evidence missing check id: %q", docker.Evidence)
	}
	if strings.Contains(docker.Evidence, "bc_check_id=") {
		t.Errorf("docker evidence should omit bc_check_id when it is null, got: %q", docker.Evidence)
	}
}

func TestParseResultsSingleFrameworkBareObject(t *testing.T) {
	// When only one IaC framework matches, checkov's `-o json` emits a bare
	// object instead of a one-element array -- this is the well-known
	// quirk of its JSON writer, and callers have to handle both shapes.
	const bareObject = `{
		"check_type": "terraform",
		"results": {
			"failed_checks": [
				{"check_id": "CKV_AWS_20", "check_name": "bucket is public", "severity": "CRITICAL"}
			]
		}
	}`

	got, err := ParseResults([]byte(bareObject), "", "")
	if err != nil {
		t.Fatalf("ParseResults: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("ParseResults returned %d findings, want 1", len(got))
	}
	if got[0].Severity != "critical" {
		t.Errorf("severity = %q, want critical", got[0].Severity)
	}
}

func TestParseResultsEmptyInput(t *testing.T) {
	for _, raw := range [][]byte{nil, []byte(""), []byte("   \n")} {
		got, err := ParseResults(raw, "", "")
		if err != nil {
			t.Fatalf("ParseResults(%q): %v", raw, err)
		}
		if len(got) != 0 {
			t.Fatalf("ParseResults(%q) = %d findings, want 0", raw, len(got))
		}
	}
}

func TestParseResultsMalformedJSON(t *testing.T) {
	if _, err := ParseResults([]byte("{not valid json"), "", ""); err == nil {
		t.Fatal("want an error for malformed JSON, got nil")
	}
	if _, err := ParseResults([]byte("[{not valid json"), "", ""); err == nil {
		t.Fatal("want an error for malformed JSON array, got nil")
	}
}

func TestParseResultsSkipsEntriesWithNoIdentity(t *testing.T) {
	const noIdentity = `{
		"check_type": "terraform",
		"results": {
			"failed_checks": [
				{"file_path": "/main.tf"}
			]
		}
	}`
	got, err := ParseResults([]byte(noIdentity), "", "")
	if err != nil {
		t.Fatalf("ParseResults: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("ParseResults returned %d findings for an entry with no check_id/check_name, want 0", len(got))
	}
}

func TestMapSeverity(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{"CRITICAL", "critical"},
		{"critical", "critical"},
		{"HIGH", "high"},
		{"MEDIUM", "medium"},
		{"LOW", "low"},
		{"INFO", "info"},
		{"INFORMATIONAL", "info"},
		{"", "medium"},
		{"something-unknown", "medium"},
		{"  high  ", "high"},
	}
	for _, tc := range tests {
		if got := mapSeverity(tc.raw); got != tc.want {
			t.Errorf("mapSeverity(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}
