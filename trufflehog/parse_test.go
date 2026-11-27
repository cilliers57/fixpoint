package trufflehog

import (
	"strings"
	"testing"
)

// fakeRawSecret stands in for a live credential in test fixtures. It is
// obviously fake and not a real, functional, or copy-pasted credential —
// see the house rule against anything that looks like a real secret in a
// test fixture. It is deliberately placed in each fixture's "Raw" field,
// which truffleHogHit never unmarshals, so these tests also double as a
// regression check that a live secret value can never reach a finding's
// Evidence/Summary/Title (TestParseVerifiedHits_NeverLeaksRawSecretValue).
const fakeRawSecret = "FAKE_TEST_TOKEN_not_a_real_secret"

// gitHitFixture is one verified, git-sourced TruffleHog --json line.
const gitHitFixture = `{"SourceMetadata":{"Data":{"Git":{"commit":"abc123def456","file":"config/secrets.yml","email":"dev <dev@example.com>","repository":"https://github.com/example/repo.git","timestamp":"2024-01-01T00:00:00Z","line":42}}},"SourceID":1,"SourceType":16,"SourceName":"trufflehog - git","DetectorType":2,"DetectorName":"AWS","DecoderName":"PLAIN","Verified":true,"Raw":"` + fakeRawSecret + `","Redacted":"AKIA************MNOP","ExtraData":{"account":"123456789012"}}`

// filesystemHitFixture is one verified, filesystem-sourced TruffleHog
// --json line (as produced by "trufflehog filesystem ..."), which has no
// git commit metadata at all.
const filesystemHitFixture = `{"SourceMetadata":{"Data":{"Filesystem":{"file":"app/config.py","line":17}}},"SourceID":2,"SourceType":15,"SourceName":"trufflehog - filesystem","DetectorType":7,"DetectorName":"Stripe","DecoderName":"PLAIN","Verified":true,"Raw":"` + fakeRawSecret + `","Redacted":"sk_live_****************1234"}`

// unverifiedHitFixture has Verified:false. --only-verified should keep
// TruffleHog from ever emitting this, but ParseVerifiedHits must still
// never report it if it somehow appears.
const unverifiedHitFixture = `{"SourceMetadata":{"Data":{"Git":{"commit":"def789","file":"README.md","line":3}}},"DetectorName":"Generic","Verified":false,"Raw":"not-a-real-secret-either","Redacted":"****"}`

// noiseLines are lines TruffleHog (or anything sharing its stdout stream)
// might emit that are not JSON result objects at all.
var noiseLines = []string{
	"",
	"   ",
	"🐷🔑🐷  TruffleHog. Unearth your secrets. 🐷🔑🐷",
	"INFO:  scanning repository...",
}

func fixtureOutput(lines ...string) []byte {
	return []byte(strings.Join(lines, "\n") + "\n")
}

func TestParseVerifiedHits_GitAndFilesystemSources(t *testing.T) {
	out := fixtureOutput(
		noiseLines[0], noiseLines[2],
		gitHitFixture,
		unverifiedHitFixture,
		noiseLines[3],
		filesystemHitFixture,
		noiseLines[1],
	)

	inputs, err := ParseVerifiedHits(out, "https://github.com/example/repo.git", "fallback-sha")
	if err != nil {
		t.Fatalf("ParseVerifiedHits: unexpected error: %v", err)
	}
	if len(inputs) != 2 {
		t.Fatalf("got %d inputs, want 2 (unverified hit and noise lines must be skipped): %+v", len(inputs), inputs)
	}

	git := inputs[0]
	if git.Worker != Worker {
		t.Errorf("git hit Worker = %q, want %q", git.Worker, Worker)
	}
	if git.VulnClass != VulnClass {
		t.Errorf("git hit VulnClass = %q, want %q", git.VulnClass, VulnClass)
	}
	if git.Severity != "critical" {
		t.Errorf("git hit Severity = %q, want %q", git.Severity, "critical")
	}
	if git.RepoURL != "https://github.com/example/repo.git" {
		t.Errorf("git hit RepoURL = %q", git.RepoURL)
	}
	if git.CommitSHA != "abc123def456" {
		t.Errorf("git hit CommitSHA = %q, want the hit's own commit (more precise than the caller's fallback)", git.CommitSHA)
	}
	if !strings.Contains(git.Title, "AWS") || !strings.Contains(git.Title, "config/secrets.yml:42") {
		t.Errorf("git hit Title = %q, want detector name and file:line", git.Title)
	}
	if !strings.Contains(git.Evidence, "AWS") || !strings.Contains(git.Evidence, "config/secrets.yml:42") || !strings.Contains(git.Evidence, "AKIA************MNOP") {
		t.Errorf("git hit Evidence = %q, want detector, location, and the redacted preview", git.Evidence)
	}

	fs := inputs[1]
	if fs.CommitSHA != "fallback-sha" {
		t.Errorf("filesystem hit CommitSHA = %q, want the caller's fallback (filesystem hits carry no git commit)", fs.CommitSHA)
	}
	if !strings.Contains(fs.Title, "Stripe") || !strings.Contains(fs.Title, "app/config.py:17") {
		t.Errorf("filesystem hit Title = %q, want detector name and file:line", fs.Title)
	}
	if fs.RepoURL != "https://github.com/example/repo.git" {
		t.Errorf("filesystem hit RepoURL = %q", fs.RepoURL)
	}
}

func TestParseVerifiedHits_NeverLeaksRawSecretValue(t *testing.T) {
	out := fixtureOutput(gitHitFixture, filesystemHitFixture, unverifiedHitFixture)
	inputs, err := ParseVerifiedHits(out, "https://example.test/repo.git", "sha")
	if err != nil {
		t.Fatalf("ParseVerifiedHits: unexpected error: %v", err)
	}
	for _, in := range inputs {
		for _, field := range []string{in.Title, in.Summary, in.Evidence} {
			if strings.Contains(field, fakeRawSecret) {
				t.Fatalf("finding field %q contains the raw secret value %q — must be redacted", field, fakeRawSecret)
			}
		}
	}
}

func TestParseVerifiedHits_EmptyInput(t *testing.T) {
	inputs, err := ParseVerifiedHits([]byte(""), "repo", "sha")
	if err != nil {
		t.Fatalf("ParseVerifiedHits: unexpected error: %v", err)
	}
	if len(inputs) != 0 {
		t.Fatalf("got %d inputs, want 0", len(inputs))
	}
}

func TestParseVerifiedHits_OnlyNoise(t *testing.T) {
	out := fixtureOutput(noiseLines...)
	inputs, err := ParseVerifiedHits(out, "repo", "sha")
	if err != nil {
		t.Fatalf("ParseVerifiedHits: unexpected error: %v", err)
	}
	if len(inputs) != 0 {
		t.Fatalf("got %d inputs, want 0", len(inputs))
	}
}

func TestParseVerifiedHits_MalformedJSONLineIsAnError(t *testing.T) {
	out := fixtureOutput(gitHitFixture, `{"DetectorName": "Broken",`)
	inputs, err := ParseVerifiedHits(out, "repo", "sha")
	if err == nil {
		t.Fatalf("ParseVerifiedHits: want error on malformed JSON line, got inputs=%+v", inputs)
	}
	if !strings.Contains(err.Error(), "line 2") {
		t.Errorf("error %q should identify the offending line number", err.Error())
	}
	// The valid hit parsed before the malformed line is still returned
	// alongside the error, so a caller can decide whether a partial result
	// is usable.
	if len(inputs) != 1 {
		t.Errorf("got %d inputs before the malformed line, want 1", len(inputs))
	}
}

func TestParseVerifiedHits_MissingDetectorNameAndRedacted(t *testing.T) {
	out := fixtureOutput(`{"Verified":true,"SourceMetadata":{"Data":{"Filesystem":{"file":"x","line":1}}}}`)
	inputs, err := ParseVerifiedHits(out, "repo", "sha")
	if err != nil {
		t.Fatalf("ParseVerifiedHits: unexpected error: %v", err)
	}
	if len(inputs) != 1 {
		t.Fatalf("got %d inputs, want 1", len(inputs))
	}
	if !strings.Contains(inputs[0].Title, "unknown") {
		t.Errorf("Title = %q, want a placeholder detector name", inputs[0].Title)
	}
	if !strings.Contains(inputs[0].Evidence, "(no preview provided)") {
		t.Errorf("Evidence = %q, want a placeholder preview", inputs[0].Evidence)
	}
}
