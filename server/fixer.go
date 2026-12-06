package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/cilliers57/fixpoint/agent"
	"github.com/cilliers57/fixpoint/db"
)

const (
	fixerMaxTurns    = 30
	fixerMaxDuration = 8 * time.Minute
	fixerGitTimeout  = 2 * time.Minute
)

// findExecutable looks up name on PATH, falling back to each of fallbacks in
// order. The server process's own PATH may not include a Homebrew or other
// manually-installed location even when the operator's interactive shell does.
func findExecutable(name string, fallbacks ...string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, p := range fallbacks {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found on PATH or at %v", name, fallbacks)
}

// parseGitHubRepo extracts "owner/repo" from an https:// or git@ GitHub URL,
// for gh's --repo flag.
func parseGitHubRepo(repoURL string) (string, bool) {
	trimmed := strings.TrimSpace(repoURL)
	s := strings.TrimSuffix(trimmed, ".git")
	s = strings.TrimPrefix(s, "https://github.com/")
	s = strings.TrimPrefix(s, "git@github.com:")
	if s == trimmed || !strings.Contains(s, "/") {
		return "", false
	}
	return s, true
}

// prNumberFromURL reads the trailing /<digits> off a GitHub PR URL. Returns 0
// (not an error) on anything that doesn't parse — pr_tracking.pr_number is a
// nullable convenience field, not load-bearing: pr_url is the real handle.
func prNumberFromURL(url string) int {
	i := strings.LastIndex(strings.TrimRight(url, "/"), "/")
	if i < 0 || i+1 >= len(url) {
		return 0
	}
	n := 0
	for _, c := range url[i+1:] {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// runGit runs one git command confined to its own timeout, returning combined
// output alongside any error so the caller can fold it into a clear message.
func runGit(ctx context.Context, gitPath, dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, fixerGitTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, gitPath, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// remediationProvider resolves an LLM provider for the "remediation" agent
// key, the same effectiveProfileForAgent -> providerForProfile -> poolForBinding
// chain every other agent role uses (server/llmpool.go), falling back to the
// global active profile when "remediation" has no binding of its own yet.
func (s *Server) remediationProvider() (llm.Provider, agent.Config, bool) {
	if s.m.pg == nil {
		return nil, agent.Config{}, false
	}
	id := s.effectiveProfileForAgent("remediation", nil)
	if id == nil {
		active, err := s.m.pg.ActiveProfile()
		if err != nil || active == nil {
			return nil, agent.Config{}, false
		}
		activeID := active.ID
		id = &activeID
	}
	prov, cfg, ok := s.providerForProfile(*id)
	if !ok {
		return nil, agent.Config{}, false
	}
	return s.poolForBinding(*id, prov, cfg), cfg, true
}

func fixerSystemPrompt(ticket *db.Ticket, finding *db.DBFinding, workDir string) string {
	title := finding.Name
	if title == "" {
		title = finding.VulnClass
	}
	return fmt.Sprintf(`You are a security remediation agent. A git repository is checked out at %s on a fresh branch, ready for you to fix ONE specific vulnerability.

Vulnerability (ticket #%d):
- Class: %s
- Title: %s
- Severity: %s
- Summary: %s
- Evidence: %s

Your task:
1. Use Grep, Glob and LS to locate the source code responsible for this vulnerability. Read the surrounding code before changing anything.
2. Make the minimal, correct code change that fixes it. Do not refactor unrelated code, rename things, or reformat anything beyond what the fix requires.
3. If you cannot locate the relevant code, or are not confident a change you could make actually fixes the described vulnerability, say so plainly instead of making a speculative change — do not edit files just to have made an edit.
4. When you are done (or have decided not to make a change), your FINAL reply must be a concise 2-6 sentence summary written for a human reviewer: what you changed, in which file(s), and why it fixes the vulnerability (or why you made no change). This text becomes the pull request description.

You do NOT have shell/Bash access. You can only Read, Grep, Glob, LS, Write and Edit files inside %s. Do not attempt to run git, tests, or any other command — that is handled outside this conversation.`,
		workDir, ticket.ID, finding.VulnClass, title, finding.Severity, finding.Summary, finding.Evidence, workDir)
}

// RunFixerJob drives one remediation_runs row end to end: clone the repo on
// its base branch, create a fix branch, run the fixer agent against the
// checkout, commit, push, and open a PR. Intended to run in its own
// goroutine (server/remediation.go's trigger endpoint starts it with
// s.ctx, not the triggering request's context, since it long outlives the
// HTTP response) — a fire-and-forget worker in the same spirit as
// ticket_sync.go, not yet the crash-recoverable dispatcher a production
// version would want (see docs/saas-plan/ARCHITECTURE.md §8 phasing).
//
// Every failure path calls db.FinishRemediationRun so the run never gets
// stuck "running" on an in-process error (RecoverRemediationRuns only
// catches an interrupted server restart, a different failure mode).
func (s *Server) RunFixerJob(ctx context.Context, run *db.RemediationRun, ticket *db.Ticket, finding *db.DBFinding) {
	pg := s.m.pg
	fail := func(stage string, err error) {
		log.Printf("[remediation] run %d: %s: %v", run.ID, stage, err)
		if ferr := pg.FinishRemediationRun(ctx, run.ID, db.RemediationFailed, "", fmt.Sprintf("%s: %v", stage, err)); ferr != nil {
			log.Printf("[remediation] run %d: also failed to record failure: %v", run.ID, ferr)
		}
	}

	gitPath, err := findExecutable("git", "/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git")
	if err != nil {
		fail("locate git", err)
		return
	}
	ghPath, err := findExecutable("gh", "/opt/homebrew/bin/gh", "/usr/local/bin/gh")
	if err != nil {
		fail("locate gh", err)
		return
	}
	ownerRepo, ok := parseGitHubRepo(run.RepoURL)
	if !ok {
		fail("parse repo URL", fmt.Errorf("%q is not a recognized github.com repository URL", run.RepoURL))
		return
	}

	workDir := filepath.Join(s.m.dir, "remediation", fmt.Sprintf("run-%d", run.ID))
	if err := os.MkdirAll(filepath.Dir(workDir), 0o755); err != nil {
		fail("prepare working directory", err)
		return
	}
	defer os.RemoveAll(workDir) // scratch checkout; the pushed branch + PR are the durable record

	branchName := fmt.Sprintf("fix/ticket-%d", ticket.ID)

	if _, err := runGit(ctx, gitPath, "", "clone", "--branch", run.BaseBranch, "--single-branch", "--depth", "50", run.RepoURL, workDir); err != nil {
		fail("clone", err)
		return
	}
	if _, err := runGit(ctx, gitPath, workDir, "checkout", "-b", branchName); err != nil {
		fail("create branch", err)
		return
	}
	if err := pg.StartRemediationRun(ctx, run.ID, branchName); err != nil {
		fail("mark running", err)
		return
	}

	prov, _, ok := s.remediationProvider()
	if !ok {
		fail("resolve LLM provider", fmt.Errorf("no LLM profile configured — set one up under System → LLM"))
		return
	}

	systemPrompt := fixerSystemPrompt(ticket, finding, workDir)
	summary, err := agent.RunFixer(ctx, prov, workDir, systemPrompt, "Fix this vulnerability now.", fixerMaxTurns, fixerMaxDuration, nil)
	if err != nil {
		fail("agent run", err)
		return
	}

	statusOut, err := runGit(ctx, gitPath, workDir, "status", "--porcelain")
	if err != nil {
		fail("check for changes", err)
		return
	}
	if strings.TrimSpace(statusOut) == "" {
		if ferr := pg.FinishRemediationRun(ctx, run.ID, db.RemediationFailed, summary, "the agent made no file changes — see summary for why"); ferr != nil {
			log.Printf("[remediation] run %d: record no-op outcome: %v", run.ID, ferr)
		}
		return
	}

	commitMsg := fmt.Sprintf("Fix: %s\n\n%s\n\nTicket #%d.", ticket.Title, strings.TrimSpace(summary), ticket.ID)
	if _, err := runGit(ctx, gitPath, workDir, "add", "-A"); err != nil {
		fail("git add", err)
		return
	}
	if _, err := runGit(ctx, gitPath, workDir, "commit", "-m", commitMsg); err != nil {
		fail("git commit", err)
		return
	}
	if _, err := runGit(ctx, gitPath, workDir, "push", "-u", "origin", branchName); err != nil {
		fail("git push", err)
		return
	}

	prTitle := fmt.Sprintf("Fix: %s", ticket.Title)
	prBody := fmt.Sprintf("Automated fix for ticket #%d.\n\n%s\n\n---\nOpened by the FIXPOINT remediation agent. Review before merging.",
		ticket.ID, strings.TrimSpace(summary))
	prCtx, prCancel := context.WithTimeout(ctx, fixerGitTimeout)
	prOut, err := exec.CommandContext(prCtx, ghPath, "pr", "create",
		"--repo", ownerRepo, "--base", run.BaseBranch, "--head", branchName,
		"--title", prTitle, "--body", prBody).CombinedOutput()
	prCancel()
	if err != nil {
		fail("gh pr create", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(prOut))))
		return
	}
	// gh pr create's stdout is the PR URL on success, possibly with other lines first.
	outLines := strings.Split(strings.TrimSpace(string(prOut)), "\n")
	prURL := strings.TrimSpace(outLines[len(outLines)-1])
	prNumber := prNumberFromURL(prURL)

	if _, err := pg.CreatePRTracking(ctx, run.ID, prNumber, prURL); err != nil {
		log.Printf("[remediation] run %d: record pr_tracking: %v", run.ID, err)
	}
	if err := pg.FinishRemediationRun(ctx, run.ID, db.RemediationCompleted, summary, ""); err != nil {
		log.Printf("[remediation] run %d: finish: %v", run.ID, err)
	}
	if _, err := pg.UpdateTicketStatus(ctx, ticket.ID, db.TicketInReview, "remediation", fmt.Sprintf("Opened PR: %s", prURL)); err != nil {
		log.Printf("[remediation] run %d: update ticket status: %v", run.ID, err)
	}
}
