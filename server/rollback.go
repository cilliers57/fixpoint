package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cilliers57/fixpoint/deploymon"
)

// GitRevertExecutor implements deploymon.RollbackExecutor the one way that
// works regardless of the operator's actual deploy mechanism (Kubernetes,
// ECS, bare metal, a PaaS, ...): revert the commit on the repo and merge
// that revert. Whatever CD system watches the repo redeploys from the
// reverted state on its own — FIXPOINT never needs to know what that system is.
//
// Unlike the remediation fix PR (server/fixer.go), which is deliberately
// left open for human review, the revert PR is auto-merged when it applies
// cleanly: a revert returns to a state that was already running
// successfully moments ago, so the risk profile is the opposite of a new
// fix — speed matters more than review here. A merge failure (e.g. branch
// protection requiring an approval even for this account) is logged but not
// fatal to the rollback record: the PR itself is still a valid manual
// fallback.
type GitRevertExecutor struct {
	DataDir string // same base directory server/fixer.go clones into
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func (g *GitRevertExecutor) Rollback(ctx context.Context, target deploymon.Target, reason string) (deploymon.RollbackResult, error) {
	gitPath, err := findExecutable("git", "/usr/bin/git", "/opt/homebrew/bin/git", "/usr/local/bin/git")
	if err != nil {
		return deploymon.RollbackResult{}, err
	}
	ghPath, err := findExecutable("gh", "/opt/homebrew/bin/gh", "/usr/local/bin/gh")
	if err != nil {
		return deploymon.RollbackResult{}, err
	}
	ownerRepo, ok := parseGitHubRepo(target.RepoURL)
	if !ok {
		return deploymon.RollbackResult{}, fmt.Errorf("%q is not a recognized github.com repository URL", target.RepoURL)
	}

	workDir := filepath.Join(g.DataDir, "rollback", "commit-"+shortSHA(target.CommitSHA))
	if err := os.MkdirAll(filepath.Dir(workDir), 0o755); err != nil {
		return deploymon.RollbackResult{}, err
	}
	defer os.RemoveAll(workDir)

	branch := target.Branch
	if branch == "" {
		branch = "main"
	}
	// --branch: a plain clone checks out the repo's default branch, which is
	// not necessarily where CommitSHA lives — reverting against the wrong
	// branch can conflict outright (a file the commit touched may not even
	// exist there). Caught live: see db/migrations/0018_deployment_branch.sql.
	if _, err := runGit(ctx, gitPath, "", "clone", "--branch", branch, target.RepoURL, workDir); err != nil {
		return deploymon.RollbackResult{}, err
	}
	branchName := "revert/" + shortSHA(target.CommitSHA)
	if _, err := runGit(ctx, gitPath, workDir, "checkout", "-b", branchName); err != nil {
		return deploymon.RollbackResult{}, err
	}
	// -m 1 picks the mainline parent, needed when CommitSHA is a merge commit
	// (the usual case: a merged PR, unless the repo squash-merges). If it
	// isn't a merge commit, -m 1 fails fast, so retry as a plain revert — but
	// a failed revert leaves the working tree with unresolved conflicts, and
	// git refuses to start a second revert on top of that ("unmerged
	// files") regardless of whether that attempt would otherwise succeed.
	// --abort first, caught the same way: live-tested, not assumed.
	if _, err := runGit(ctx, gitPath, workDir, "revert", "--no-edit", "-m", "1", target.CommitSHA); err != nil {
		if _, abortErr := runGit(ctx, gitPath, workDir, "revert", "--abort"); abortErr != nil {
			log.Printf("[rollback] revert --abort after a failed -m 1 attempt also failed (continuing anyway): %v", abortErr)
		}
		if _, err2 := runGit(ctx, gitPath, workDir, "revert", "--no-edit", target.CommitSHA); err2 != nil {
			return deploymon.RollbackResult{}, fmt.Errorf("revert failed as a merge commit (%v) and as a plain commit: %w", err, err2)
		}
	}
	revertedSHA, err := runGit(ctx, gitPath, workDir, "rev-parse", "HEAD")
	if err != nil {
		return deploymon.RollbackResult{}, err
	}
	revertedSHA = strings.TrimSpace(revertedSHA)

	if _, err := runGit(ctx, gitPath, workDir, "push", "-u", "origin", branchName); err != nil {
		return deploymon.RollbackResult{}, err
	}

	title := "Revert " + shortSHA(target.CommitSHA) + ": automated rollback"
	body := fmt.Sprintf("Automated rollback.\n\nReason: %s\n\nReverts commit %s in %s.", reason, target.CommitSHA, target.Environment)
	prCtx, prCancel := context.WithTimeout(ctx, fixerGitTimeout)
	prOut, err := exec.CommandContext(prCtx, ghPath, "pr", "create",
		"--repo", ownerRepo, "--head", branchName, "--title", title, "--body", body).CombinedOutput()
	prCancel()
	if err != nil {
		return deploymon.RollbackResult{}, fmt.Errorf("gh pr create: %w: %s", err, strings.TrimSpace(string(prOut)))
	}
	outLines := strings.Split(strings.TrimSpace(string(prOut)), "\n")
	prURL := strings.TrimSpace(outLines[len(outLines)-1])

	mergeCtx, mergeCancel := context.WithTimeout(ctx, fixerGitTimeout)
	mergeOut, mergeErr := exec.CommandContext(mergeCtx, ghPath, "pr", "merge", "--repo", ownerRepo, branchName, "--merge", "--delete-branch").CombinedOutput()
	mergeCancel()
	if mergeErr != nil {
		log.Printf("[rollback] auto-merge of revert PR %s failed, left open for manual merge: %v: %s", prURL, mergeErr, strings.TrimSpace(string(mergeOut)))
	}

	return deploymon.RollbackResult{RevertedCommit: revertedSHA, RevertPRURL: prURL}, nil
}
