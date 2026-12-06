package agent

import (
	"context"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/cilliers57/fixpoint/db"
)

// RunFixer runs a single, one-shot, non-interactive agent turn confined to
// workDir (a git checkout the caller has already prepared on a fix branch).
//
// Deliberately NOT ChatAgent: that's built for the resumable, multi-turn chat
// UI (per-session transcript, DB-driven agent-key prompts, skill/MCP
// augmentation) — none of which a one-shot remediation run needs. This is a
// minimal, purpose-built construction instead.
//
// Deliberately NO Bash tool, unlike defaultTools' usual bundle: a remediation
// agent's job is to read and edit files, not run shell commands. The caller
// (server/fixer.go) does every git/gh step itself with its own fixed
// argument lists, so an LLM mistake can never run an unintended destructive
// command — see docs/saas-plan/ARCHITECTURE.md §7 on keeping deterministic
// git/GitHub mechanics out of the model's hands.
//
// Returns the agent's final text — expected to be a short human-readable
// summary of what it changed and why, which becomes the PR description — and
// any execution error. A nil error with no file changes on disk (the
// caller's job to check via git status) means the agent declined to make a
// speculative fix; that is a valid, non-error outcome worth surfacing as-is.
func RunFixer(
	ctx context.Context,
	prov llm.Provider,
	workDir, systemPrompt, userMessage string,
	maxTurns int,
	maxDuration time.Duration,
	emit func(db.Activity),
) (string, error) {
	tools := make([]actool.CoreTool, 0, 6)
	for _, t := range defaultTools(workDir) {
		if t.Name() == "Bash" {
			continue
		}
		tools = append(tools, t)
	}
	if emit == nil {
		emit = func(db.Activity) {}
	}
	opts := agentcore.Options{
		Provider:                prov,
		SystemPrompt:            []string{systemPrompt}, // "in segments" per agentcore.Options; one segment is fine
		Tools:                   tools,
		PermissionMode:          permission.ModeBypass,
		WorkingDir:              workDir,
		MaxTurns:                maxTurns,
		MaxDuration:             maxDuration,
		Compaction:              compactionConfig(0),
		Todos:                   actool.NewTodoStore(),
		Settlement:              wrapupSettlement("remediation", nil),
		UntrustedOutputBoundary: untrustedBoundaryEnabled(),
	}
	text, _, err := captureRun(ctx, opts, userMessage, emit)
	return text, err
}
