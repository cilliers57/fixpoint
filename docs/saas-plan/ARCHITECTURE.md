# Fixpoint SaaS — Architecture & Delivery Plan (draft v1)

Status: written 2026-11-26, before the fork existed. See §8 for what has actually shipped
since — this file is the original plan, kept as-written rather than rewritten in place, so §8
is the place to check for current status, not this line.

## 0. What Fixpoint already is

Fixpoint (github.com/BaaRai/Fixpoint, 21k★, AGPL-3.0, community continuation of Autumn-27/Fixpoint)
is a self-hosted, LLM-driven autonomous pentest platform: Go backend + embedded Next.js UI +
PostgreSQL. It already has, natively:

- A dual-graph engine (asset graph = what exists; exploration graph = what was tried) with
  planner/worker agents that explore until a goal is proven.
- Findings bound to captured HTTP evidence, a POE/verification model, and a **retest loop**
  (`finding_retests`) that re-runs a finding and marks it `Still reproducible / Fixed / Cannot
  confirm`.
- Coverage ledger + coverage graph (tested vs untested assets) — this already is most of
  "show all endpoints when they get tested."
- Scope/target gates, human-in-the-loop approvals, token/turn budgets, a noise governor —
  i.e. it already treats "only attack what you're authorized to attack" as a first-class
  concern, which matches our own authorization requirement.
- `llmpool`: multi-provider LLM profiles with failover/rotation, used by every agent role.
- `guard/`: tool-call approval + argv-prefix rules + target gate — the execution boundary.
- A documented, **not-yet-built** blueprint for exactly the PR-review/remediation piece we
  need: `docs/ai-pr-review-technology.md` (dated 2026-10-22). This reverse-engineers a
  competitor's AI-PR-review product and proposes a concrete `codereview/` package, DB schema,
  API surface, and a 6-phase delivery plan, with an explicit reuse map back into Fixpoint's
  existing findings/retest/llmpool/notify/guard code. We should follow this blueprint closely
  rather than re-design the remediation pipeline from scratch — it's well-matched to the
  existing codebase and already reviewed by the people who know it.

## 1. What we're adding

| # | Subsystem | New? | Core job |
|---|---|---|---|
| 1 | `codereview/` (repo + PR scanning, remediation, retest) | Mostly blueprinted already | Scan git repos / PRs for code-level vulnerabilities, validate, fix, PR, retest |
| 2 | Ticketing | New (thin layer) | One auditable ticket per vulnerability, regardless of source (network pentest finding or code finding), with full status history |
| 3 | `deploymon/` (deploy monitoring + rollback) | New | Watch a deploy via Datadog/AWS, auto-rollback on regression, re-open the ticket |
| 4 | Orchestrator (the "run" loop) | New | scan → ticket → fix → PR → merge → deploy → monitor → retest → repeat until a fresh scan = 0 open findings |
| 5 | Dashboard pages | New (reuses existing design system) | Tickets board, PR/remediation tracker, deploy monitor, lifecycle/traceability view, run history |

## 2. Reuse map (don't rebuild what exists)

| Need | Reuse |
|---|---|
| Vulnerability record, status lifecycle | `db/findings.go` + `findings` table (network); new `cr_findings` (code) — same status vocabulary |
| "Still vulnerable after fix?" | `db/finding_retests.go`, `agent/retester.go` pattern |
| Agent-driven status updates | `server/finding_workflow.go` |
| LLM calls, failover, cost accounting | `llmpool`, `agent` provider plumbing |
| Tool-call approval / scope enforcement | `guard/` (argv rules, target gate) |
| Alerts on new ticket/PR/deploy events | `notify/` (existing channels) |
| Evidence (request/response proof) | `traffic/`, `intercept/`, `evidence/` |
| Dashboard look/components | `web/` existing design system (Tailwind + radix-ui + recharts + @xyflow/react for graphs) |
| SSE live activity | existing `broadcast.go` stream — add new event types, don't build a second stream |

## 3. New DB schema (migrations, numbered from `0015_...sql`, following the existing
idempotent `IF NOT EXISTS` convention in `db/schema.sql`)

From the blueprint (code-review side):
- `cr_repositories` — provider, installation/auth, owner/name, default branch, index state
- `cr_pull_requests` — repo, number, head/base SHA, author, draft/fork flags, check state
- `cr_scans` — PR or full-repo scan, status, step, model/cost counters
- `cr_findings` — file/line, taint path, CWE/OWASP, severity, state, verification, dedup
- `cr_fix_runs` — diff, test command/output, reproduced flags, PR url, cost
- `cr_feedback` — triage commands (`!fp`, `!valid`, `!accepted_risk`, `!fixed`)

Net new (deploy + ticketing + orchestration):
- `tickets` — one row per vulnerability regardless of source; `source_type` (`pentest_finding`
  | `code_finding`), `source_id`, severity, status, assignee (agent/human), full audit JSON
- `ticket_events` — append-only audit trail (status change, actor, reason, timestamp) —
  this is the "detailed enough to be audited" requirement
- `dm_deployments` — what was deployed, from which merged PR/commit, to which environment
- `dm_health_checks` — polled/pushed samples from Datadog/AWS during the post-deploy window
- `dm_rollback_events` — trigger reason, what was rolled back to, outcome
- `orchestrator_runs` — one row per full scan→fix→deploy→verify cycle; `open_finding_count`
  at start and end; a run with `open_finding_count = 0` at completion is a clean run

## 4. New Go packages (sibling to existing top-level packages, same flat style as `server/`)

```
codereview/   webhook.go, model.go, diff.go, config.go, index.go, rules.go, analyze.go,
              review.go, validate.go, dynamic.go, dedup.go, publish.go, fix.go, retest.go
              (file layout per docs/ai-pr-review-technology.md §7.2)
ticketing/    ticket.go (unify findings + cr_findings), events.go (audit trail), api.go
deploymon/    provider.go (MonitoringProvider interface), datadog.go, aws.go, mock.go,
              rollback.go, api.go
orchestrator/ run.go (the scan→ticket→fix→PR→merge→deploy→monitor→retest loop), api.go
```

Each package exposes interfaces, not globals, matching the blueprint's own design principle —
and `deploymon`'s `MonitoringProvider` interface means a `mock.go` provider can stand in
before we ever touch real Datadog/AWS credentials.

## 5. New API surface (Go 1.22+ `mux.HandleFunc("METHOD /path/{id}", ...)`, matching house
style)

```
POST   /api/webhooks/github                           verify signature, enqueue scan
POST   /api/codereview/repositories                    register a repo to scan (scope-gated)
POST   /api/codereview/pull-requests/{id}/review       force a review
GET    /api/codereview/findings                        filters: repo, severity, state
PATCH  /api/codereview/findings/{id}                    triage
POST   /api/codereview/findings/{id}/fix                start remediation
POST   /api/codereview/findings/{id}/retest             after a fix

GET    /api/tickets                                     unified queue (pentest + code)
PATCH  /api/tickets/{id}                                 status/assignee/notes
GET    /api/tickets/{id}/events                          audit trail

POST   /api/deploy/{run_id}/start-monitor               begin a post-deploy health window
GET    /api/deploy/{run_id}/health                       live health-check feed
POST   /api/deploy/{run_id}/rollback                     manual or auto-triggered rollback

GET    /api/runs                                         orchestrator run history
POST   /api/runs/start                                   kick off a new scan→fix→verify cycle
GET    /api/runs/{id}                                    full traceability for one run
```

## 6. New dashboard pages (Next.js, same routing/component conventions as the existing
Tasks/Findings/Assets/Coverage pages — exact file to copy confirmed by the architecture
investigation currently running)

- **Tickets board** — unified queue, filter by source/severity/status
- **Remediation tracker** — one row per fix-run: ticket → branch → PR → CI → merge → retest verdict
- **Deploy monitor** — live health signal per deployment, rollback history
- **Lifecycle / traceability view** — finding → ticket → PR → deploy → verified-fixed, one
  timeline per vulnerability (the audit trail made visual)
- **Run history** — each full cycle, open-finding count over time, "0 vulnerabilities" runs
  highlighted

## 7. Safety/governance (mirrors Fixpoint's own stated philosophy in `RSI.md` / `guard/`:
autonomy with brakes, owner-gated adoption, one-step rollback, full audit)

- A target/repo must be explicitly added to an allow-list (reusing `guard/`'s target gate)
  before anything scans it — no implicit scope expansion.
- Auto-merge is an explicit, off-by-default **policy** per repo, not a default behavior.
- Repository code never executes outside Fixpoint's existing sandbox/proxy boundary.
- Every ticket/fix/PR/deploy/rollback transition is written to an append-only audit table.
- Auto-rollback is the "safe direction" (reverting to the last known-good state), so it can
  run automatically; the deploy it rolls back from was already gated by policy/approval.

## 8. Phased delivery — status as of 2026-11-26 (same day, extended session)

0. **Fork + toolchain.** ✅ Done. Forked to a private repo (`cilliers57/fixpoint`), gh CLI
   authenticated, Go/Node/Postgres installed locally (none were present at session start).
1. **Ticketing over existing data.** ✅ Done and live-verified. `tickets`/`ticket_events`
   (migration `0015`), `db/tickets.go`, a background sync poller (`server/ticket_sync.go`)
   that turns every finding into a ticket automatically, `/api/tickets` routes, and a full
   dashboard page (filter/expand/status-change/audit-trail) — driven live against a real
   running backend+Postgres+browser session, not just unit-tested.
2–3. **Code-review ingest/publish + LLM reviewer/validator** (blueprint Phases 0–2). Not
   started. This is "scan arbitrary incoming PRs for new code vulnerabilities" — a materially
   different, larger piece than remediation (below), and still blocked on an LLM key even to
   begin meaningfully.
4. **Remediation + retest.** ✅ Built, NOT yet live-tested with a real LLM (no API key
   provided; the user explicitly deferred the live demo). `remediation_runs`/`pr_tracking`
   (migration `0016`), `agent/fixer.go` (a minimal one-shot agent, file-edit tools only — no
   Bash, so the model can misjudge a fix but can never run an unintended git command),
   `server/fixer.go` (clone → branch → run the agent → commit → push → `gh pr create`, all
   git/gh steps run by fixed Go code, never by the model), `POST /api/tickets/{id}/remediate`,
   and a hermetic test (`server/remediation_test.go`) that verifies the full handler → DB row →
   background-job wiring against a repo that is syntactically valid but doesn't exist, so the
   clone fails fast and nothing real is touched. Verified up to exactly the boundary that needs
   a real target repo and a real LLM key; not beyond it.
5. **Deploy monitor + rollback.** ✅ Done and live-verified end to end, including a real merged
   GitHub PR. `dm_deployments`/`dm_health_checks`/`dm_rollback_events` (migrations `0017`–`0018`),
   a pluggable `deploymon.MonitoringProvider` (ships with `MockProvider`; Datadog/AWS CloudWatch
   are future implementations of the same interface) and `deploymon.RollbackExecutor`
   (`server.GitRevertExecutor`: revert the commit, push, open a PR, auto-merge it — a revert is
   safe to auto-merge in a way a forward fix isn't, since it returns to a state that was already
   running). A poller (`server/deploymon.go`) ties them together and reopens the ticket behind
   a rolled-back deploy. Live-tested against the real `cilliers57/fixpoint` repo: seeded a
   plain (non-merge) commit simulating a squash-merged fix, ran the exact revert/push/PR/merge
   sequence this code performs, confirmed the PR merged and the bad change was gone. Caught and
   fixed two real bugs this way (wrong branch checked out before reverting; a failed revert
   attempt blocking the fallback attempt) that code review alone had not caught. Also has its
   own dashboard page (`/function/deploy-monitor`), live-verified with seeded data.
6. **Orchestrator loop + "0 vulnerabilities" run semantics.** Not started. This is the
   outermost "repeat until a scan finds nothing" loop — it needs Fixpoint's own planner/worker
   scanning engine to actually run (also LLM-driven), so it's blocked on the same key as
   phases 2–4's live testing, plus its own bookkeeping work on top.

**Net effect of the LLM-key gap:** every phase whose *mechanics* don't need an LLM (ticketing,
the git/gh plumbing in remediation, deploy monitoring, rollback) is built and verified for
real, including against a real GitHub repository. Every phase whose *purpose* is calling an
LLM (code-review scanning, the fixer agent's actual code edits, re-scanning for the
orchestrator loop) is either stubbed at a clean, tested boundary (remediation) or not started
(code-review scanning, the orchestrator).

## 9. Open decisions

- ~~**GitHub access for the fork.**~~ Resolved: forked, private, gh CLI authenticated.
- ~~**Git/GitHub write-action autonomy.**~~ Resolved by the user: full autonomy including
  auto-merge for the remediation agent's own fix PRs — not yet wired in, since the
  recommendation was to have the deploy-monitor/rollback safety net in place first (done now,
  §8.5), and because actually exercising it needs the LLM key below regardless.
- **LLM provider + API key.** Still needed for anything in §8 phases 2, 4 (the agent's actual
  code edits), or 6 to run for real. Defaulting to Anthropic unless told otherwise; the user
  was asked once and deferred ("skip the live demo").
- **Real scan target(s)** (which repos/domains are authorized for the user's own platform) —
  not needed until the orchestrator phase; the demo/vulnerable-seed branch on the fork itself
  has stood in as a safe, isolated test target so far.
