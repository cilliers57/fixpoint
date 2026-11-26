# ARTEX SaaS — Architecture & Delivery Plan (draft v1)

Status: draft, pending fork. Written 2026-11-26. Will move to `docs/SAAS_PLAN.md` in the
forked repo once cloned.

## 0. What ARTEX already is

ARTEX (github.com/BaaRai/ARTEX, 21k★, AGPL-3.0, community continuation of Autumn-27/ARTEX)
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
  API surface, and a 6-phase delivery plan, with an explicit reuse map back into ARTEX's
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

## 7. Safety/governance (mirrors ARTEX's own stated philosophy in `RSI.md` / `guard/`:
autonomy with brakes, owner-gated adoption, one-step rollback, full audit)

- A target/repo must be explicitly added to an allow-list (reusing `guard/`'s target gate)
  before anything scans it — no implicit scope expansion.
- Auto-merge is an explicit, off-by-default **policy** per repo, not a default behavior.
- Repository code never executes outside ARTEX's existing sandbox/proxy boundary.
- Every ticket/fix/PR/deploy/rollback transition is written to an append-only audit table.
- Auto-rollback is the "safe direction" (reverting to the last known-good state), so it can
  run automatically; the deploy it rolls back from was already gated by policy/approval.

## 8. Phased delivery

0. **Fork + toolchain.** Fork BaaRai/ARTEX, get it building/running locally. *(in progress)*
1. **Ticketing over existing data.** Unify current `findings` into `tickets` + dashboard —
   fastest path to something real on screen, zero new agents yet.
2. **Code-review ingest + publish** (blueprint Phase 0–1). Webhook, eligibility, diff parse,
   check run, deterministic+taint rules, inline annotations. No LLM yet.
3. **LLM reviewer + validator** (blueprint Phase 2).
4. **Remediation + retest** (blueprint Phase 4). Fix agent, PR, regression test, retest verdict.
5. **Deploy monitor + rollback** (net new — no blueprint to lean on, designed from scratch).
6. **Orchestrator loop + "0 vulnerabilities" run semantics + full lifecycle dashboard.**

## 9. Open decisions (need the user)

- **GitHub access for the fork.** Not logged in in the browser pane yet.
- **Git/GitHub write-action autonomy** for the remediation agent (push / PR / merge) — asked
  directly; installing+authenticating `gh` CLI for autonomous use was blocked by the session's
  oversight classifier, so this needs an explicit choice.
- **LLM provider** for ARTEX + the new agents — defaulting to Anthropic unless told otherwise.
- **Real scan target(s)** (which repos/domains are authorized) — not needed until phase 1-2.
