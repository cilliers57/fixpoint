# Fixpoint extension-point research (verified against BaaRai/Fixpoint @ main, 2026-11-26)

Source: distillation subagent reading the full 7-area architecture-investigation workflow
output, with ~15 highest-stakes claims spot-checked directly against the cloned repo.

**Repo module path gotcha**: `go.mod` module is `github.com/cilliers57/fixpoint` even though the
GitHub org/repo is `BaaRai/Fixpoint` (historical rename) — new Go files import `Autumn-27/fixpoint`.

## 1. db

- Migration files: `db/migrations/NNNN_slug.sql`, regex `^([0-9]{4})_[a-z0-9_]+\.sql$`
  (`db/migrate.go:49`). Next version: **0015**. Never edit a shipped migration — checksums are
  re-verified on every boot and a mismatch fails closed (`db/db.go:6-12`). All new DDL goes in
  numbered migrations; `db/schema.sql` (96KB legacy baseline) is frozen.
- Template for "multiple related new tables in one file": `db/migrations/0011_traffic_tamper_hooks.sql`
  (parent table + updated_at trigger first, then child with `ON DELETE CASCADE` FK + its own
  index right after).
- Put all 6 new tables in one `0015_remediation_pipeline.sql`, in FK order:
  `tickets` (FK `finding_id -> findings(id) ON DELETE CASCADE`) -> `ticket_events` (append-only,
  FK `ticket_id`) -> `remediation_runs` (FK `ticket_id`, shaped exactly like `db/finding_retests.go`:
  CHECK-constrained `status`/`verdict`, partial unique index = at most one active run per ticket)
  -> `pr_tracking` (FK `remediation_run_id`) -> `deploy_runs` (FK `pr_tracking_id`) ->
  `monitoring_checks` (FK `deploy_run_id`) -> `rollback_events` (append-only, FK `deploy_run_id`).
- `coverage_ledger` (current + `_history` pair, upsert + insert-only) is the exact template for
  `tickets` + `ticket_events`.
- Go file style: plain functions on `*DB` (not a wrapper struct) for simple CRUD — match
  `db/task_outcome.go` / `db/task_credentials.go`. `database/sql` + pgx stdlib driver only
  (never pgx's native API). `$1,$2` placeholders, `ctx context.Context` first param,
  `const xCols = "id, ..."` + `scanX()` helper returning `(nil, nil)` on `sql.ErrNoRows`,
  `RETURNING id` on inserts, `ON CONFLICT` upserts, sentinel `var ErrXxx = errors.New(...)`.
  Each new file needs a `_test.go` sibling; update `db/migrate_test.go`'s `assertEmbeddedApplied`
  slice to add `{15, "0015_remediation_pipeline.sql"}`.
- New files: `db/tickets.go`, `db/remediation_runs.go`, `db/pr_tracking.go`, `db/deploy_runs.go`,
  `db/monitoring_checks.go`, `db/rollback_events.go` (+ `_test.go` each).
- CI runs raw `psql -f` per migration file AND `go test ./db/...` against real Postgres — no
  mock/sqlite fallback.

## 2. server+engine

- ALL routes registered in one place: `server/server.go:766`, `func (s *Server) Handler()`,
  `mux.HandleFunc("METHOD /api/path/{id}", s.handler)` (Go 1.22+ patterns), ~278 call sites.
  Chain: `securityHeaders -> limitRequestBody -> cors -> requireAuth -> handler`.
- Auth: `server/auth.go:336` `requireAuth` wraps the whole API mux. Exempts only
  `/api/auth/*`, `/api/health`, `/api/ready` (`auth.go:339`). Single hardcoded user/password,
  no multi-user roles — don't design a ticket "assignee" beyond "the operator."
- **New unauthenticated webhook endpoints** (Datadog/AWS/GitHub PR webhooks) need a new
  path-prefix exemption at `auth.go:339` (e.g. `|| strings.HasPrefix(p, "/api/webhooks/")`)
  plus hand-rolled shared-secret/signature verification inside the handler (reuse
  `subtle.ConstantTimeCompare`, same idiom as the setup-token check at `auth.go:470`) and an
  `http.MaxBytesReader` cap.
- SSE: `server/broadcast.go`'s `Broadcaster`, per-task-ID pub/sub. Normal emit:
  `(*Engine).emitActivity` at `server/engine.go:710` (INSERT then publish). Alternate: if a
  handler already persisted the row itself, call `s.engine.Broadcaster().Publish(t.ID, audit)`
  directly and skip `emitActivity` (precedent: `server/findings_groups.go:174` — **never call
  both for one event**). `db.Activity.Kind` is a free-form string — new kinds
  ("ticket_created", "deploy_started") need zero schema change.
  **Gotcha**: Broadcaster is strictly per-task-ID; a deploy event with no natural task needs
  either a synthetic task_id or a second global subscription map + new stream endpoint.
- Task lifecycle template: `resolvedTaskStatus` (`server.go:1260`) = DB terminal-status column
  wins, else derived from in-memory engine state (queued/paused/running) — copy this pattern
  for the orchestrator run's own status.
- Best template files: simple CRUD -> `server/task_categories.go` (copy its
  decode/writeXError sentinel-error style) for `server/tickets.go`. Status-workflow-with-activity
  -> `server/finding_workflow.go` + `server/findings_groups.go` for "trigger a remediation run."

## 3. agent+llm

- Agent SDK is a separate module "norma" (`github.com/Autumn-27/norma`). Four existing agent
  shapes: Planner (continuous, event-driven on TriggerEvent), Worker (claim ONE intent, run,
  write, stop — **closest template for a remediation-agent run**), MainAgent (human chat),
  ChatAgent (`agent/chat.go`, task-independent, Bash/Read/Write/Edit/Grep/Glob already wired,
  no pentest-graph — usable almost as-is for a bounded "here's the finding + repo, fix it" run).
- ToolSet pattern: `agent/tools.go:266` `NewToolSet`, chained `SetXxx` injectors,
  `readTool`/`writeTool` (lines 400/412) wrapping `actool.Build(actool.Spec{...})`. New write
  tool (e.g. `report_fix(...)`) follows `t.addFinding()` (`tools.go:1523`) exactly.
  `defaultTools(workDir)` (`agent/filetools.go:47`) already gives Read/Write/Edit/LS/Glob/Grep/
  Bash — enough to git clone/edit/commit with **zero new tool code**.
- **LLM client — exact call chain, verified** (all on `*server.Server`, so new code either
  lives in package `server` or gets one exported wrapper):
  ```
  id := s.effectiveProfileForAgent("remediation", pin)   // server.go:635
  prov, cfg, ok := s.providerForProfile(id)               // server.go:678 (cached, llmrec-wrapped)
  prov = s.poolForBinding(id, prov, cfg)                  // llmpool.go:337 (or poolForActive)
  // prov -> agentcore.Options.Provider directly
  ```
  Do NOT hand-roll Config->NewProvider->llmrec.Wrap->llmpool.New — that forks rate-limit/circuit
  -breaker state away from every other agent sharing the profile.
- Register "remediation" as a first-class agent key in `agent/toolcatalog.go`'s
  `builtinToolsByAgent()` for independent LLM-profile binding + admin-UI toggling.

## 4. cmd+config+startup

- `cmd/fixpoint/main.go: run()`: exec-shim/env-seal -> config resolve -> exec-privilege/isolation
  self-test -> **`server.NewManager` (DB connect + migrations run here)** -> **`server.New`
  (nearly every background worker starts here, inside `if m.pg != nil`)** -> HTTP listener
  starts LAST, after workers are already running -> blocks on ctx.Done -> graceful shutdown
  (`srv.Wait(drainCtx)`, 15s, drains `engine.Wait` + `archiveWG.Wait`).
- Config precedence: env > config.json > defaults, resolved once at startup
  (`config.Path()`/`PostgresDSN()`/`SkillDir()`/`KeyDir()`). **Runtime-tunable settings** (worker
  count, noise profile, active LLM provider, etc.) live in the Postgres `settings` key-value
  table instead, editable live via API, and DB-persisted values win over env on every later
  boot — use this table for deploymon/orchestrator's own tunables, not a new config file.
- Three patterns for a new background service, all wired inside `server.New`:
  - **Pattern A** (fire-and-forget): `go s.myNewThing(s.ctx)`, no drain tracking.
  - **Pattern B** (ticker poller): matches `Scheduler`/`Notifier` — best fit for a
    deploy-monitor poller (new `server/deploy_monitor.go`).
  - **Pattern C** (WaitGroup-tracked, crash-recoverable, wake-channel): matches the task-archive
    worker (`server/task_archives.go`) — best fit for `orchestrator/`'s dispatcher, since it
    must survive a redeploy without dropping queued work. Add `s.remediationWG.Wait()` into
    `Server.Wait` (`server.go:373-393`) so shutdown drains it like `archiveWG`.

## 5. web-frontend

- Next.js **App Router** (`web/src/app`), Next 16 / React 19 / TS / Tailwind v4. Every page is
  `"use client"`; the whole app also builds as a **static export** — no server components, no
  dynamic `[id]` segments. Detail pages use `?id=` query strings, not `[id]` folders.
  New pages must be added to `src/navigation/sidebar/sidebar-items.ts` or they're unreachable.
- Best templates: record-list pages (Tickets board, PR tracker) -> copy
  `src/app/(main)/function/findings/page.tsx` + `_components/findings-table.tsx` (avoid
  `function/tasks/page.tsx`, 3593 lines, too much baked in). Live/streaming view (Deploy
  Monitor) -> `src/app/(main)/system/logs/page.tsx` (simplest) or `function/traffic/page.tsx`
  (fuller SSE example). Master lifecycle dashboard -> copy
  `src/app/(main)/dashboard/page.tsx` directly (stat cards + recharts + independent polling).
- API client: one module `web/src/lib/api.ts`, `http<T>()` at line 144 (prefixes `/api`,
  bearer token from localStorage, typed `ApiError`), flat `export const api = {...}` object at
  line 274, types in `src/lib/types.ts` mirror Go JSON **snake_case verbatim** — keep new
  ticket/remediation/deploy TS types snake_case too. Streaming endpoints mirror `sseUrl()`, not
  generic `http()`. **Mock mode** (`NEXT_PUBLIC_MOCK=1`) needs matching cases in
  `src/lib/mock/handler.ts` + fixtures in `src/lib/mock/data.ts` or those pages break in the
  demo build.
- Design system: shadcn/ui (style `radix-nova`) + radix-ui + lucide icons + Tailwind v4;
  recharts for stats, `@xyflow/react`/`@antv/g6` for graphs, `@dnd-kit/core` for drag-drop,
  zustand for state, sonner for toasts, Biome for lint/format (not ESLint/Prettier). Reuse
  `src/components/status-badge.tsx` + `src/lib/status.ts` for any new status chip, and
  `src/components/table-pagination.tsx` for paginated tables.

## 6. report+notify+evidence

- **The report generator already produces exactly "how it failed + how to fix it"** — a
  report-writer sub-agent auto-runs on every `report_finding` call, writing mandatory sections
  including Root cause analysis + Remediation (`agent/promptcatalog.go`). BUT this is
  prompt-enforced only, not code-enforced: if that sub-agent is skipped/fails, `findings.report`
  stays empty with no flag distinguishing "not written" from "nothing to write," and it's
  triggered only by Fixpoint's own `report_finding` tool call — **not a standalone function**.
  **Direct implication**: codereview findings need either the same trigger wired in, or an
  equivalent completeness check (verify a Remediation section exists, re-run if missing/stale) —
  recommended as part of the orchestrator's retest step.
- Notifications: 6 channel adapters in `notify/channel.go` (DingTalk/Feishu/WeCom/generic
  **Webhook** — covers Slack/Discord/any receiver, fastest integration path
  /Telegram/Email). Only two event kinds exist today (`notify/notify.go:33-34`):
  `finding_created`, `finding_status_changed` — **no ticket/PR/deploy kind exists yet**.
  Mechanism: the same tx that persists a finding inserts a `notification_events` row;
  `server.Notifier` (ticker poller, already running) polls, filters, sends, retries — reusable
  as-is once new rows exist. To add ticket/PR/deploy notifications: new event-kind constants +
  extended Snapshot/Item shape + render branches per channel + a new producer inserting
  `notification_events` rows (mirror `db.RecordFindingTx`) — `server.Notifier` itself needs no
  changes.
- Evidence: `evidence/store.go`, content-addressed blob store (`<dir>/blobs/<2-hex>/<sha256>.bin`),
  joined via `db.FindingTrafficBinding{FindingID, SnapshotID, Role, Position}` with a
  `Version`/`ReportVersion` pair used for staleness detection. For binding proof to a
  ticket/codereview finding, follow this exact ref -> content-addressed-snapshot -> join-table
  shape rather than inventing a new one, and give `tickets` its own version/report_version pair
  for the same staleness property.

## Cross-cutting synthesis

- **`ticketing/`**: DB = `tickets`/`ticket_events` (coverage_ledger pattern) +
  `remediation_runs`/`pr_tracking`/`deploy_runs`/`monitoring_checks`/`rollback_events` chain, one
  migration file. HTTP on `task_categories.go`'s model. Evidence binding reuses the
  TrafficRef/Snapshot/Binding shape.
- **`codereview/`**: PR webhook is new unauthenticated surface (exempt + hand-rolled signature
  check). "Fix" step is a Worker-shaped agent run using the exact LLM chain above +
  `defaultTools` (zero new tool code) + a `report_fix` write tool modeled on `addFinding()`.
  "Retest" step is the natural place to also re-verify report completeness (the gap in §6).
- **`deploymon/`**: genuinely no precedent anywhere in the codebase. Inbound webhooks =
  exempted-route pattern; polling (if used) = Pattern B service. Needs the Broadcaster
  task-scoping workaround, and a new notify event kind + producer for alerts.
- **`orchestrator/`**: the scan->ticket->fix->PR->merge->deploy->monitor->retest->repeat loop's
  dispatcher is Pattern C (WaitGroup-tracked, crash-recoverable, wired into `Server.Wait` so a
  redeploy never silently drops queued work) — the single most load-bearing new-service
  decision. Step-status model mirrors `resolvedTaskStatus`. LLM calls go through the exact
  `effectiveProfileForAgent` chain, registered as their own agent key for independent cost
  tracking.
