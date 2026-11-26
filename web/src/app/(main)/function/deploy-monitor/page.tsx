"use client";

import * as React from "react";

import { ChevronRightIcon } from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Card, CardContent } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { Deployment, HealthCheck, RollbackEvent } from "@/lib/types";
import { cn } from "@/lib/utils";

interface ListState {
  items: Deployment[];
  loaded: boolean;
  loading: boolean;
}

const EMPTY_LIST_STATE: ListState = { items: [], loaded: false, loading: false };
const COLUMN_COUNT = 6;

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString(intlLocale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

// Deploy monitoring + auto-rollback (Phase 3 of docs/saas-plan/ARCHITECTURE.md):
// the safety net behind auto-merging a remediation fix. Read-only by design
// -- deployments transition on their own via server/deploymon.go's poller,
// not by anything an operator clicks here, so this page is simpler than
// tickets/page.tsx (no inline editing, no filters yet, same polling idiom).
export default function DeployMonitorPage() {
  const [list, setList] = React.useState<ListState>(EMPTY_LIST_STATE);
  const [expandedId, setExpandedId] = React.useState<string | null>(null);
  const [healthChecks, setHealthChecks] = React.useState<Record<string, HealthCheck[]>>({});
  const [rollbackEvents, setRollbackEvents] = React.useState<Record<string, RollbackEvent[]>>({});
  const [detailLoading, setDetailLoading] = React.useState<Record<string, boolean>>({});

  const listRef = React.useRef(list);
  listRef.current = list;
  const detailRef = React.useRef(healthChecks);
  detailRef.current = healthChecks;

  const loadDeployments = React.useCallback(async () => {
    setList((cur) => ({ ...cur, loading: true }));
    try {
      const items = await api.deployments();
      setList({ items, loaded: true, loading: false });
    } catch {
      setList((cur) => ({ ...cur, loading: false }));
    }
  }, []);

  React.useEffect(() => {
    const refresh = () => {
      if (!listRef.current.loading) void loadDeployments();
    };
    refresh();
    return setVisibleInterval(refresh, 5000);
  }, [loadDeployments]);

  const loadDetail = React.useCallback(async (dep: Deployment) => {
    setDetailLoading((cur) => ({ ...cur, [dep.id]: true }));
    try {
      const result = await api.deployment(dep.id);
      setHealthChecks((cur) => ({ ...cur, [dep.id]: result.health_checks }));
      setRollbackEvents((cur) => ({ ...cur, [dep.id]: result.rollback_events }));
    } finally {
      setDetailLoading((cur) => ({ ...cur, [dep.id]: false }));
    }
  }, []);

  const toggleRow = React.useCallback(
    (dep: Deployment) => {
      setExpandedId((cur) => {
        const next = cur === dep.id ? null : dep.id;
        if (next && !detailRef.current[dep.id]) void loadDetail(dep);
        return next;
      });
    },
    [loadDetail],
  );

  return (
    <div className="flex flex-col gap-4 p-4 md:p-6">
      <div>
        <h1 className="font-semibold text-2xl tracking-tight">{t("Deploy Monitor")}</h1>
        <p className="text-muted-foreground text-sm">
          {t("Every watched rollout, its health signal, and any automatic rollback.")}
        </p>
      </div>
      <Card className="gap-0 py-0">
        <CardContent className="px-0">
          {list.loading && !list.loaded ? (
            <div className="flex min-h-36 items-center justify-center">
              <Spinner />
            </div>
          ) : (
            <Table className="min-w-[56rem] table-fixed">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8" />
                  <TableHead className="w-28">{t("Environment")}</TableHead>
                  <TableHead className="w-40">{t("Branch")}</TableHead>
                  <TableHead>{t("Commit")}</TableHead>
                  <TableHead className="w-32">{t("Status")}</TableHead>
                  <TableHead className="w-36">{t("Monitoring until")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.items.map((dep) => {
                  const open = expandedId === dep.id;
                  const checks = healthChecks[dep.id] ?? [];
                  const rollbacks = rollbackEvents[dep.id] ?? [];
                  return (
                    <React.Fragment key={dep.id}>
                      <TableRow
                        className="cursor-pointer"
                        role="button"
                        tabIndex={0}
                        aria-expanded={open}
                        onClick={() => toggleRow(dep)}
                      >
                        <TableCell>
                          <ChevronRightIcon
                            className={cn("text-muted-foreground size-4 transition-transform", open && "rotate-90")}
                          />
                        </TableCell>
                        <TableCell>{dep.environment}</TableCell>
                        <TableCell className="truncate">{dep.branch}</TableCell>
                        <TableCell className="truncate font-mono text-xs">{dep.commit_sha}</TableCell>
                        <TableCell>
                          <StatusBadge domain="deployment" value={dep.status} dot />
                        </TableCell>
                        <TableCell className="text-muted-foreground text-xs">{fmtTime(dep.monitor_until)}</TableCell>
                      </TableRow>
                      {open && (
                        <TableRow>
                          <TableCell colSpan={COLUMN_COUNT} className="space-y-3 bg-muted/30 p-4">
                            <div>
                              <div className="mb-1 font-medium text-muted-foreground text-xs">{t("Health checks")}</div>
                              {detailLoading[dep.id] ? (
                                <Spinner />
                              ) : (
                                <ul className="space-y-1 text-sm">
                                  {checks.map((c) => (
                                    <li key={c.id} className="text-muted-foreground">
                                      <StatusBadge domain="healthOutcome" value={c.outcome} dot />{" "}
                                      <span className="text-foreground font-medium">{c.metric}</span>
                                      {t(" via {provider}", { provider: c.provider })}
                                      {c.detail ? `: ${c.detail}` : ""}{" "}
                                      <span className="text-xs">· {fmtTime(c.checked_at)}</span>
                                    </li>
                                  ))}
                                  {checks.length === 0 && (
                                    <li className="text-muted-foreground">{t("No health checks yet.")}</li>
                                  )}
                                </ul>
                              )}
                            </div>
                            {rollbacks.length > 0 && (
                              <div>
                                <div className="mb-1 font-medium text-muted-foreground text-xs">
                                  {t("Rollback events")}
                                </div>
                                <ul className="space-y-1 text-sm">
                                  {rollbacks.map((r) => (
                                    <li key={r.id}>
                                      <span className={r.outcome === "succeeded" ? "" : "text-destructive"}>
                                        {r.outcome}
                                      </span>
                                      {": "}
                                      {r.reason}
                                      {r.revert_pr_url && (
                                        <a
                                          href={r.revert_pr_url}
                                          target="_blank"
                                          rel="noreferrer"
                                          className="text-primary ml-2 underline underline-offset-2"
                                        >
                                          {t("revert PR")}
                                        </a>
                                      )}
                                    </li>
                                  ))}
                                </ul>
                              </div>
                            )}
                          </TableCell>
                        </TableRow>
                      )}
                    </React.Fragment>
                  );
                })}
                {list.items.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={COLUMN_COUNT} className="py-12 text-center text-muted-foreground text-sm">
                      {t("No deployments recorded yet.")}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
