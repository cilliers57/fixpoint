"use client";

import * as React from "react";

import { ChevronRightIcon } from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { intlLocale, t } from "@/i18n";
import { statusMeta } from "@/lib/status";
import type { RemediationRun, Ticket, TicketEvent, TicketSeverity, TicketStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

export const TICKET_SEVERITIES: TicketSeverity[] = ["critical", "high", "medium", "low", "info"];

export const TICKET_STATUSES: TicketStatus[] = [
  "open",
  "in_progress",
  "in_review",
  "resolved",
  "wont_fix",
  "duplicate",
];

export function fmtTicketTime(ts: string) {
  return new Date(ts).toLocaleString(intlLocale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

// One extra column beyond the header count below would be wrong on either
// end: colSpan on the empty/expanded rows must track TableHead count exactly.
const COLUMN_COUNT = 6;

// "pkg_fixed_version" -> "Pkg Fixed Version" — these keys are scanner-defined
// data, not static UI copy (each of the 6 scanners that populate ticket
// metadata has its own key set), so there's no i18n dictionary entry to look
// up; humanizing the raw key is the whole treatment they get.
function humanizeKey(key: string): string {
  return key.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

function humanizeMetaValue(value: unknown): string {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value.map(humanizeMetaValue).join(", ");
  return JSON.stringify(value);
}

function eventLine(ev: TicketEvent): string {
  switch (ev.event_type) {
    case "status_change":
      return t("changed status {from} → {to}", { from: ev.from_status ?? "", to: ev.to_status ?? "" });
    case "assignment":
      return t("reassigned: {detail}", { detail: ev.detail ?? "" });
    default:
      return ev.detail ?? ev.event_type;
  }
}

interface TicketsTableProps {
  items: Ticket[];
  expandedId: string | null;
  onToggleRow: (ticket: Ticket) => void;
  events: Record<string, TicketEvent[]>;
  eventsLoading: Record<string, boolean>;
  remediationRuns: Record<string, RemediationRun[]>;
  onStatusChange: (ticket: Ticket, next: TicketStatus) => void;
  onAssigneeChange: (ticket: Ticket, next: string) => void;
  onRemediate: (ticket: Ticket, repoUrl: string, baseBranch: string) => void;
}

// A ticket with no remediation run yet gets this instead of a run list: the
// operator supplies the one thing FIXPOINT can't infer on its own (which repo
// the finding's code lives in — see server/remediation.go's comment on why
// that isn't auto-detected yet).
function RemediateForm({ onSubmit }: { onSubmit: (repoUrl: string, baseBranch: string) => void }) {
  const [repoUrl, setRepoUrl] = React.useState("");
  const [baseBranch, setBaseBranch] = React.useState("main");
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Input
        value={repoUrl}
        onChange={(e) => setRepoUrl(e.target.value)}
        placeholder={t("github.com/owner/repo")}
        className="h-7 w-64"
      />
      <Input
        value={baseBranch}
        onChange={(e) => setBaseBranch(e.target.value)}
        placeholder="main"
        className="h-7 w-28"
      />
      <Button
        size="sm"
        className="h-7"
        disabled={!repoUrl.trim()}
        onClick={() => onSubmit(repoUrl.trim(), baseBranch.trim() || "main")}
      >
        {t("Remediate")}
      </Button>
    </div>
  );
}

function remediationRunLine(run: RemediationRun): React.ReactNode {
  return (
    <>
      <StatusBadge domain="remediationRun" value={run.status} dot />{" "}
      <span className="text-muted-foreground">{run.branch_name ?? run.base_branch}</span>
      {run.pr && (
        <a
          href={run.pr.pr_url}
          target="_blank"
          rel="noreferrer"
          className="text-primary ml-2 underline underline-offset-2"
        >
          {t("PR")} #{run.pr.pr_number} ({run.pr.status})
        </a>
      )}
      {run.error && <span className="text-destructive ml-2">{run.error}</span>}
    </>
  );
}

// Reuses the findings-table.tsx pattern: a clickable row that expands into a
// detail panel, an inline Select-in-cell for status whose trigger renders a
// StatusBadge, and `e.stopPropagation()` on every interactive cell so the
// control doesn't also toggle the row. See docs/saas-plan/EXTENSION_POINTS.md
// §5 for why this file mirrors that one instead of inventing a new layout.
export function TicketsTable({
  items,
  expandedId,
  onToggleRow,
  events,
  eventsLoading,
  remediationRuns,
  onStatusChange,
  onAssigneeChange,
  onRemediate,
}: TicketsTableProps) {
  return (
    <Table className="min-w-[56rem] table-fixed">
      <TableHeader>
        <TableRow>
          <TableHead className="w-8" />
          <TableHead className="w-20">{t("Severity")}</TableHead>
          <TableHead>{t("Title")}</TableHead>
          <TableHead className="w-36">{t("Status")}</TableHead>
          <TableHead className="w-40">{t("Assignee")}</TableHead>
          <TableHead className="w-28">{t("Updated")}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {items.map((ticket) => {
          const open = expandedId === ticket.id;
          const ticketEvents = events[ticket.id] ?? [];
          return (
            <React.Fragment key={ticket.id}>
              <TableRow
                className="cursor-pointer"
                role="button"
                tabIndex={0}
                aria-expanded={open}
                onClick={() => onToggleRow(ticket)}
              >
                <TableCell>
                  <ChevronRightIcon
                    className={cn("text-muted-foreground size-4 transition-transform", open && "rotate-90")}
                  />
                </TableCell>
                <TableCell>
                  <StatusBadge domain="ticketSeverity" value={ticket.severity} dot />
                </TableCell>
                <TableCell className="truncate font-medium">{ticket.title}</TableCell>
                <TableCell onClick={(e) => e.stopPropagation()}>
                  <Select value={ticket.status} onValueChange={(v) => onStatusChange(ticket, v as TicketStatus)}>
                    <SelectTrigger size="sm" className="h-7 w-full border-none px-1 shadow-none focus-visible:ring-0">
                      <StatusBadge domain="ticket" value={ticket.status} dot />
                    </SelectTrigger>
                    <SelectContent position="popper" align="end">
                      {TICKET_STATUSES.map((st) => (
                        <SelectItem key={st} value={st}>
                          {statusMeta("ticket", st).label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </TableCell>
                <TableCell className="text-muted-foreground truncate text-sm">{ticket.assignee}</TableCell>
                <TableCell className="text-muted-foreground text-xs">{fmtTicketTime(ticket.updated_at)}</TableCell>
              </TableRow>
              {open && (
                <TableRow>
                  <TableCell colSpan={COLUMN_COUNT} className="bg-muted/30 space-y-3 p-4">
                    <div className="flex items-center gap-2">
                      <span className="text-muted-foreground text-xs">{t("Assignee")}</span>
                      <Input
                        defaultValue={ticket.assignee}
                        className="h-7 w-48"
                        onBlur={(e) => {
                          const next = e.target.value.trim();
                          if (next && next !== ticket.assignee) onAssigneeChange(ticket, next);
                        }}
                      />
                    </div>
                    {ticket.notes && <p className="whitespace-pre-line text-sm">{ticket.notes}</p>}
                    {(ticket.vuln_class || (ticket.metadata && Object.keys(ticket.metadata).length > 0)) && (
                      <div>
                        <div className="text-muted-foreground mb-1 text-xs font-medium">{t("Details")}</div>
                        <div className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
                          {ticket.vuln_class && (
                            <span>
                              <span className="text-muted-foreground">{t("Category")}:</span>{" "}
                              {humanizeKey(ticket.vuln_class)}
                            </span>
                          )}
                          {ticket.metadata &&
                            Object.entries(ticket.metadata).map(([key, value]) => (
                              <span key={key}>
                                <span className="text-muted-foreground">{humanizeKey(key)}:</span>{" "}
                                {humanizeMetaValue(value)}
                              </span>
                            ))}
                        </div>
                      </div>
                    )}
                    <div>
                      <div className="text-muted-foreground mb-1 text-xs font-medium">{t("Audit trail")}</div>
                      {eventsLoading[ticket.id] ? (
                        <Spinner />
                      ) : (
                        <ul className="space-y-1 text-sm">
                          {ticketEvents.map((ev) => (
                            <li key={ev.id} className="text-muted-foreground">
                              <span className="text-foreground font-medium">{ev.actor}</span> {eventLine(ev)}{" "}
                              <span className="text-xs">· {fmtTicketTime(ev.created_at)}</span>
                            </li>
                          ))}
                          {ticketEvents.length === 0 && (
                            <li className="text-muted-foreground">{t("No events yet.")}</li>
                          )}
                        </ul>
                      )}
                    </div>
                    <div>
                      <div className="text-muted-foreground mb-1 text-xs font-medium">{t("Remediation")}</div>
                      {(remediationRuns[ticket.id] ?? []).length === 0 ? (
                        <RemediateForm onSubmit={(repoUrl, baseBranch) => onRemediate(ticket, repoUrl, baseBranch)} />
                      ) : (
                        <ul className="space-y-1 text-sm">
                          {(remediationRuns[ticket.id] ?? []).map((run) => (
                            <li key={run.id}>{remediationRunLine(run)}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </TableCell>
                </TableRow>
              )}
            </React.Fragment>
          );
        })}
        {items.length === 0 && (
          <TableRow>
            <TableCell colSpan={COLUMN_COUNT} className="text-muted-foreground py-12 text-center text-sm">
              {t("No matching tickets.")}
            </TableCell>
          </TableRow>
        )}
      </TableBody>
    </Table>
  );
}
