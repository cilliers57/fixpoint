"use client";

import * as React from "react";

import { ChevronRightIcon } from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { intlLocale, t } from "@/i18n";
import { statusMeta } from "@/lib/status";
import type { Ticket, TicketEvent, TicketSeverity, TicketStatus } from "@/lib/types";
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

function eventLine(ev: TicketEvent): string {
  switch (ev.event_type) {
    case "status_change":
      return t("changed status {from} → {to}", { from: ev.from_status ?? "", to: ev.to_status ?? "" });
    case "assignment":
      return t("reassigned: {detail}", { detail: ev.detail ?? "" });
    default:
      return ev.detail || ev.event_type;
  }
}

interface TicketsTableProps {
  items: Ticket[];
  expandedId: string | null;
  onToggleRow: (ticket: Ticket) => void;
  events: Record<string, TicketEvent[]>;
  eventsLoading: Record<string, boolean>;
  onStatusChange: (ticket: Ticket, next: TicketStatus) => void;
  onAssigneeChange: (ticket: Ticket, next: string) => void;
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
  onStatusChange,
  onAssigneeChange,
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
                    {ticket.notes && <p className="text-sm">{ticket.notes}</p>}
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
