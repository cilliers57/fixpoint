"use client";

import * as React from "react";

import { SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { TablePagination } from "@/components/table-pagination";
import { Card, CardContent } from "@/components/ui/card";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { t } from "@/i18n";
import { ApiError, api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import { statusMeta } from "@/lib/status";
import type { RemediationRun, Ticket, TicketEvent, TicketSeverity, TicketStatus } from "@/lib/types";

import { TICKET_STATUSES, TicketsTable } from "./_components/tickets-table";

interface ListState {
  items: Ticket[];
  loaded: boolean;
  loading: boolean;
}

const EMPTY_LIST_STATE: ListState = { items: [], loaded: false, loading: false };

// Unified ticket queue over pentest findings (Phase 1 of docs/saas-plan/ARCHITECTURE.md).
// Follows function/findings/page.tsx's data-loading idiom: a request-id ref
// guards against a slow, superseded response clobbering a newer one, and
// setVisibleInterval (not SWR/react-query — this codebase hand-rolls polling)
// refetches every 5s while the tab is visible. There's no server-side
// pagination for tickets (unlike findings), so filtering happens server-side
// via query params and paging happens client-side against the filtered set.
export default function TicketsPage() {
  const [severity, setSeverity] = React.useState<"all" | TicketSeverity>("all");
  const [status, setStatus] = React.useState<"all" | TicketStatus>("all");
  const [assignee, setAssignee] = React.useState("");
  const [search, setSearch] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [list, setList] = React.useState<ListState>(EMPTY_LIST_STATE);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [expandedId, setExpandedId] = React.useState<string | null>(null);
  const [events, setEvents] = React.useState<Record<string, TicketEvent[]>>({});
  const [eventsLoading, setEventsLoading] = React.useState<Record<string, boolean>>({});
  const [remediationRuns, setRemediationRuns] = React.useState<Record<string, RemediationRun[]>>({});

  const listRequest = React.useRef(0);
  const listRef = React.useRef(list);
  listRef.current = list;
  const eventsRef = React.useRef(events);
  eventsRef.current = events;

  const filterFingerprint = JSON.stringify([status, severity, assignee, query]);
  const activeFilterFingerprint = React.useRef(filterFingerprint);
  activeFilterFingerprint.current = filterFingerprint;

  React.useEffect(() => {
    const timer = window.setTimeout(() => setQuery(search.trim()), 300);
    return () => window.clearTimeout(timer);
  }, [search]);

  React.useEffect(() => {
    void filterFingerprint;
    setPage(1);
    setExpandedId(null);
  }, [filterFingerprint]);

  const loadTickets = React.useCallback(async () => {
    const requestFilter = filterFingerprint;
    if (activeFilterFingerprint.current !== requestFilter) return;
    const request = ++listRequest.current;
    setList((current) => ({ ...current, loading: true }));
    try {
      const items = await api.listTickets({
        status: status === "all" ? undefined : status,
        severity: severity === "all" ? undefined : severity,
        assignee: assignee.trim() || undefined,
      });
      if (request !== listRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      const q = query.toLowerCase();
      const filtered = q ? items.filter((it) => it.title.toLowerCase().includes(q)) : items;
      setList({ items: filtered, loaded: true, loading: false });
    } catch {
      if (request !== listRequest.current || activeFilterFingerprint.current !== requestFilter) return;
      // Polling keeps the last successful snapshot visible.
      setList((current) => ({ ...current, loading: false }));
    }
  }, [filterFingerprint, status, severity, assignee, query]);

  React.useEffect(() => {
    const refresh = () => {
      if (!listRef.current.loading) void loadTickets();
    };
    refresh();
    return setVisibleInterval(refresh, 5000);
  }, [loadTickets]);

  const loadEvents = React.useCallback(async (ticket: Ticket) => {
    setEventsLoading((cur) => ({ ...cur, [ticket.id]: true }));
    try {
      const evs = await api.ticketEvents(ticket.id);
      setEvents((cur) => ({ ...cur, [ticket.id]: evs }));
    } finally {
      setEventsLoading((cur) => ({ ...cur, [ticket.id]: false }));
    }
  }, []);

  const loadRemediationRuns = React.useCallback(async (ticket: Ticket) => {
    try {
      const runs = await api.remediationRuns(ticket.id);
      setRemediationRuns((cur) => ({ ...cur, [ticket.id]: runs }));
    } catch {
      // Expanding again retries; the form just stays shown meanwhile.
    }
  }, []);

  const toggleRow = React.useCallback(
    (ticket: Ticket) => {
      setExpandedId((cur) => {
        const next = cur === ticket.id ? null : ticket.id;
        if (next && !eventsRef.current[ticket.id]) {
          void loadEvents(ticket);
          void loadRemediationRuns(ticket);
        }
        return next;
      });
    },
    [loadEvents, loadRemediationRuns],
  );

  const startRemediation = React.useCallback(
    async (ticket: Ticket, repoUrl: string, baseBranch: string) => {
      try {
        const result = await api.remediateTicket(ticket.id, repoUrl, baseBranch);
        toast.success(result.started ? t("Remediation started") : t("A remediation run was already active"));
        void loadRemediationRuns(ticket);
      } catch (err) {
        toast.error(err instanceof ApiError ? err.message : t("Failed to start remediation"));
      }
    },
    [loadRemediationRuns],
  );

  const applyPatch = React.useCallback(
    async (ticket: Ticket, fields: { status?: TicketStatus; assignee?: string }) => {
      try {
        const updated = await api.updateTicket(ticket.id, fields);
        setList((cur) => ({ ...cur, items: cur.items.map((it) => (it.id === ticket.id ? updated : it)) }));
        void loadEvents(ticket);
      } catch {
        // The next poll (or a manual refresh) resyncs the row; nothing to show here yet.
      }
    },
    [loadEvents],
  );

  const total = list.items.length;
  const pageItems = list.items.slice((page - 1) * pageSize, page * pageSize);

  return (
    <div className="flex flex-col gap-4 p-4 md:p-6">
      <div>
        <h1 className="font-semibold text-2xl tracking-tight">{t("Tickets")}</h1>
        <p className="text-muted-foreground text-sm">
          {t("One auditable ticket per vulnerability — status, assignment and every change tracked.")}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <InputGroup className="w-full sm:w-72">
          <InputGroupInput
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder={t("Search tickets")}
            aria-label={t("Search tickets")}
          />
          <InputGroupAddon>
            <SearchIcon aria-hidden="true" />
          </InputGroupAddon>
        </InputGroup>
        <ToggleGroup
          type="single"
          value={severity}
          onValueChange={(value) => value && setSeverity(value as "all" | TicketSeverity)}
          variant="outline"
          size="sm"
          spacing={0}
        >
          {(
            [
              ["all", t("All")],
              ["critical", t("Critical")],
              ["high", t("High")],
              ["medium", t("Medium")],
              ["low", t("Low")],
              ["info", t("Info")],
            ] as const
          ).map(([val, label]) => (
            <ToggleGroupItem key={val} value={val} aria-label={t("Filter by {label} severity", { label })}>
              {label}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
        <Select value={status} onValueChange={(v) => setStatus(v as "all" | TicketStatus)}>
          <SelectTrigger size="sm" className="w-36">
            <SelectValue placeholder={t("Status")} />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">{t("All statuses")}</SelectItem>
            {TICKET_STATUSES.map((st) => (
              <SelectItem key={st} value={st}>
                {statusMeta("ticket", st).label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <InputGroup className="w-full sm:w-48">
          <InputGroupInput
            value={assignee}
            onChange={(event) => setAssignee(event.target.value)}
            placeholder={t("Assignee")}
            aria-label={t("Filter by assignee")}
          />
        </InputGroup>
      </div>
      <Card className="gap-0 py-0">
        <CardContent className="px-0">
          {list.loading && !list.loaded ? (
            <div className="flex min-h-36 items-center justify-center">
              <Spinner />
            </div>
          ) : (
            <>
              <TicketsTable
                items={pageItems}
                expandedId={expandedId}
                onToggleRow={toggleRow}
                events={events}
                eventsLoading={eventsLoading}
                remediationRuns={remediationRuns}
                onStatusChange={(ticket, next) => void applyPatch(ticket, { status: next })}
                onAssigneeChange={(ticket, next) => void applyPatch(ticket, { assignee: next })}
                onRemediate={(ticket, repoUrl, baseBranch) => void startRemediation(ticket, repoUrl, baseBranch)}
              />
              <TablePagination
                page={page}
                pageSize={pageSize}
                total={total}
                onPageChange={setPage}
                onPageSizeChange={(nextSize) => {
                  setPageSize(nextSize);
                  setPage(1);
                }}
                pageSizeOptions={[10, 20, 50, 100]}
              />
            </>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
