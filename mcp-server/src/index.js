#!/usr/bin/env node
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { fixpointFetch } from "./fixpoint-client.js";

const TICKET_STATUSES = ["open", "in_progress", "in_review", "resolved", "wont_fix", "duplicate"];
const TICKET_SEVERITIES = ["critical", "high", "medium", "low", "info"];

const server = new McpServer({ name: "fixpoint-tickets", version: "1.0.0" });

function textResult(value) {
  return { content: [{ type: "text", text: typeof value === "string" ? value : JSON.stringify(value, null, 2) }] };
}

function errorResult(err) {
  return { content: [{ type: "text", text: `Error: ${err.message}` }], isError: true };
}

server.registerTool(
  "list_tickets",
  {
    title: "List tickets",
    description:
      "List Fixpoint tickets, optionally filtered by status, severity, or assignee. Tickets come from both " +
      "FIXPOINT's own AI-driven pentest findings and the external scanner integrations (Trivy, Grype, TruffleHog, " +
      "Checkov, Dockle, Nuclei, sqlmap, testssl.sh, Schemathesis).",
    inputSchema: {
      status: z.enum(TICKET_STATUSES).optional().describe("Filter by status"),
      severity: z.enum(TICKET_SEVERITIES).optional().describe("Filter by severity"),
      assignee: z.string().optional().describe("Filter by assignee, e.g. 'remediation'"),
    },
  },
  async ({ status, severity, assignee }) => {
    try {
      const params = new URLSearchParams();
      if (status) params.set("status", status);
      if (severity) params.set("severity", severity);
      if (assignee) params.set("assignee", assignee);
      const qs = params.toString();
      const data = await fixpointFetch(`/api/tickets${qs ? `?${qs}` : ""}`);
      return textResult(data.tickets);
    } catch (err) {
      return errorResult(err);
    }
  },
);

server.registerTool(
  "get_ticket",
  {
    title: "Get ticket",
    description: "Get full details for one ticket by id.",
    inputSchema: { id: z.string().describe("The ticket id") },
  },
  async ({ id }) => {
    try {
      return textResult(await fixpointFetch(`/api/tickets/${encodeURIComponent(id)}`));
    } catch (err) {
      return errorResult(err);
    }
  },
);

server.registerTool(
  "update_ticket",
  {
    title: "Update ticket",
    description:
      "Update a ticket's status and/or assignee; writes an audit event visible in list_ticket_events. " +
      "At least one of status/assignee is required.",
    inputSchema: {
      id: z.string().describe("The ticket id"),
      status: z.enum(TICKET_STATUSES).optional(),
      assignee: z.string().optional(),
      detail: z.string().optional().describe("Optional note explaining the change, recorded in the audit trail"),
    },
  },
  async ({ id, status, assignee, detail }) => {
    try {
      if (!status && !assignee) throw new Error("set status and/or assignee");
      const data = await fixpointFetch(`/api/tickets/${encodeURIComponent(id)}`, {
        method: "PATCH",
        body: { status, assignee, actor: "claude-desktop", detail },
      });
      return textResult(data);
    } catch (err) {
      return errorResult(err);
    }
  },
);

server.registerTool(
  "list_ticket_events",
  {
    title: "List ticket events",
    description: "List the audit trail (status changes, assignments) for one ticket.",
    inputSchema: { id: z.string().describe("The ticket id") },
  },
  async ({ id }) => {
    try {
      const data = await fixpointFetch(`/api/tickets/${encodeURIComponent(id)}/events`);
      return textResult(data.events);
    } catch (err) {
      return errorResult(err);
    }
  },
);

server.registerTool(
  "remediate_ticket",
  {
    title: "Remediate ticket (writes code, opens a real pull request)",
    description:
      "Start an AI remediation run for a ticket: clones the given GitHub repository, has an agent write a fix, " +
      "commits, pushes a branch, and opens a real pull request against that repo. Only works for tickets linked " +
      "to a code finding (FIXPOINT's own findings) — scanner-sourced tickets have no linked finding yet and will be " +
      "rejected. This has real, visible side effects on a real repository: a branch and an open PR. Use it only " +
      "when you actually intend that.",
    inputSchema: {
      id: z.string().describe("The ticket id"),
      repo_url: z.string().describe("The github.com repository URL to clone and fix"),
      base_branch: z.string().optional().describe("Base branch to branch from and PR against (server default if omitted)"),
    },
  },
  async ({ id, repo_url, base_branch }) => {
    try {
      const data = await fixpointFetch(`/api/tickets/${encodeURIComponent(id)}/remediate`, {
        method: "POST",
        body: { repo_url, base_branch },
      });
      return textResult(data);
    } catch (err) {
      return errorResult(err);
    }
  },
);

server.registerTool(
  "list_remediation_runs",
  {
    title: "List remediation runs",
    description: "List remediation run history (and pull request status, if any) for one ticket.",
    inputSchema: { id: z.string().describe("The ticket id") },
  },
  async ({ id }) => {
    try {
      const data = await fixpointFetch(`/api/tickets/${encodeURIComponent(id)}/remediation-runs`);
      return textResult(data.runs);
    } catch (err) {
      return errorResult(err);
    }
  },
);

const transport = new StdioServerTransport();
await server.connect(transport);
