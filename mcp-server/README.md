# fixpoint-tickets-mcp

An MCP server that exposes Fixpoint's Tickets API to any MCP client — in
particular, Claude Desktop — so you can read and triage tickets (and trigger
AI remediation) from an ordinary chat, without this repo or a Code session
open.

It talks to a running Fixpoint backend over plain HTTP, authenticating the
same way the web UI does (`POST /api/auth/login`), and re-logs-in on its own
whenever the session expires.

## Tools

| Tool | Does |
| --- | --- |
| `list_tickets` | List tickets, optionally filtered by `status`, `severity`, `assignee` |
| `get_ticket` | Get one ticket by id |
| `update_ticket` | Change a ticket's `status` and/or `assignee` |
| `list_ticket_events` | Audit trail for one ticket |
| `remediate_ticket` | **Writes code and opens a real pull request.** Starts an AI agent that clones a GitHub repo, fixes the ticket's linked finding, and opens a PR. Only works for tickets linked to a code finding (not scanner-sourced tickets). |
| `list_remediation_runs` | Remediation run history + PR status for one ticket |

## Setup

1. **Install dependencies** (from this directory):

   ```bash
   cd mcp-server
   npm install
   ```

2. **Make sure the Fixpoint backend is running** (e.g. `go run ./cmd/fixpoint -addr :8787 -proxy :8788`, or via `docker compose up -d`) and reachable at the URL you'll configure below.

3. **Add it to Claude Desktop's config.** On macOS that's
   `~/Library/Application Support/Claude/claude_desktop_config.json` (create it
   if it doesn't exist). Add an entry under `mcpServers`, using the **absolute
   path** to this folder's `src/index.js`:

   ```json
   {
     "mcpServers": {
       "fixpoint-tickets": {
         "command": "node",
         "args": ["/absolute/path/to/mcp-server/src/index.js"],
         "env": {
           "FIXPOINT_BASE_URL": "http://localhost:8787",
           "FIXPOINT_USERNAME": "FIXPOINT",
           "FIXPOINT_PASSWORD": "your-fixpoint-admin-password"
         }
       }
     }
   }
   ```

   `FIXPOINT_PASSWORD` is the same password you use to sign in to the Fixpoint
   web UI. `FIXPOINT_USERNAME` defaults to `FIXPOINT` (the only account Fixpoint
   has today) and can be omitted.

4. **Restart Claude Desktop.** A new chat (not tied to this repo) should now
   be able to call the tools above.

## Notes

- This is a local stdio server: it only works for a Fixpoint instance this
  machine can reach (`localhost` by default). If you later deploy Fixpoint
  somewhere reachable over the network, set `FIXPOINT_BASE_URL` accordingly.
- Your password lives in the Claude Desktop config file on your own machine,
  the same place every other MCP connector's API key would go. It is never
  logged or written anywhere else; the server only keeps the resulting
  session token in memory, for as long as the process runs.
- `remediate_ticket` has real side effects (a pushed branch, an open PR). A
  chat using this connector can trigger it like any other tool — there's no
  separate confirmation step at the MCP layer.
