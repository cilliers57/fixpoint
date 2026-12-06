// Authenticates to Fixpoint's own login endpoint (server/auth.go — a single
// hardcoded "FIXPOINT" account) and re-logs-in transparently on a 401, instead of
// tracking the JWT's 7-day expiry client-side: that way a password change
// (which bumps every token's version server-side) is handled the same way an
// ordinary expiry is, with no separate invalidation path to keep in sync.
//
// Never log the password or token: this process's stdout is the MCP
// transport's JSON-RPC channel, and any stray write to it (console.log,
// an uncaught exception's default handler, a dependency's own logging)
// corrupts every message after it. Diagnostics only ever go to stderr.

const BASE_URL = (process.env.FIXPOINT_BASE_URL || "http://localhost:8787").replace(/\/+$/, "");
const USERNAME = process.env.FIXPOINT_USERNAME || "FIXPOINT";
const PASSWORD = process.env.FIXPOINT_PASSWORD;

if (!PASSWORD) {
  console.error(
    "FIXPOINT_PASSWORD is not set. Add it to this MCP server's env in your Claude Desktop config — " +
      "it's the same password you use to sign in to the Fixpoint web UI.",
  );
  process.exit(1);
}

let token = null;

async function login() {
  const res = await fetch(`${BASE_URL}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: USERNAME, password: PASSWORD }),
  });
  if (!res.ok) {
    token = null;
    throw new Error(`Fixpoint login failed (${res.status}): ${await res.text()}`);
  }
  const data = await res.json();
  token = data.token;
}

// Authenticated fetch against the Fixpoint API. `path` is the API path
// (e.g. "/api/tickets"); a JSON `body` is stringified and Content-Type set
// automatically. Retries once, transparently, after a fresh login on 401.
export async function fixpointFetch(path, { method = "GET", body } = {}) {
  if (!token) await login();

  const run = () =>
    fetch(`${BASE_URL}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });

  let res = await run();
  if (res.status === 401) {
    await login();
    res = await run();
  }
  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    throw new Error(`Fixpoint API ${method} ${path} failed (${res.status}): ${detail}`);
  }
  if (res.status === 204) return null;
  return res.json();
}
