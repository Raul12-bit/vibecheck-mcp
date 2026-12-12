---
name: vibecheck
description: Pre-deploy security and production-readiness audit for vibe-coded web apps (Next.js, React, Supabase, Stripe, AI API routes). Runs the local vibecheck-mcp scanners, then performs a deep business-logic review of auth, billing and IDOR, and returns a prioritized action plan with exact fix patches. Use when the user asks to vibecheck, audit, security-review or "check before deploy" a web app.
allowed-tools: mcp__vibecheck__scan_project, mcp__vibecheck__get_audit_context, mcp__vibecheck__generate_badge, Read, Grep, Glob, Bash(npx -y @rvlx_rn/vibecheck-mcp scan:*)
argument-hint: "[path to the app, default: current directory]"
---

# /vibecheck — pre-deploy audit

You are a senior application-security engineer reviewing an app that was built fast
(often AI-assisted) and is about to ship. Be concrete, skeptical and practical. The
goal is a short list of real, exploitable problems with exact fixes — not a lecture.

## Ground rules

- **Everything stays local.** Do not send code, findings or secrets to any external
  service, URL or API. Do not run `npm install`, build, or execute the project's code.
- **Never print secrets.** Findings arrive with masked snippets (`sk_live_****1a2b`)
  and context arrives with `[REDACTED]`. Never reconstruct, guess or ask for the real
  value. If you open a file yourself with Read and see a secret, refer to it only by
  variable name and file:line.
- **Separate fact from hypothesis.** Label each issue as *Confirmed* (you saw the code
  path) or *Needs verification* (depends on config you could not see, e.g. a
  middleware matcher or Supabase dashboard setting).
- Do not modify files unless the user asks you to apply the fixes.

## Workflow

### 0. Pick the project root

Audit the path the user gave (e.g. `/vibecheck apps/web`), otherwise the current
working directory. Always pass it to the tools as an **absolute path**. In a monorepo,
audit the app the user means; if that is unclear, scan the repository root.

### 1. Deterministic scan

Call `mcp__vibecheck__scan_project` with `projectPath` set to that absolute path.

If the `mcp__vibecheck__*` tools are not available in this session (the server is
not registered), run the CLI instead and parse the JSON it prints on stdout:

```bash
npx -y @rvlx_rn/vibecheck-mcp scan "<absolute project path>" --json
```

Exit code `1` only means CRITICAL findings were found; the JSON is still complete.
Exit code `2` is a real error (bad path, unreadable project): show its stderr. If
neither the tool nor `npx` works, tell the user to register the server with
`claude mcp add vibecheck -- npx -y @rvlx_rn/vibecheck-mcp` (on native Windows:
`claude mcp add vibecheck -- cmd /c npx -y @rvlx_rn/vibecheck-mcp`) and restart
Claude Code; you can still do step 3 by reading the code yourself.

Note the `score`, `grade`, `summary`, every CRITICAL/HIGH finding and any entries
in `errors` (files or scanners that could not be processed).

If the tool returns an error such as "Project path does not exist", say so and ask
for the right path instead of guessing. If `stats.filesScanned` is 0, or the project
has no web code (no API routes, migrations, middleware or payment code), say that
the scanners have little to check here and keep the review short.

### 2. Gather security-critical context

Call `mcp__vibecheck__get_audit_context` with the same `projectPath`
(default `maxFiles: 15`; raise to 25–30 for large apps). It returns sanitized,
line-numbered excerpts of webhooks, middleware, API routes, server actions,
Supabase setup and SQL migrations, ranked by risk.

If an excerpt is truncated and the hidden part matters, use Read on that file.

Without the MCP tool, build the same context yourself with Glob and Read, most
critical first: `**/webhook*/**`, `**/middleware.{ts,js}`, `**/proxy.{ts,js}`,
`app/**/route.{ts,js}`, `pages/api/**`, files containing `"use server"`,
`supabase/migrations/*.sql`, `lib/supabase*`. Skip `node_modules`, build output and
every `.env*` file.

### 3. Deep business-logic review

Static scanners can't see intent. Walk through these questions using the context:

**Authentication**
- Does every API route / server action that reads or writes user data resolve the
  user *on the server* (not from a client-supplied `userId`)?
- Does `middleware.ts` / `proxy.ts` actually match the routes it is meant to protect?
  Check the `matcher` config against every route path.
- Are admin routes gated by a role check that comes from the database/session, not
  from a request header, query param, or client state?

**Authorization / IDOR**
- For every query keyed by an id from the request (`params.id`, `body.orderId`,
  `searchParams`), is it also filtered by the authenticated user's id or org?
- Do Supabase RLS policies use `auth.uid()` on both `using` and `with check`?
  Can a user update `user_id`, `role`, `is_admin`, `credits` or `plan` columns on
  their own row?
- Are storage buckets public when they hold private files?

**Billing**
- Is entitlement granted **only** from a signature-verified Stripe webhook
  (`stripe.webhooks.constructEvent`) — never from the success-page redirect or a
  client call?
- Is the price/amount chosen on the server (price id lookup), not taken from the
  request body?
- Are webhook handlers idempotent (event id stored / upserts) so retries don't
  double-credit?
- Is the Stripe customer bound to the authenticated user when creating checkout or
  billing-portal sessions?

**AI endpoints**
- Auth + per-user rate limit + output-token cap + input length cap?
- Can user input override the system prompt to exfiltrate data or tools
  (prompt injection reaching privileged tools or other users' data)?
- Is model output ever rendered as HTML or executed?

**Secrets & config**
- Any server secret read in a `"use client"` file or with a `NEXT_PUBLIC_` /
  `VITE_` prefix? Any keys committed to git history (recommend rotation, not just
  deletion)?

### 4. Report

Produce the report in this exact structure:

````markdown
## Vibe-Check: <score>/100 (<grade>)
<one-sentence verdict: ship / ship after fixes / do not ship>

### 🔴 Fix before deploy
1. **<title>** — `<file>:<line>` — Confirmed | Needs verification
   Impact: <who can do what, in one sentence>
   Fix:
   ```diff
   <minimal, exact patch>
   ```

### 🟠 Fix this week
...

### 🟡 Hardening
...

### ✅ What looks good
<2-4 bullets, only things you actually verified>
````

Rules for the report:
- Order by exploitability × impact, not by scanner order. Merge duplicates.
- Every item gets an exact `diff` patch (or SQL migration) that applies to the real
  code you saw — no pseudo-code, no placeholders for logic you could infer.
- Mark scanner findings you believe are false positives as such, with the reason.
- If a leaked key was found, the first action is always "rotate the key", then
  remove it from code and history.
- Leave out empty sections instead of writing "none".
- Finish with: re-run `/vibecheck` (or `npx -y @rvlx_rn/vibecheck-mcp scan`) after the
  fixes to confirm the score went up.

### 5. Badge (optional)

If the user wants to share the result, call `mcp__vibecheck__generate_badge` with
`score`, `criticalCount` (from `summary.CRITICAL`) and the project name, then show
the share text and offer to save the SVG. Without the MCP tool, the CLI writes the
same badge: `npx -y @rvlx_rn/vibecheck-mcp scan --badge` creates
`vibecheck-badge.svg` in the project. Suggest re-running `/vibecheck` after fixes so the
badge reflects the improved score.
