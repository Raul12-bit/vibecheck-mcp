<div align="center">

# vibecheck-mcp

**Your AI wrote the app. Vibe-Check it before the internet does.**

A pre-deploy security audit for vibe-coded Next.js · Supabase · Stripe · AI apps —
as a CLI, an MCP server and a `/vibecheck` skill for Claude Code.

[![npm](https://img.shields.io/npm/v/@rvlx_rn/vibecheck-mcp?color=2ea44f&label=npm)](https://www.npmjs.com/package/@rvlx_rn/vibecheck-mcp)
[![CI](https://github.com/Raul12-bit/vibecheck-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Raul12-bit/vibecheck-mcp/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@rvlx_rn/vibecheck-mcp)](package.json)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-server-6e56cf)](https://modelcontextprotocol.io)

<img src="https://raw.githubusercontent.com/Raul12-bit/vibecheck-mcp/main/docs/assets/badge-sample.svg" alt="Vibe-Checked: 94/100" height="20">

> 🔒 **100% Local & Private — your code never leaves your machine.**
> No network calls, no telemetry, no account. Secrets are masked in every output.

</div>

---

AI coding tools ship fast and ship the same mistakes: a `sk_live_` key in a client
component, a Supabase table without Row Level Security, an `/api/chat` route that lets
anyone burn your OpenAI bill, a Stripe webhook that trusts any POST. `vibecheck-mcp`
finds them in seconds, tells you exactly where (`file:line`), and hands you a fix.

## ⚡ 30-second quick start

**Option 1 — Claude Code** (scan + deep business-logic review + exact patches)

```bash
claude mcp add vibecheck -- npx -y @rvlx_rn/vibecheck-mcp   # register the MCP server
npx @rvlx_rn/vibecheck-mcp init                             # add the /vibecheck skill to this project
```

Then type **`/vibecheck`** in Claude Code.

<sub>Prefer a committed project config? `npx @rvlx_rn/vibecheck-mcp init --mcp` writes `.mcp.json` for the whole team.
On native Windows, if the server doesn't start, use `claude mcp add vibecheck -- cmd /c npx -y @rvlx_rn/vibecheck-mcp`.</sub>

**Option 2 — Standalone CLI** (works with any editor, any CI)

```bash
npx @rvlx_rn/vibecheck-mcp scan
```

That's it. Requires Node.js 18+.

## 🖥️ What you'll see

```text
$ npx @rvlx_rn/vibecheck-mcp scan

  vibecheck v1.0.0  ·  ~/code/my-saas

  Vibe-Check Score  50/100   Grade F
  ██████████░░░░░░░░░░
  2 critical · 0 high · 0 medium · 0 low   2 files scanned in 6 ms

   CRITICAL  2 ───────────────────────────────────

  ● src/lib/stripe.ts:2  secrets/stripe-live-key
    Stripe live secret/restricted key hardcoded in source.
    │ export const stripe = new Stripe("sk_live_****Kl12");
    fix › Roll the key immediately in the Stripe Dashboard (Developers → API keys) and
          load it from a server-only env var (STRIPE_SECRET_KEY).

  ● supabase/migrations/001_init.sql:1  supabase/rls-disabled
    Table public.profiles never gets `ENABLE ROW LEVEL SECURITY` — anyone with the
    public anon key can read and write it through the Supabase API.
    │ create table public.profiles (id uuid primary key, email text);
    fix › Add `alter table public.profiles enable row level security;` in a migration,
          then add owner-scoped policies (e.g. `using (auth.uid() = user_id)`).
```

The full secret is never printed — only `prefix + **** + last 4`.

## 🔍 What it checks

| Area | What gets flagged | Typical severity |
|---|---|---|
| **Secrets** | Hardcoded OpenAI, Anthropic, Stripe live/restricted & webhook secrets, Supabase `service_role` / `sb_secret_` keys, AWS keys, GitHub tokens, private keys; `.env*` files not covered by `.gitignore` | CRITICAL – LOW |
| **Supabase RLS** | `public` tables never given `ENABLE ROW LEVEL SECURITY` (tracked across all migrations, in order); `USING (true)` / `WITH CHECK (true)` policies for `anon` / `authenticated`; service-role key in client code | CRITICAL – MEDIUM |
| **Next.js `NEXT_PUBLIC_` leaks** | Secret-looking `NEXT_PUBLIC_*` variables in env files and code (they are bundled into the browser) | CRITICAL – MEDIUM |
| **Next.js routes** | `app/**/route.ts` / `pages/api/**` handlers that read or write data without an auth check or rate limit; `dangerouslySetInnerHTML`, `eval`, `new Function` | HIGH – LOW |
| **Stripe webhooks** | Handlers without `stripe.webhooks.constructEvent` (forgeable payments); signature checked against a parsed body | CRITICAL – MEDIUM |
| **AI API guards** | Routes / server actions calling OpenAI, Anthropic or the AI SDK without auth, rate limiting or an output-token cap | HIGH – MEDIUM |
| **CORS** | `Access-Control-Allow-Origin: *` or reflected origins, especially combined with credentials | HIGH – LOW |

**Score** = `100 − (25 × CRITICAL + 15 × HIGH + 7 × MEDIUM + 2 × LOW)`, clamped to 0–100.
**Grade**: A ≥ 90 · B ≥ 80 · C ≥ 70 · D ≥ 60 · F < 60.

## 🤖 The fix-prompt workflow

Don't fix findings by hand — hand them to your agent with guardrails:

```bash
npx @rvlx_rn/vibecheck-mcp scan --markdown --badge
```

This writes two files into your project:

- **`VIBECHECK_REPORT.md`** — score, findings grouped by severity, masked snippets, and a
  **Fix prompt** block at the end.
- **`vibecheck-badge.svg`** — a `Vibe-Checked | XX/100` badge for your README.

Copy the fix prompt into Claude Code, Cursor or any coding agent. It looks like this:

```text
vibecheck-mcp scanned this project and scored it 50/100 (grade F).
Fix the issues below, most severe first. For each one: open the file, confirm the issue is real
(say so if it is a false positive), then apply the smallest correct change.

1. [CRITICAL] src/lib/stripe.ts:2 (secrets/stripe-live-key)
   Problem: Stripe live secret/restricted key hardcoded in source.
   Suggested fix: Roll the key immediately in the Stripe Dashboard ...
2. [CRITICAL] supabase/migrations/001_init.sql:1 (supabase/rls-disabled)
   ...

Rules:
- Never print, reconstruct or move a secret value. Reference secrets only by env var name.
- A leaked key must be rotated by me in the provider dashboard; remove it from code ...
- Afterwards, re-run `npx @rvlx_rn/vibecheck-mcp scan` to confirm the score improved.
```

Re-run the scan, watch the score climb, commit the badge. Generated files are skipped by
later scans, so they never affect your score.

In Claude Code, `/vibecheck` goes further: it runs the scan, pulls sanitized excerpts of
your webhooks, middleware, API routes and migrations, reviews auth / billing / IDOR logic
the static checks can't see, and returns a prioritized plan with exact `diff` patches.

## 📖 CLI reference

The package is published as `@rvlx_rn/vibecheck-mcp`; the command it installs is `vibecheck-mcp`.
Use `npx @rvlx_rn/vibecheck-mcp <command>`, or `npm i -g @rvlx_rn/vibecheck-mcp` once and then `vibecheck-mcp <command>`.

```text
vibecheck-mcp                      Start the MCP server on stdio (used by Claude Code)
vibecheck-mcp scan [path] [opts]   Scan a project (default: current directory)
  --json        Full result as JSON on stdout (status lines go to stderr)
  --markdown    Write VIBECHECK_REPORT.md into the project
  --badge       Write vibecheck-badge.svg into the project
  --no-color    Disable colors (NO_COLOR and non-TTY output are honoured too)
vibecheck-mcp init [opts]          Install .claude/skills/vibecheck/SKILL.md
  --mcp         Create or merge .mcp.json (other servers are kept)
  --force       Replace files you edited (a .bak copy is kept)
vibecheck-mcp --help | --version
```

**Exit codes:** `0` no CRITICAL findings · `1` CRITICAL findings (scan) or a file left
untouched (init) · `2` usage or runtime error. Drop `npx @rvlx_rn/vibecheck-mcp scan` into CI to
block deploys that would ship a live key.

## 🧩 MCP tools

| Tool | Input | Returns |
|---|---|---|
| `scan_project` | `{ projectPath? }` | `score`, `grade`, severity `summary`, `findings[]` with `file`, `line`, `maskedSnippet`, `remediationHint` |
| `get_audit_context` | `{ projectPath?, maxFiles? = 15 }` | Ranked, sanitized, line-numbered excerpts (≤ 250 lines) of webhooks, middleware, API routes, server actions, Supabase setup and migrations |
| `generate_badge` | `{ score, criticalCount, projectName? }` | SVG badge + a 2-line share text |

All tools are read-only and never execute project code.

## 🛡️ Privacy & limits

- **Local only.** Static analysis of source text. No network requests, no `npm install`,
  no execution of the scanned project. The deep review runs inside *your* Claude Code
  session.
- **Secrets stay masked.** Findings show `sk_live_****1a2b`; context sent to Claude shows
  `[REDACTED]`; `.env` files are never included in context. The Markdown report contains
  only the project's folder name, not its absolute path.
- **Heuristics, not proof.** Checks are pattern- and structure-based (comments and string
  literals are stripped where it matters), not full data-flow analysis. Expect occasional
  false positives — e.g. auth enforced by a helper the scanner doesn't recognise — and
  false negatives. A clean scan is not a security guarantee.
- Skips `node_modules`, `.git`, `.next`, `dist`, `build`, virtualenvs and similar output,
  lockfiles, binaries, symlinks and files over 1 MB.

## 🛠️ Development

```bash
npm install
npm run build    # tsc → dist/
npm test         # node:test — scanner fixtures + CLI integration tests
npm run lint     # strict type-check of src + tests
node dist/index.js scan .
```

The landing page lives in [`docs/index.html`](docs/index.html) — a single static file,
ready for GitHub Pages (`/docs` folder), Vercel or Cloudflare Pages.

## Contributing & security

Found a false positive or a missed issue? Open a
[scanner-accuracy report](https://github.com/Raul12-bit/vibecheck-mcp/issues/new?template=false_positive.yml).
See [CONTRIBUTING.md](CONTRIBUTING.md) to add a check, and [SECURITY.md](SECURITY.md) to report
a vulnerability in vibecheck-mcp itself privately.

## License

[MIT](LICENSE)
