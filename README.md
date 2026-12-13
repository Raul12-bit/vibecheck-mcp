<div align="center">

<img src="https://vibecheck-mcp.vercel.app/assets/mascot.webp" alt="vibecheck-mcp mascot: a capybara in sunglasses holding a shield" width="132">

# vibecheck-mcp

**Your AI wrote the app. Vibe-Check it before the internet does.**

A pre-deploy security scanner for vibe-coded **Next.js · Supabase · Stripe · AI** apps.<br>
One engine, three ways to run it: a **CLI**, an **MCP server** and a **`/vibecheck` skill** for Claude Code.

<img src="https://raw.githubusercontent.com/Raul12-bit/vibecheck-mcp/main/docs/demo.gif" alt="Demo: vibecheck-mcp scans a project and finds a leaked Stripe key and a Supabase table without RLS, Claude Code fixes them with /vibecheck, and the score goes from 34 to 98 and earns the Vibe-Checked badge" width="800">

[![npm](https://img.shields.io/npm/v/@rvlx_rn/vibecheck-mcp?color=2ea44f&label=npm)](https://www.npmjs.com/package/@rvlx_rn/vibecheck-mcp)
[![CI](https://github.com/Raul12-bit/vibecheck-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Raul12-bit/vibecheck-mcp/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@rvlx_rn/vibecheck-mcp)](package.json)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![MCP](https://img.shields.io/badge/MCP-server-6e56cf)](https://modelcontextprotocol.io)
[![Glama MCP server score](https://glama.ai/mcp/servers/Raul12-bit/vibecheck-mcp/badges/score.svg)](https://glama.ai/mcp/servers/Raul12-bit/vibecheck-mcp)

[**Website**](https://vibecheck-mcp.vercel.app) ·
[**Quick start**](#quick-start) ·
[**What it checks**](#what-it-checks) ·
[**CLI reference**](#cli-reference) ·
[**MCP tools**](#mcp-tools) ·
[**Privacy**](#privacy-and-limits)

</div>

> [!IMPORTANT]
> **100% local and private.** Your code never leaves your machine: no network calls, no
> telemetry, no account. Secrets are masked in every output.

---

## Why

AI coding tools ship fast, and they ship the same mistakes: a `sk_live_` key in a client
component, a Supabase table without Row Level Security, an `/api/chat` route that lets
anyone burn your OpenAI bill, a Stripe webhook that trusts any POST.

`vibecheck-mcp` finds them in seconds, tells you exactly where (`file:line`), and hands
you a fix.

## How it works

| | Step | What happens |
|:-:|---|---|
| **1** | **Scan** | Static analysis of your source text. Reports a score from 0 to 100 and every finding with `file:line`, a masked snippet and a fix hint. |
| **2** | **Fix** | Copy the generated **fix prompt** into Claude Code, Cursor or any coding agent. In Claude Code, `/vibecheck` also reviews auth, billing and IDOR logic and returns exact patches. |
| **3** | **Re-scan** | Run the scan again, watch the score climb, commit the badge. |

## Quick start

Requires **Node.js 18 or newer**.

<table>
<tr>
<td width="50%" valign="top">

**Claude Code**<br>
<sub>scan, deep business-logic review, exact patches</sub>

```bash
# register the MCP server
claude mcp add vibecheck -- npx -y @rvlx_rn/vibecheck-mcp

# add the /vibecheck skill to this project
npx @rvlx_rn/vibecheck-mcp init
```

Then type **`/vibecheck`** in Claude Code (or `/vibecheck apps/web` for one app in a monorepo).
The skill also works before the server is registered: it falls back to the CLI.

</td>
<td width="50%" valign="top">

**Standalone CLI**<br>
<sub>any editor, any CI</sub>

```bash
npx @rvlx_rn/vibecheck-mcp scan
```

Scans the current directory and exits with a non-zero code when it finds a CRITICAL issue.

</td>
</tr>
</table>

<details>
<summary>Team config and native Windows</summary>

<br>

- A committed project config for the whole team: `npx @rvlx_rn/vibecheck-mcp init --mcp` writes `.mcp.json` and keeps any other servers in it.
- On native Windows, if the server does not start, register it through `cmd`:
  `claude mcp add vibecheck -- cmd /c npx -y @rvlx_rn/vibecheck-mcp`

</details>

## What you will see

This is the real output of v1.0.1 on a small demo project, trimmed to three of its eight findings.

```text
$ npx @rvlx_rn/vibecheck-mcp scan

  vibecheck v1.0.1  ·  ~/code/my-saas

  Vibe-Check Score  0/100   Grade F
  ░░░░░░░░░░░░░░░░░░░░
  4 critical · 2 high · 2 medium · 0 low   5 files scanned in 12 ms

   CRITICAL  4 ───────────────────────────────────

  ● src/lib/stripe.ts:2  secrets/stripe-live-key
    Stripe live secret/restricted key hardcoded in source.
    │ export const stripe = new Stripe("sk_live_****N2bQ");
    fix › Roll the key immediately in the Stripe Dashboard (Developers → API keys) and
          load it from a server-only env var (STRIPE_SECRET_KEY).

  ● app/api/stripe/webhook/route.ts:3  payments/stripe-webhook-unverified
    Stripe webhook handler never verifies the signature — anyone can POST a fake
    `checkout.session.completed` and get paid features for free.
    │ if (event.type === "checkout.session.completed") { /* grant access */ }
    fix › Read the raw body (`await req.text()`), then `stripe.webhooks.constructEvent(...)`
          and return 400 on failure.

  ● supabase/migrations/001_init.sql:1  supabase/rls-disabled
    Table public.profiles never gets `ENABLE ROW LEVEL SECURITY` — anyone with the
    public anon key can read and write it through the Supabase API.
    │ create table public.profiles (id uuid primary key, email text);
    fix › Add `alter table public.profiles enable row level security;` in a migration,
          then add owner-scoped policies (e.g. `using (auth.uid() = user_id)`).
```

The full secret is never printed: only `prefix + **** + last 4`.

## What it checks

| Area | What gets flagged | Severity |
|---|---|---|
| **Secrets** | Hardcoded OpenAI, Anthropic, Stripe live/restricted and webhook secrets, Supabase `service_role` / `sb_secret_` keys, AWS keys, GitHub tokens, private keys; `.env*` files not covered by `.gitignore` | CRITICAL – LOW |
| **Supabase RLS** | `public` tables never given `ENABLE ROW LEVEL SECURITY` (tracked across all migrations, in order); `USING (true)` / `WITH CHECK (true)` policies for `anon` / `authenticated`; service-role key in client code | CRITICAL – MEDIUM |
| **`NEXT_PUBLIC_` leaks** | Secret-looking `NEXT_PUBLIC_*` variables in env files and code (they are bundled into the browser) | CRITICAL – MEDIUM |
| **Next.js routes** | `app/**/route.ts` and `pages/api/**` handlers that read or write data without an auth check or rate limit; `dangerouslySetInnerHTML`, `eval`, `new Function` | HIGH – LOW |
| **Stripe webhooks** | Handlers without `stripe.webhooks.constructEvent` (forgeable payments); signature checked against a parsed body | CRITICAL – MEDIUM |
| **AI API guards** | Routes and server actions calling OpenAI, Anthropic or the AI SDK without auth, rate limiting or an output-token cap | HIGH – MEDIUM |
| **CORS** | `Access-Control-Allow-Origin: *` or reflected origins, especially combined with credentials | HIGH – LOW |

### Score

```text
score = 100 − (25 × CRITICAL + 15 × HIGH + 7 × MEDIUM + 2 × LOW)     clamped to 0–100
```

| Grade | A | B | C | D | F |
|---|:-:|:-:|:-:|:-:|:-:|
| **Score** | ≥ 90 | ≥ 80 | ≥ 70 | ≥ 60 | < 60 |

## The fix-prompt workflow

Do not fix findings by hand. Hand them to your agent, with guardrails:

```bash
npx @rvlx_rn/vibecheck-mcp scan --markdown --badge
```

This writes two files into your project:

| File | Contents |
|---|---|
| `VIBECHECK_REPORT.md` | Score, findings grouped by severity, masked snippets and a **Fix prompt** block at the end. |
| `vibecheck-badge.svg` | A `Vibe-Checked \| XX/100` badge for your README. |

<img src="https://raw.githubusercontent.com/Raul12-bit/vibecheck-mcp/main/docs/assets/badge-sample.svg" alt="Vibe-Checked: 94/100 badge" height="20">

Copy the fix prompt into Claude Code, Cursor or any coding agent:

```text
vibecheck-mcp scanned this project and scored it 0/100 (grade F).
Fix the issues below, most severe first. For each one: open the file, confirm the issue is real
(say so if it is a false positive), then apply the smallest correct change.

1. [CRITICAL] .env.local:1 (nextjs/public-secret-env)
   Problem: NEXT_PUBLIC_OPENAI_API_KEY is inlined into the client JavaScript bundle ...
   Suggested fix: Rename it without the NEXT_PUBLIC_ prefix, read it only in server code ...
2. [CRITICAL] app/api/stripe/webhook/route.ts:3 (payments/stripe-webhook-unverified)
   ...

Rules:
- Never print, reconstruct or move a secret value. Reference secrets only by env var name.
- A leaked key must be rotated by me in the provider dashboard; remove it from code and tell me which keys to rotate.
- Keep server-only secrets out of NEXT_PUBLIC_/VITE_ variables and client components.
- Do not change unrelated code. Show a short summary of every change when done.
- Afterwards, re-run `npx @rvlx_rn/vibecheck-mcp scan` to confirm the score improved.
```

Generated files are skipped by later scans, so they never affect your score.

### Deeper review in Claude Code

`/vibecheck` goes further than the static checks. It runs the scan, pulls sanitized
excerpts of your webhooks, middleware, API routes and migrations, reviews auth, billing
and IDOR logic, and returns a prioritized plan with exact `diff` patches.

## CLI reference

The package is published as `@rvlx_rn/vibecheck-mcp`; the command it installs is
`vibecheck-mcp`. Use `npx @rvlx_rn/vibecheck-mcp <command>`, or install it once with
`npm i -g @rvlx_rn/vibecheck-mcp` and run `vibecheck-mcp <command>`.

| Command | Description |
|---|---|
| `vibecheck-mcp` | Start the MCP server on stdio (used by Claude Code). |
| `vibecheck-mcp scan [path]` | Scan a project. The default is the current directory. |
| `vibecheck-mcp init` | Install `.claude/skills/vibecheck/SKILL.md`. |
| `vibecheck-mcp --help` · `--version` | Usage and version. |

| Option | For | Effect |
|---|---|---|
| `--json` | `scan` | Full result as JSON on stdout; status lines go to stderr. |
| `--markdown` | `scan` | Write `VIBECHECK_REPORT.md` into the project. |
| `--badge` | `scan` | Write `vibecheck-badge.svg` into the project. |
| `--no-color` | `scan` | Disable colors. `NO_COLOR` and non-TTY output are honoured too. |
| `--mcp` | `init` | Create or merge `.mcp.json`; other servers are kept. |
| `--force` | `init` | Replace files you edited; a `.bak` copy is kept. |

**Exit codes**

| Code | Meaning |
|:-:|---|
| `0` | No CRITICAL findings. |
| `1` | CRITICAL findings (`scan`), or a file left untouched (`init`). |
| `2` | Usage or runtime error. |

**In CI**, add `npx -y @rvlx_rn/vibecheck-mcp scan` as a step: it blocks a deploy that would ship a live key
(`-y` skips npx's install prompt in non-interactive shells).

## MCP tools

| Tool | Input | Returns |
|---|---|---|
| `scan_project` | `{ projectPath? }` | `score`, `grade`, severity `summary`, and `findings[]` with `file`, `line`, `maskedSnippet`, `remediationHint`. |
| `get_audit_context` | `{ projectPath?, maxFiles? = 15 }` | Ranked, sanitized, line-numbered excerpts (≤ 250 lines) of webhooks, middleware, API routes, server actions, Supabase setup and migrations. |
| `generate_badge` | `{ score, criticalCount, projectName? }` | An SVG badge and a two-line share text. |

All tools are read-only and never execute project code.

**Try it before installing.** The server is listed on
[Glama](https://glama.ai/mcp/servers/Raul12-bit/vibecheck-mcp): browse its tools, check its
quality score, or call it online with the [MCP Inspector](https://glama.ai/mcp/inspector).

## Privacy and limits

- **Local only.** Static analysis of source text. No network requests, no `npm install`,
  no execution of the scanned project. The deep review runs inside *your* Claude Code session.
- **Secrets stay masked.** Findings show `sk_live_****1a2b`; context sent to Claude shows
  `[REDACTED]`; `.env` files are never included in context. The Markdown report contains
  only the project's folder name, not its absolute path.
- **Skipped on purpose:** `node_modules`, `.git`, `.next`, `dist`, `build`, virtualenvs and
  similar output, lockfiles, binaries, symlinks and files over 1 MB.

> [!WARNING]
> **Heuristics, not proof.** Checks are pattern- and structure-based (comments and string
> literals are stripped where it matters), not full data-flow analysis. Expect occasional
> false positives, for example auth enforced by a helper the scanner does not recognise,
> and false negatives. A clean scan is not a security guarantee.

## Development

```bash
npm install
npm run build    # tsc → dist/
npm test         # node:test: scanner fixtures, CLI integration, hardening (ReDoS, symlinks, masking, MCP stdio)
npm run lint     # strict type-check of src + tests
node dist/index.js scan .
```

The [website](https://vibecheck-mcp.vercel.app) is a single static file,
[`docs/index.html`](docs/index.html), with its assets next to it in `docs/assets`.
It works on GitHub Pages (`/docs` folder), Vercel or Cloudflare Pages.

## Contributing and security

- Found a false positive or a missed issue? Open a
  [scanner-accuracy report](https://github.com/Raul12-bit/vibecheck-mcp/issues/new?template=false_positive.yml).
- To add a check, see [CONTRIBUTING.md](CONTRIBUTING.md).
- To report a vulnerability in vibecheck-mcp itself, privately, see [SECURITY.md](SECURITY.md).
- Release notes are in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE)
