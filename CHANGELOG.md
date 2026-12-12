# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the
project uses [Semantic Versioning](https://semver.org/).

## [1.0.3] — 2026-12-13

### Added
- Listed in the official MCP Registry as `io.github.Raul12-bit/vibecheck-mcp`:
  `package.json` carries the `mcpName` ownership marker and the repo ships `server.json`.

## [1.0.2] — 2026-12-12

### Security
- Scanning is linear-time on hostile input. Several regexes were quadratic on crafted
  files (e.g. `eyJ-eyJ-…`, `KEY KEY …`, blank-line runs, `create policy … to to to …`,
  unclosed `import {` / `export {`, `(/[(/[…`): a 1 MB file could stall `scan` or
  `get_audit_context` for minutes. JWT detection, secret/env/URL-credential redaction,
  SQL policy parsing and the JS lexer were rewritten to run in linear time.
- A private key split into string literals (`["-----BEGIN…", "MIIE…"].join("\n")`) is now
  detected by `scan` and redacted from `get_audit_context`; before, its key material was
  shown in clear. Redacted key blocks keep their line count, so excerpt line numbers stay
  correct.
- `scan --markdown/--badge` and `init` refuse to write through a symlink planted at the
  target path (a cloned repo could ship `vibecheck-badge.svg -> ~/.bashrc`).
- `.gitignore` files are only read when they are regular files.

### Changed
- `/vibecheck` skill: works before the MCP server is registered (the `npx … scan --json`
  fallback is pre-approved in `allowed-tools`, and exit code 1 is explained as "CRITICAL
  findings", not a failure); gathers context with Glob/Read when `get_audit_context` is
  unavailable; accepts a path (`/vibecheck apps/web`) and always passes absolute paths;
  handles tool errors and projects without web code. The report template no longer breaks
  its own Markdown (an inner `diff` fence closed the outer block).
- Tests check the skill against the real server: every tool it names exists and is
  pre-approved, the package name is right and the report template is one code block.
- README and landing page use `npx -y` for CI, where npx cannot prompt.

### Fixed
- `get_audit_context` skips minified bundles (they are still scanned for keys).
- Landing page: absolute `og:image`/`og:url`, `canonical`, Twitter card tags, image
  size and alt text; fixed the README anchor link; the design kit's placeholder check no
  longer draws red outlines around literal terminal output (`[REDACTED]`); install
  commands no longer wrap inside `--` on phones.

## [1.0.1] — 2026-12-12

### Changed
- Package metadata now points to the GitHub repository (`repository`, `homepage`, `bugs`),
  so npm shows the source link, and the README badge image loads on npmjs.com.
- README: npm / CI / Node / license badges, contributing and security sections.

### Added
- `SECURITY.md`, `CONTRIBUTING.md`, issue templates (bug, scanner false positive) and a
  pull-request template.

## [1.0.0] — 2026-12-12

First public release, published to npm as `@rvlx_rn/vibecheck-mcp`.

### Added
- `scan [path]` with `--json`, `--markdown` (`VIBECHECK_REPORT.md` with a ready-to-paste
  fix prompt), `--badge` (`vibecheck-badge.svg`) and `--no-color`; findings grouped by
  severity with `file:line`, masked snippet and fix hint.
- `init` installs the `/vibecheck` Claude Code skill; `init --mcp` creates or merges
  `.mcp.json` without touching other servers; `--force` keeps a `.bak` copy.
- `--help` with examples and `--version`.
- MCP server tools: `scan_project`, `get_audit_context`, `generate_badge`.
- Scanners for leaked secrets, Supabase RLS, Next.js `NEXT_PUBLIC_` leaks and
  unauthenticated routes, Stripe webhook verification, AI route guards and CORS.
- CI on Node 18/20/22/24 (Ubuntu) plus Windows and macOS.

[1.0.3]: https://github.com/Raul12-bit/vibecheck-mcp/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/Raul12-bit/vibecheck-mcp/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/Raul12-bit/vibecheck-mcp/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Raul12-bit/vibecheck-mcp/releases/tag/v1.0.0
