# Security policy

vibecheck-mcp is a security tool, so we hold it to a high bar: it must never leak the
secrets it finds, never execute the code it scans and never make network calls.

## Reporting a vulnerability

Please **do not open a public issue** for security problems in vibecheck-mcp itself
(for example: a secret printed unmasked, a path that escapes the project root, or code
execution while scanning).

Report it privately through
[GitHub Security Advisories](https://github.com/Raul12-bit/vibecheck-mcp/security/advisories/new).
Include the version (`npx @rvlx_rn/vibecheck-mcp --version`), your OS and Node.js version,
and a minimal project that reproduces the issue — with **fake** secrets only.

You can expect a first response within 7 days. Fixes are released as a patch version and
credited in the changelog unless you prefer to stay anonymous.

## Supported versions

Only the latest published version receives security fixes.

## Scope

Findings that vibecheck-mcp *reports* in your own project (a leaked key, missing RLS…)
are not vulnerabilities in vibecheck-mcp — fix them in your project. If a check is wrong,
open a [false-positive report](https://github.com/Raul12-bit/vibecheck-mcp/issues/new?template=false_positive.yml).
