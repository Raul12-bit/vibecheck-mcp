# Contributing

Thanks for helping make vibe-coded apps safer! Bug reports, false-positive reports and
new checks are all welcome.

## Development setup

```bash
git clone https://github.com/Raul12-bit/vibecheck-mcp.git
cd vibecheck-mcp
npm install
npm run build      # tsc → dist/
npm test           # scanner fixtures + CLI integration tests
npm run lint       # strict type-check of src + tests
node dist/index.js scan ./some-project
```

Node.js 18 or newer is required.

## Ground rules

- **No real secrets anywhere** — not in code, tests, fixtures or issues. Tests assemble
  fake keys at runtime (`"sk_" + "live_" + ...`) so the repository can scan itself cleanly;
  CI runs `vibecheck-mcp scan .` on every push.
- **No network calls and no code execution** in scanners. They read source text only.
- **Every finding must stay masked.** Snippets go through `sanitizeSnippet` /
  `maskSecretInLine`; add a test asserting the full secret never appears in output.
- **No new runtime dependencies** without discussing it in an issue first.

## Adding or changing a check

1. Add the rule to the relevant scanner in `src/scanners/` with a stable `ruleId`
   (`category/short-name`), a severity, a one-sentence message and a one-line fix hint.
2. Add a positive **and** a negative test in `tests/scanners.test.ts` (it should fire on
   the vulnerable pattern and stay quiet on the safe one).
3. If it fixes a false positive, add the real-world snippet that triggered it as a
   regression case.
4. Update the "What it checks" table in `README.md` if the user-visible scope changed.

## Pull requests

Keep PRs focused, describe the user-visible change, and make sure `npm test` and
`npm run lint` pass. Add an entry under an `Unreleased` heading in `CHANGELOG.md`.
