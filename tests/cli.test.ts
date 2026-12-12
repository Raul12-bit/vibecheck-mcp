import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { parseArgs } from "../src/cli/args.js";
import { installMcpConfig, MCP_SERVER_ENTRY } from "../src/cli/init.js";
import { buildFixPrompt, fencedBlock, inlineCode, renderMarkdownReport } from "../src/report/markdown.js";
import { scanProject } from "../src/scanners/runner.js";
import { PACKAGE_NAME } from "../src/version.js";

// Compiled to build/tests/cli.test.js → the CLI entry is build/src/index.js.
const CLI = fileURLToPath(new URL("../src/index.js", import.meta.url));
const PKG = JSON.parse(readFileSync(fileURLToPath(new URL("../../package.json", import.meta.url)), "utf8")) as { name: string; version: string };
const MCP_ADD = `claude mcp add vibecheck -- npx -y ${PACKAGE_NAME}`;

// Assembled at runtime so this file never contains a matching secret (the repo scans itself).
const STRIPE_LIVE = "sk_" + "live_" + "Ab12Cd34Ef56Gh78Ij90Kl12";

const tempRoots: string[] = [];
after(() => {
  for (const dir of tempRoots) rmSync(dir, { recursive: true, force: true });
});

function project(files: Record<string, string>): string {
  const root = mkdtempSync(path.join(tmpdir(), "vibecheck-cli-"));
  tempRoots.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return root;
}

const VULNERABLE = {
  "src/lib/stripe.ts": `import Stripe from "stripe";\nexport const stripe = new Stripe("${STRIPE_LIVE}");\n`,
  "supabase/migrations/001_init.sql": "create table public.profiles (id uuid primary key, email text);\n",
};

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function cli(args: string[], cwd?: string): Run {
  const env: NodeJS.ProcessEnv = { ...process.env, NO_COLOR: "1" };
  delete env["FORCE_COLOR"];
  const r = spawnSync(process.execPath, [CLI, ...args], { cwd, env, encoding: "utf8", input: "" });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

describe("cli: argument parsing", () => {
  it("separates known flags, unknown flags and positionals", () => {
    const parsed = parseArgs(["./app", "--json", "--jsn", "-h", "--", "--not-a-flag"], [
      { name: "json" },
      { name: "help", short: "h" },
    ]);
    assert.deepEqual([...parsed.flags].sort(), ["help", "json"]);
    assert.deepEqual(parsed.unknown, ["--jsn"]);
    assert.deepEqual(parsed.positionals, ["./app", "--not-a-flag"]);
  });
});

describe("cli: package identity", () => {
  it("uses the package.json name everywhere the CLI tells users to run npx", () => {
    assert.equal(PACKAGE_NAME, PKG.name, "src/version.ts PACKAGE_NAME must match package.json name");
  });
});

describe("cli: help and version", () => {
  it("prints usage with examples and exits 0", () => {
    const r = cli(["--help"]);
    assert.equal(r.status, 0);
    assert.match(r.stdout, /Usage/);
    assert.match(r.stdout, /--markdown/);
    assert.match(r.stdout, /Examples/);
    assert.ok(r.stdout.includes(MCP_ADD));
    assert.doesNotMatch(r.stdout, /\x1b\[/, "NO_COLOR must disable ANSI codes");
  });

  it("prints the package version", () => {
    for (const flag of ["--version", "-v"]) {
      const r = cli([flag]);
      assert.equal(r.status, 0);
      assert.equal(r.stdout.trim(), PKG.version);
    }
  });

  it("rejects unknown commands and options with exit code 2", () => {
    assert.equal(cli(["scna"]).status, 2);
    const r = cli(["scan", ".", "--jsno"]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /Unknown option: --jsno/);
  });
});

describe("cli: scan", () => {
  it("handles an empty, non-Next.js project without crashing", () => {
    const empty = cli(["scan", project({})]);
    assert.equal(empty.status, 0);
    assert.match(empty.stdout, /100\/100/);

    const python = cli(["scan", project({ "main.py": "print('hello')\n", "README.md": "# tool\n" })]);
    assert.equal(python.status, 0);
    assert.match(python.stdout, /No issues found/);
  });

  it("exits 2 with a readable message for a missing path", () => {
    const r = cli(["scan", path.join(project({}), "does-not-exist")]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /does not exist/);
    assert.equal(r.stdout, "");
  });

  it("prints grouped findings with file:line, masked secret and fix hint; exits 1 on CRITICAL", () => {
    const r = cli(["scan", project(VULNERABLE)]);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /Vibe-Check Score\s+50\/100\s+Grade F/);
    assert.match(r.stdout, / CRITICAL /);
    assert.match(r.stdout, /src\/lib\/stripe\.ts:2/);
    assert.match(r.stdout, /sk_live_\*\*\*\*Kl12/);
    assert.match(r.stdout, /fix › /);
    assert.ok(!r.stdout.includes(STRIPE_LIVE), "full secret must never be printed");
  });

  it("--json writes only valid JSON to stdout", () => {
    const root = project(VULNERABLE);
    const r = cli(["scan", root, "--json"]);
    assert.equal(r.status, 1);
    const parsed = JSON.parse(r.stdout) as { score: number; grade: string; summary: { CRITICAL: number }; findings: unknown[] };
    assert.equal(parsed.score, 50);
    assert.equal(parsed.grade, "F");
    assert.equal(parsed.summary.CRITICAL, 2);
    assert.ok(!r.stdout.includes(STRIPE_LIVE));
  });

  it("--markdown --badge write files into the project and do not affect the next scan", () => {
    const root = project(VULNERABLE);
    const r = cli(["scan", root, "--markdown", "--badge", "--json"]);
    assert.equal(r.status, 1);
    JSON.parse(r.stdout); // status lines went to stderr
    assert.match(r.stderr, /Wrote report/);

    const report = readFileSync(path.join(root, "VIBECHECK_REPORT.md"), "utf8");
    assert.match(report, /^# Vibe-Check Report/);
    assert.match(report, /\*\*Score:\*\* 50\/100/);
    assert.match(report, /!\[Vibe-Checked 50\/100\]\(\.\/vibecheck-badge\.svg\)/);
    assert.match(report, /## Fix prompt/);
    assert.ok(!report.includes(STRIPE_LIVE));
    assert.ok(!report.includes(root), "shareable report must not contain the absolute path");

    const badge = readFileSync(path.join(root, "vibecheck-badge.svg"), "utf8");
    assert.match(badge, /^<svg[^>]+>.*50\/100.*<\/svg>\n$/s);

    const again = JSON.parse(cli(["scan", root, "--json"]).stdout) as { score: number; stats: { filesSkipped: number } };
    assert.equal(again.score, 50);
    assert.equal(again.stats.filesSkipped, 2);
  });
});

describe("cli: init", () => {
  it("installs the skill and prints next steps", () => {
    const cwd = project({});
    const r = cli(["init"], cwd);
    assert.equal(r.status, 0);
    assert.ok(existsSync(path.join(cwd, ".claude", "skills", "vibecheck", "SKILL.md")));
    assert.ok(!existsSync(path.join(cwd, ".mcp.json")), ".mcp.json is opt-in");
    assert.match(r.stdout, /\/vibecheck/);
    assert.ok(r.stdout.includes(MCP_ADD));
  });

  it("--mcp creates .mcp.json with the exact server entry", () => {
    const cwd = project({});
    const r = cli(["init", "--mcp"], cwd);
    assert.equal(r.status, 0);
    const config = JSON.parse(readFileSync(path.join(cwd, ".mcp.json"), "utf8")) as unknown;
    assert.deepEqual(config, { mcpServers: { vibecheck: { command: "npx", args: ["-y", PKG.name] } } });
    assert.equal(cli(["init", "--mcp"], cwd).status, 0, "re-running is idempotent");
  });

  it("keeps a modified skill when not interactive, and replaces it (with backup) on --force", () => {
    const cwd = project({});
    cli(["init"], cwd);
    const target = path.join(cwd, ".claude", "skills", "vibecheck", "SKILL.md");
    writeFileSync(target, "my edits");
    const kept = cli(["init"], cwd);
    assert.equal(kept.status, 1);
    assert.equal(readFileSync(target, "utf8"), "my edits");

    const forced = cli(["init", "--force"], cwd);
    assert.equal(forced.status, 0);
    assert.equal(readFileSync(`${target}.bak`, "utf8"), "my edits");
    assert.match(readFileSync(target, "utf8"), /name: vibecheck/);
  });
});

describe("init: .mcp.json merging", () => {
  it("adds the server while preserving other servers and keys", () => {
    const cwd = project({
      ".mcp.json": JSON.stringify({ mcpServers: { other: { command: "node", args: ["x.js"] } }, extra: 1 }),
    });
    assert.equal(installMcpConfig(cwd).status, "added");
    const config = JSON.parse(readFileSync(path.join(cwd, ".mcp.json"), "utf8")) as Record<string, unknown>;
    assert.deepEqual(config, {
      mcpServers: { other: { command: "node", args: ["x.js"] }, vibecheck: MCP_SERVER_ENTRY },
      extra: 1,
    });
    assert.equal(installMcpConfig(cwd).status, "unchanged");
  });

  it("never overwrites invalid JSON or a customised entry without force", () => {
    const broken = project({ ".mcp.json": "{ not json" });
    assert.equal(installMcpConfig(broken).status, "invalid");
    assert.equal(readFileSync(path.join(broken, ".mcp.json"), "utf8"), "{ not json");

    const custom = project({ ".mcp.json": JSON.stringify({ mcpServers: { vibecheck: { command: "node", args: ["local.js"] } } }) });
    assert.equal(installMcpConfig(custom).status, "exists");
    const forced = installMcpConfig(custom, true);
    assert.equal(forced.status, "updated");
    assert.ok(existsSync(path.join(custom, ".mcp.json.bak")));
  });
});

describe("markdown report", () => {
  it("escapes backticks in code spans and fences", () => {
    assert.equal(inlineCode("a`b"), "``a`b``");
    assert.equal(inlineCode("`x`"), "`` `x` ``");
    assert.match(fencedBlock("const s = ```;"), /^````\n/);
  });

  it("renders a clean report for a project without findings", () => {
    const result = scanProject(project({ "index.ts": "export const x = 1;\n" }));
    const md = renderMarkdownReport(result, { date: new Date("2026-01-02T00:00:00Z") });
    assert.match(md, /\*\*Score:\*\* 100\/100 · \*\*Grade:\*\* A · \*\*Date:\*\* 2026-01-02/);
    assert.match(md, /No issues found/);
    assert.match(buildFixPrompt(result), /found no issues/);
  });
});
