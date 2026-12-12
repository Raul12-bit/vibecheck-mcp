/**
 * Pre-launch hardening: MCP stdio hygiene, linear-time scanning of hostile
 * input, secret masking on every output path, symlink safety, safe config merges.
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

import { installMcpConfig, installSkill, MCP_SERVER_ENTRY, MCP_SERVER_NAME } from "../src/cli/init.js";
import { getAuditContext } from "../src/context.js";
import { renderMarkdownReport } from "../src/report/markdown.js";
import { scanProject } from "../src/scanners/runner.js";
import { createServer } from "../src/server.js";
import { stripCode } from "../src/utils/code.js";
import { collectFiles, writeOwnFile } from "../src/utils/files.js";
import { sanitize, sanitizeSnippet } from "../src/utils/sanitizer.js";
import { findJwts, SECRET_PATTERNS } from "../src/utils/secretPatterns.js";
import { PACKAGE_NAME } from "../src/version.js";

const CLI = fileURLToPath(new URL("../src/index.js", import.meta.url));

// Assembled at runtime so this file never contains a matching secret (the repo scans itself).
const BODY = "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78St90";
const STRIPE_LIVE = "sk_" + "live_" + BODY.slice(0, 24);
const PEM_HEADER = "-----BEGIN " + "PRIVATE KEY-----";
const PEM_FOOTER = "-----END " + "PRIVATE KEY-----";
const PEM_LINE_1 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
const PEM_LINE_2 = "MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu";
const b64url = (obj: object): string => Buffer.from(JSON.stringify(obj)).toString("base64url");
const JWT = `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url({ role: "service_role", ref: "abcdefghijklmnop" })}.${BODY.slice(0, 30)}`;

const tempRoots: string[] = [];
after(() => {
  for (const dir of tempRoots) rmSync(dir, { recursive: true, force: true });
});

function tempDir(prefix = "vibecheck-hard-"): string {
  const dir = mkdtempSync(path.join(tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
}

function project(files: Record<string, string>): string {
  const root = tempDir();
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return root;
}

/** File symlinks need admin / developer mode on Windows: report instead of failing. */
function trySymlink(target: string, link: string, type: "file" | "junction"): boolean {
  try {
    symlinkSync(target, link, type);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "EPERM") return false;
    throw err;
  }
}

function timed<T>(fn: () => T): { value: T; ms: number } {
  const start = performance.now();
  const value = fn();
  return { value, ms: performance.now() - start };
}

// ---------------------------------------------------------------------------

describe("MCP stdio server", () => {
  it("answers initialize, tools/list and tools/call with nothing but JSON-RPC frames on stdout", async () => {
    const root = project({ "src/k.ts": `export const k = "${STRIPE_LIVE}";\n` });
    const child = spawn(process.execPath, [CLI], { cwd: root, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (d: string) => (stdout += d));
    child.stderr.setEncoding("utf8").on("data", (d: string) => (stderr += d));
    const send = (msg: object): void => void child.stdin.write(`${JSON.stringify(msg)}\n`);
    const frames = (): Record<string, unknown>[] =>
      stdout
        .split("\n")
        .filter((l) => l.trim() !== "")
        .map((l) => JSON.parse(l) as Record<string, unknown>);
    const waitFor = async (id: number): Promise<void> => {
      const deadline = Date.now() + 15_000;
      while (Date.now() < deadline) {
        if (stdout.split("\n").some((l) => l.includes(`"id":${id}`))) return;
        await new Promise((r) => setTimeout(r, 20));
      }
      throw new Error(`no response to id ${id}; stdout=${stdout} stderr=${stderr}`);
    };

    try {
      send({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } },
      });
      await waitFor(1);
      send({ jsonrpc: "2.0", method: "notifications/initialized" });
      send({ jsonrpc: "2.0", id: 2, method: "tools/list" });
      await waitFor(2);
      send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "scan_project", arguments: { projectPath: root } } });
      await waitFor(3);
      send({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "get_audit_context", arguments: { projectPath: root } } });
      await waitFor(4);
    } finally {
      child.kill();
    }

    const all = frames(); // throws if any stdout line is not JSON
    for (const f of all) assert.equal(f["jsonrpc"], "2.0");
    const init = all.find((f) => f["id"] === 1) as { result: { serverInfo: { name: string } } };
    assert.equal(init.result.serverInfo.name, "vibecheck");
    assert.ok(!stdout.includes(STRIPE_LIVE), "raw secret on the MCP channel");
    assert.match(stderr, /running on stdio/, "diagnostics belong on stderr");
  });
});

// ---------------------------------------------------------------------------

describe("linear-time scanning of hostile input (ReDoS)", () => {
  const SIZE = 300_000;
  const rep = (s: string): string => s.repeat(Math.ceil(SIZE / s.length)).slice(0, SIZE);
  // Each of these took seconds to minutes before the regexes were made linear.
  const BUDGET_MS = 2_000;

  it("sanitize, snippets and secret patterns stay fast on 300 KB single lines", { timeout: 60_000 }, () => {
    const inputs = ["token", "secret_", "KEY", "eyJ-", "a.", "\n", "(/[", 'apiKey="', "eyJ" + "a".repeat(12) + ".eyJ"];
    for (const unit of inputs) {
      const text = rep(unit);
      for (const [name, fn] of [
        ["sanitize", () => sanitize(text)],
        ["sanitizeSnippet", () => sanitizeSnippet(text)],
        ["stripCode", () => stripCode(text)],
        ["patterns", () => SECRET_PATTERNS.forEach((p) => [...p.find(text)])],
      ] as [string, () => unknown][]) {
        const { ms } = timed(fn);
        assert.ok(ms < BUDGET_MS, `${name} took ${Math.round(ms)} ms on ${JSON.stringify(unit)}×`);
      }
    }
  });

  it("scan_project and get_audit_context stay fast on hostile source and SQL files", { timeout: 60_000 }, () => {
    const cases: Record<string, string> = {
      "app/api/a/route.ts": rep("export {\n"),
      "app/api/b/route.ts": rep("import {\n"),
      "app/api/c/route.ts": "a\n" + rep("\n"),
      "app/api/d/route.ts": rep("x=(/[" + "(/[".repeat(300) + "\n"),
      "supabase/migrations/1.sql": "create policy p on t " + rep("to ") + "(true)",
      "supabase/migrations/2.sql": rep('create table "'),
      "public/bundle.js": rep("eyJ-"),
    };
    for (const [file, content] of Object.entries(cases)) {
      const root = project({ [file]: content });
      const scan = timed(() => scanProject(root));
      const context = timed(() => getAuditContext(root));
      assert.ok(scan.ms < BUDGET_MS, `scan_project took ${Math.round(scan.ms)} ms on ${file}`);
      assert.ok(context.ms < BUDGET_MS, `get_audit_context took ${Math.round(context.ms)} ms on ${file}`);
    }
  });

  it("findJwts returns exactly what the reference JWT regex matches", () => {
    const reference = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
    const pieces = ["eyJ", "abcdefghij", "-", ".", "_", " ", "x", "0123", '"', "eyJabcdefghijk"];
    let seed = 42;
    const random = (n: number): number => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed % n;
    };
    for (let i = 0; i < 3000; i++) {
      let text = "";
      const len = 1 + random(40);
      for (let j = 0; j < len; j++) text += pieces[random(pieces.length)];
      const expected = [...text.matchAll(reference)].map((m) => ({ index: m.index, value: m[0] }));
      assert.deepEqual(findJwts(text), expected, `mismatch on ${JSON.stringify(text)}`);
    }
  });
});

// ---------------------------------------------------------------------------

describe("secret masking on every output path", () => {
  const PEM_IN_LITERALS = [
    "const privateKey = [",
    `  "${PEM_HEADER}",`,
    `  "${PEM_LINE_1}",`,
    `  "${PEM_LINE_2}",`,
    `  "${PEM_FOOTER}",`,
    '].join("\\n");',
    "export async function POST() { return Response.json({ ok: true }); }",
  ].join("\n");

  it("detects and redacts a private key split into string literals, keeping line numbers", () => {
    const root = project({
      "app/api/sign/route.ts": PEM_IN_LITERALS,
      "src/env.ts": `export const token = "${JWT}";\nexport const key = "${STRIPE_LIVE}";\n`,
    });
    const result = scanProject(root);
    assert.ok(result.findings.some((f) => f.ruleId === "secrets/private-key" && f.file === "app/api/sign/route.ts"));

    const context = getAuditContext(root);
    const md = renderMarkdownReport(result);
    const json = JSON.stringify(result);
    const serialized = [JSON.stringify(context), md, json];
    for (const out of serialized) {
      for (const secret of [PEM_LINE_1, PEM_LINE_2, JWT, STRIPE_LIVE]) {
        assert.ok(!out.includes(secret), `leaked ${secret.slice(0, 12)}…`);
      }
    }
    const excerpt = context.files.find((f) => f.path === "app/api/sign/route.ts");
    assert.ok(excerpt, "route excerpt included");
    assert.equal(excerpt.totalLines, PEM_IN_LITERALS.split("\n").length, "redaction must not shift line numbers");
    assert.match(excerpt.content, /7 \| export async function POST/);
  });

  it("still ignores code that only compares against the PEM header", () => {
    const root = project({ "src/pem.ts": `export const isPem = (s: string) => s.startsWith("${PEM_HEADER}");\n` });
    assert.equal(scanProject(root).findings.length, 0);
  });

  it("redacts secret assignments, env lines and URL credentials with the rewritten linear regexes", () => {
    const input = [
      `const stripeSecretKey = "plain-secret-value-1";`,
      `config.password = 'hunter2hunter2';`,
      `{ "x-api-key": "abcdef123456" }`,
      `  export DB_PASSWORD = supersecret`,
      `const db = "x+postgres://admin:pa55word@db:5432/app";`,
      `const label = "not a secret at all";`,
    ].join("\n");
    const out = sanitize(input);
    for (const secret of ["plain-secret-value-1", "hunter2hunter2", "abcdef123456", "supersecret", "pa55word"]) {
      assert.ok(!out.includes(secret), `not redacted: ${secret}`);
    }
    assert.match(out, /not a secret at all/, "non-secret assignments are kept");
    assert.match(out, /export DB_PASSWORD = \[REDACTED\]/);
  });
});

// ---------------------------------------------------------------------------

describe("symlink safety", () => {
  it("never follows directory links (junctions / symlinks) out of the project or into loops", () => {
    const outside = project({ "leak.ts": `export const k = "${STRIPE_LIVE}";\n` });
    const root = project({ "src/index.ts": "export const x = 1;\n" });
    assert.ok(trySymlink(outside, path.join(root, "linked-outside"), "junction"));
    assert.ok(trySymlink(root, path.join(root, "src", "loop"), "junction"));
    const walk = collectFiles(root);
    assert.deepEqual(
      walk.files.map((f) => f.relPath),
      ["src/index.ts"],
    );
    assert.equal(scanProject(root).summary.CRITICAL, 0);
  });

  it("never follows file symlinks out of the project", (t) => {
    const outside = project({ "leak.ts": `export const k = "${STRIPE_LIVE}";\n` });
    const root = project({ "src/index.ts": "export const x = 1;\n" });
    if (!trySymlink(path.join(outside, "leak.ts"), path.join(root, "src", "leak.ts"), "file")) {
      t.skip("creating file symlinks needs admin rights / developer mode on this Windows machine");
      return;
    }
    assert.deepEqual(
      collectFiles(root).files.map((f) => f.relPath),
      ["src/index.ts"],
    );
  });

  it("refuses to write a report or badge through a planted link", () => {
    const victimDir = tempDir();
    const victim = path.join(victimDir, "bashrc");
    writeFileSync(victim, "original");
    const root = project({ "index.ts": "export const x = 1;\n" });
    const badge = path.join(root, "vibecheck-badge.svg");
    // A file symlink is the real attack; a junction exercises the same refusal where symlinks need admin rights.
    if (!trySymlink(victim, badge, "file")) assert.ok(trySymlink(victimDir, badge, "junction"));

    const r = spawnSync(process.execPath, [CLI, "scan", root, "--badge", "--no-color"], { encoding: "utf8" });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /Refusing to write .*vibecheck-badge\.svg/);
    assert.equal(readFileSync(victim, "utf8"), "original");
    assert.ok(lstatSync(badge).isSymbolicLink(), "the link itself is left alone");
  });

  it("writeOwnFile creates new files exclusively and overwrites only regular files", () => {
    const dir = tempDir();
    const file = path.join(dir, "a.txt");
    writeOwnFile(file, "one");
    writeOwnFile(file, "two");
    assert.equal(readFileSync(file, "utf8"), "two");
    assert.throws(() => writeOwnFile(dir, "x"), /not a regular file/);
  });
});

// ---------------------------------------------------------------------------

describe("init --mcp: safe .mcp.json merging", () => {
  it("keeps every other server, nested option and top-level key byte-for-byte equivalent", () => {
    const existing = {
      $schema: "https://example.invalid/schema.json",
      mcpServers: {
        github: { type: "stdio", command: "npx", args: ["-y", "gh-mcp"], env: { GITHUB_TOKEN: "${GITHUB_TOKEN}" } },
        remote: { type: "http", url: "https://mcp.example.invalid/mcp", headers: { "X-Trace": "1" } },
      },
      inputs: [{ id: "a" }],
    };
    const cwd = project({ ".mcp.json": `﻿${JSON.stringify(existing, null, 4)}` });
    assert.equal(installMcpConfig(cwd).status, "added");
    const merged = JSON.parse(readFileSync(path.join(cwd, ".mcp.json"), "utf8")) as typeof existing & {
      mcpServers: Record<string, unknown>;
    };
    assert.deepEqual(merged, { ...existing, mcpServers: { ...existing.mcpServers, vibecheck: MCP_SERVER_ENTRY } });
    assert.deepEqual(Object.keys(merged), ["$schema", "mcpServers", "inputs"], "key order preserved");
    assert.ok(!existsSync(path.join(cwd, ".mcp.json.bak")), "no backup needed when nothing is replaced");
  });

  it("adds mcpServers to a config that has none, and treats an empty file as {}", () => {
    const noServers = project({ ".mcp.json": JSON.stringify({ other: true }) });
    assert.equal(installMcpConfig(noServers).status, "added");
    assert.deepEqual(JSON.parse(readFileSync(path.join(noServers, ".mcp.json"), "utf8")), {
      other: true,
      mcpServers: { vibecheck: MCP_SERVER_ENTRY },
    });
    const empty = project({ ".mcp.json": "  \n" });
    assert.equal(installMcpConfig(empty).status, "added");
  });

  it("leaves non-object configs untouched and backs up the exact original on --force", () => {
    for (const bad of ["[]", '{"mcpServers": []}', '{"mcpServers": "x"}', "// comment\n{}"]) {
      const cwd = project({ ".mcp.json": bad });
      assert.equal(installMcpConfig(cwd).status, "invalid", bad);
      assert.equal(readFileSync(path.join(cwd, ".mcp.json"), "utf8"), bad);
    }
    const original = `{\n\t"mcpServers": { "vibecheck": { "command": "node", "args": ["local.js"] } }\n}\n`;
    const cwd = project({ ".mcp.json": original });
    assert.equal(installMcpConfig(cwd, true).status, "updated");
    assert.equal(readFileSync(path.join(cwd, ".mcp.json.bak"), "utf8"), original);
  });

  it("refuses to write .mcp.json or the skill through a planted link", () => {
    const victimDir = tempDir();
    const cwd = project({});
    if (!trySymlink(path.join(victimDir, "x.json"), path.join(cwd, ".mcp.json"), "file")) {
      assert.ok(trySymlink(victimDir, path.join(cwd, ".mcp.json"), "junction"));
    }
    assert.throws(() => installMcpConfig(cwd), /Refusing to write|EISDIR|EEXIST/);
    assert.ok(!existsSync(path.join(victimDir, "x.json")));

    const skillDir = path.join(cwd, ".claude", "skills", "vibecheck");
    mkdirSync(skillDir, { recursive: true });
    if (!trySymlink(path.join(victimDir, "SKILL.md"), path.join(skillDir, "SKILL.md"), "file")) {
      assert.ok(trySymlink(victimDir, path.join(skillDir, "SKILL.md"), "junction"));
    }
    assert.throws(() => installSkill(cwd, true), /Refusing to write|EISDIR|EEXIST/);
    assert.ok(!existsSync(path.join(victimDir, "SKILL.md")));
  });
});

// ---------------------------------------------------------------------------

describe("edge-case projects", () => {
  it("scans non-JS projects and odd files without crashing", () => {
    const root = project({
      "main.py": "print('hi')\n",
      "README.md": "# hi\n",
      "data.bin": "\u0000\u0001\u0002",
      "empty.ts": "",
      "only-bom.ts": "﻿",
      "deep/a/b/c/d/e/f/g/h/i/j/k.ts": "export {}\n",
      "weird name with spaces & ünïcode.ts": "export const x = 1;\n",
    });
    const result = scanProject(root);
    assert.equal(result.errors.length, 0);
    assert.equal(result.score, 100);
    assert.ok(result.stats.filesScanned >= 5);
    assert.equal(getAuditContext(root).files.length, 0);
  });
});

// ---------------------------------------------------------------------------

describe("bundled /vibecheck skill", () => {
  const skillPath = fileURLToPath(new URL("../../skills/vibecheck/SKILL.md", import.meta.url));
  const skill = readFileSync(skillPath, "utf8");
  const frontmatter = /^---\n([\s\S]*?)\n---\n/.exec(skill)?.[1] ?? "";
  const field = (name: string): string => new RegExp(`^${name}:\\s*(.+)$`, "m").exec(frontmatter)?.[1]?.trim() ?? "";

  it("has the frontmatter Claude Code needs to load it as /vibecheck", () => {
    assert.ok(frontmatter, "frontmatter block");
    assert.equal(field("name"), "vibecheck");
    assert.ok(field("description").length > 50);
  });

  it("only names MCP tools the server really exposes, and pre-approves all of them", async () => {
    const server = createServer();
    const client = new Client({ name: "skill-test", version: "0.0.0" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(b), client.connect(a)]);
    try {
      const exposed = new Set((await client.listTools()).tools.map((t) => `mcp__${MCP_SERVER_NAME}__${t.name}`));
      const mentioned = new Set(skill.match(/mcp__[a-z_]+__[a-z_]+/g) ?? []);
      assert.ok(mentioned.size > 0);
      for (const tool of mentioned) assert.ok(exposed.has(tool), `skill references unknown tool ${tool}`);
      const allowed = field("allowed-tools");
      for (const tool of exposed) assert.ok(allowed.includes(tool), `${tool} missing from allowed-tools`);
      assert.ok(allowed.includes(`Bash(npx -y ${PACKAGE_NAME} scan:*)`), "CLI fallback must be pre-approved");
    } finally {
      await client.close();
      await server.close();
    }
  });

  it("uses the published package name everywhere and has balanced code fences", () => {
    for (const m of skill.matchAll(/npx(?: -y)? (@?[\w./-]+)/g)) assert.equal(m[1], PACKAGE_NAME);
    // CommonMark: a fence may be indented up to 3 spaces and is closed by a backtick run at least as long.
    // The report template must stay one block, with its indented ```diff examples inside it.
    const blocks: string[][] = [];
    let open: { len: number; lines: string[] } | null = null;
    for (const line of skill.split("\n")) {
      if (open === null) {
        const start = /^ {0,3}(`{3,})/.exec(line);
        if (start) open = { len: start[1]?.length ?? 3, lines: [] };
      } else if (new RegExp(`^ {0,3}\`{${open.len},}\\s*$`).test(line)) {
        blocks.push(open.lines);
        open = null;
      } else {
        open.lines.push(line);
      }
    }
    assert.equal(open, null, "unterminated code fence");
    const template = blocks.find((b) => b.some((l) => l.includes("Fix before deploy")));
    assert.ok(template, "report template block");
    assert.ok(template.some((l) => l.includes("What looks good")), "report template is cut short by an inner fence");
  });
});
