import { existsSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline/promises";
import { writeOwnFile } from "../utils/files.js";
import { findPackageFile, NPX_ARGS } from "../version.js";
import { parseArgs } from "./args.js";
import { c, setColorEnabled } from "./colors.js";
import { helpText, MCP_ADD_COMMAND, MCP_ADD_COMMAND_WINDOWS, NPX } from "./help.js";

export const MCP_SERVER_NAME = "vibecheck";
export const MCP_SERVER_ENTRY = { command: "npx", args: [...NPX_ARGS] } as const;

// --- skill -------------------------------------------------------------------

export type InstallResult =
  | { status: "installed" | "unchanged"; target: string }
  | { status: "updated"; target: string; backup: string }
  | { status: "exists"; target: string }
  | { status: "missing-source" };

export function skillTarget(cwd: string): string {
  return path.join(cwd, ".claude", "skills", "vibecheck", "SKILL.md");
}

/**
 * Copy the bundled skill into `<cwd>/.claude/skills/vibecheck/SKILL.md`.
 * A modified copy is only replaced when `force` is set, and a `.bak` is kept.
 */
export function installSkill(cwd: string, force = false): InstallResult {
  const source = findPackageFile(path.join("skills", "vibecheck", "SKILL.md"));
  if (!source) return { status: "missing-source" };
  const content = readFileSync(source, "utf8");
  const target = skillTarget(cwd);
  if (existsSync(target)) {
    const current = readFileSync(target, "utf8");
    if (current === content) return { status: "unchanged", target };
    if (!force) return { status: "exists", target };
    const backup = `${target}.bak`;
    writeOwnFile(backup, current);
    writeOwnFile(target, content);
    return { status: "updated", target, backup };
  }
  mkdirSync(path.dirname(target), { recursive: true });
  writeOwnFile(target, content);
  return { status: "installed", target };
}

// --- .mcp.json -----------------------------------------------------------------

export type McpConfigResult =
  | { status: "created" | "added" | "unchanged"; target: string }
  | { status: "updated"; target: string; backup: string }
  | { status: "exists"; target: string }
  | { status: "invalid"; target: string; reason: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function sameEntry(value: unknown): boolean {
  return JSON.stringify(value) === JSON.stringify(MCP_SERVER_ENTRY);
}

/**
 * Create `.mcp.json` or merge the vibecheck server into it. Other servers and
 * keys are preserved; an unparseable file is never touched.
 */
export function installMcpConfig(cwd: string, force = false): McpConfigResult {
  const target = path.join(cwd, ".mcp.json");
  if (!existsSync(target)) {
    const config = { mcpServers: { [MCP_SERVER_NAME]: MCP_SERVER_ENTRY } };
    writeOwnFile(target, `${JSON.stringify(config, null, 2)}\n`);
    return { status: "created", target };
  }

  const original = readFileSync(target, "utf8");
  const raw = original.replace(/^\uFEFF/, "");
  let parsed: unknown;
  try {
    parsed = raw.trim() === "" ? {} : JSON.parse(raw);
  } catch (err) {
    return { status: "invalid", target, reason: `not valid JSON (${(err as Error).message})` };
  }
  if (!isPlainObject(parsed)) return { status: "invalid", target, reason: "top level is not a JSON object" };
  const servers = parsed["mcpServers"] ?? {};
  if (!isPlainObject(servers)) return { status: "invalid", target, reason: '"mcpServers" is not an object' };

  const existing = servers[MCP_SERVER_NAME];
  if (existing !== undefined) {
    if (sameEntry(existing)) return { status: "unchanged", target };
    if (!force) return { status: "exists", target };
  }

  const next = { ...parsed, mcpServers: { ...servers, [MCP_SERVER_NAME]: MCP_SERVER_ENTRY } };
  const backup = `${target}.bak`;
  if (existing !== undefined) writeOwnFile(backup, original);
  writeOwnFile(target, `${JSON.stringify(next, null, 2)}\n`);
  return existing !== undefined ? { status: "updated", target, backup } : { status: "added", target };
}

// --- command -------------------------------------------------------------------

const INIT_FLAGS = [{ name: "mcp" }, { name: "force" }, { name: "no-color" }, { name: "help", short: "h" }] as const;

async function confirm(question: string): Promise<boolean> {
  if (!process.stdin.isTTY || !process.stdout.isTTY) return false;
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    const answer = await rl.question(`${question} ${c.gray("[y/N]")} `);
    return /^y(es)?$/i.test(answer.trim());
  } finally {
    rl.close();
  }
}

function rel(cwd: string, p: string): string {
  return path.relative(cwd, p) || p;
}

/**
 * `vibecheck-mcp init [--mcp] [--force]`.
 * Exit codes: 0 = done, 1 = a file was left untouched, 2 = usage/runtime error.
 */
export async function runInitCommand(argv: readonly string[], cwd: string = process.cwd()): Promise<number> {
  const args = parseArgs(argv, INIT_FLAGS);
  if (args.flags.has("no-color")) setColorEnabled(false);
  if (args.flags.has("help")) {
    process.stdout.write(helpText());
    return 0;
  }
  if (args.unknown.length > 0 || args.positionals.length > 0) {
    const what = args.unknown.length > 0 ? `Unknown option: ${args.unknown.join(", ")}` : `Unexpected argument: ${args.positionals[0]}`;
    process.stderr.write(`${c.red("error")} ${what}\nUsage: vibecheck-mcp init [--mcp] [--force]\n`);
    return 2;
  }
  const force = args.flags.has("force");
  let exitCode = 0;
  const say = (line: string): void => void process.stdout.write(`${line}\n`);

  try {
    // 1. Skill
    let skill = installSkill(cwd, force);
    if (skill.status === "exists" && (await confirm(`${rel(cwd, skill.target)} differs from the bundled skill. Overwrite it (a .bak copy is kept)?`))) {
      skill = installSkill(cwd, true);
    }
    switch (skill.status) {
      case "missing-source":
        process.stderr.write(`${c.red("error")} Bundled skills/vibecheck/SKILL.md not found — reinstall vibecheck-mcp.\n`);
        return 2;
      case "installed":
        say(`${c.green("✔")} Installed skill   ${c.cyan(rel(cwd, skill.target))}`);
        break;
      case "unchanged":
        say(`${c.green("✔")} Skill up to date  ${c.cyan(rel(cwd, skill.target))}`);
        break;
      case "updated":
        say(`${c.green("✔")} Updated skill     ${c.cyan(rel(cwd, skill.target))} ${c.gray(`(previous copy: ${rel(cwd, skill.backup)})`)}`);
        break;
      case "exists":
        exitCode = 1;
        say(`${c.yellow("•")} Kept your edited ${c.cyan(rel(cwd, skill.target))} — re-run with ${c.bold("--force")} to replace it.`);
        break;
    }

    // 2. MCP config (opt-in: .mcp.json is usually committed and shared with the team)
    if (args.flags.has("mcp")) {
      let mcp = installMcpConfig(cwd, force);
      if (mcp.status === "exists" && (await confirm(`.mcp.json already has a different "${MCP_SERVER_NAME}" server. Replace it?`))) {
        mcp = installMcpConfig(cwd, true);
      }
      switch (mcp.status) {
        case "created":
          say(`${c.green("✔")} Created           ${c.cyan(rel(cwd, mcp.target))}`);
          break;
        case "added":
          say(`${c.green("✔")} Added server to   ${c.cyan(rel(cwd, mcp.target))} ${c.gray("(other servers kept)")}`);
          break;
        case "unchanged":
          say(`${c.green("✔")} MCP config ok     ${c.cyan(rel(cwd, mcp.target))}`);
          break;
        case "updated":
          say(`${c.green("✔")} Updated server in ${c.cyan(rel(cwd, mcp.target))} ${c.gray(`(previous copy: ${rel(cwd, mcp.backup)})`)}`);
          break;
        case "exists":
          exitCode = 1;
          say(`${c.yellow("•")} Kept your "${MCP_SERVER_NAME}" entry in ${c.cyan(".mcp.json")} — re-run with ${c.bold("--force")} to replace it.`);
          break;
        case "invalid":
          exitCode = 1;
          say(`${c.yellow("•")} Left ${c.cyan(".mcp.json")} untouched: ${mcp.reason}. Fix it or use ${c.cyan("claude mcp add")}.`);
          break;
      }
    }
  } catch (err) {
    process.stderr.write(`${c.red("error")} init failed: ${(err as Error).message}\n`);
    return 2;
  }

  const lines = ["", c.bold("Next steps")];
  if (!args.flags.has("mcp")) {
    lines.push(`  1. Register the MCP server:  ${c.cyan(MCP_ADD_COMMAND)}`);
    lines.push(c.gray(`     (or run ${c.cyan(`${NPX} init --mcp`)} to add it to this project's .mcp.json)`));
  } else {
    lines.push(`  1. Restart Claude Code in this folder and approve the ${c.bold("vibecheck")} server when asked.`);
  }
  lines.push(`  2. In Claude Code, run:       ${c.cyan("/vibecheck")}`);
  lines.push(`  3. Or scan from a terminal:   ${c.cyan(`${NPX} scan`)}`);
  if (process.platform === "win32") {
    lines.push("");
    lines.push(c.gray(`  Windows: if the server doesn't start, register it with ${c.cyan(MCP_ADD_COMMAND_WINDOWS)}`));
  }
  say(`${lines.join("\n")}\n`);
  return exitCode;
}
