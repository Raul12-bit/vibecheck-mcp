import { writeFileSync } from "node:fs";
import path from "node:path";
import { BADGE_FILE, MARKDOWN_REPORT_FILE, renderMarkdownReport } from "../report/markdown.js";
import { scanProject } from "../scanners/runner.js";
import type { ScanResult } from "../scanners/types.js";
import { generateBadgeSvg } from "../utils/badge.js";
import { ProjectPathError } from "../utils/files.js";
import { parseArgs } from "./args.js";
import { c, setColorEnabled } from "./colors.js";
import { helpText } from "./help.js";
import { formatReport } from "./report.js";

export const SCAN_USAGE = "Usage: vibecheck-mcp scan [path] [--json] [--markdown] [--badge] [--no-color]";

const SCAN_FLAGS = [
  { name: "json" },
  { name: "markdown" },
  { name: "badge" },
  { name: "no-color" },
  { name: "help", short: "h" },
] as const;

export interface WrittenFile {
  kind: "markdown" | "badge";
  path: string;
}

/** Short relative path when the file is below cwd, absolute otherwise. */
function displayPath(abs: string): string {
  const rel = path.relative(process.cwd(), abs);
  return rel && !rel.startsWith("..") && !path.isAbsolute(rel) ? rel : abs;
}

/** Write the requested artifacts into the scanned project's root. */
export function writeScanArtifacts(result: ScanResult, opts: { markdown: boolean; badge: boolean }): WrittenFile[] {
  const written: WrittenFile[] = [];
  if (opts.badge) {
    const target = path.join(result.projectPath, BADGE_FILE);
    writeFileSync(target, `${generateBadgeSvg({ score: result.score, criticalCount: result.summary.CRITICAL })}\n`, "utf8");
    written.push({ kind: "badge", path: target });
  }
  if (opts.markdown) {
    const target = path.join(result.projectPath, MARKDOWN_REPORT_FILE);
    writeFileSync(target, renderMarkdownReport(result, { includeBadge: opts.badge }), "utf8");
    written.push({ kind: "markdown", path: target });
  }
  return written;
}

/**
 * `vibecheck-mcp scan [path] [flags]`.
 * Exit codes: 0 = no CRITICAL findings, 1 = CRITICAL findings, 2 = usage/runtime error.
 */
export function runScanCommand(argv: readonly string[]): number {
  const args = parseArgs(argv, SCAN_FLAGS);
  if (args.flags.has("no-color")) setColorEnabled(false);
  if (args.flags.has("help")) {
    process.stdout.write(helpText());
    return 0;
  }
  if (args.unknown.length > 0 || args.positionals.length > 1) {
    const problem =
      args.unknown.length > 0 ? `Unknown option: ${args.unknown.join(", ")}` : "Only one project path can be scanned at a time.";
    process.stderr.write(`${c.red("error")} ${problem}\n${SCAN_USAGE}\n`);
    return 2;
  }

  const json = args.flags.has("json");
  let result: ScanResult;
  try {
    result = scanProject(args.positionals[0] ?? ".");
  } catch (err) {
    const msg = err instanceof ProjectPathError ? err.message : `Scan failed: ${(err as Error).message}`;
    process.stderr.write(`${c.red("error")} ${msg}\n`);
    return 2;
  }

  let written: WrittenFile[];
  try {
    written = writeScanArtifacts(result, { markdown: args.flags.has("markdown"), badge: args.flags.has("badge") });
  } catch (err) {
    // The scan itself worked: still show it, then fail loudly on the artifact.
    process.stdout.write(json ? `${JSON.stringify(result, null, 2)}\n` : formatReport(result));
    process.stderr.write(`${c.red("error")} Could not write report files: ${(err as Error).message}\n`);
    return 2;
  }

  const notes = written.map((w) => `${c.green("✔")} Wrote ${w.kind === "markdown" ? "report" : "badge"} ${c.cyan(displayPath(w.path))}`);
  if (json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    // stdout must stay valid JSON — status lines go to stderr.
    for (const n of notes) process.stderr.write(`${n}\n`);
  } else {
    process.stdout.write(formatReport(result, { notes, markdownWritten: written.some((w) => w.kind === "markdown") }));
  }
  return result.summary.CRITICAL > 0 ? 1 : 0;
}
