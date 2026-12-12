import path from "node:path";
import { SEVERITIES, type Finding, type ScanResult, type Severity } from "../scanners/types.js";
import { PACKAGE_NAME, VERSION } from "../version.js";

export const MARKDOWN_REPORT_FILE = "VIBECHECK_REPORT.md";
export const BADGE_FILE = "vibecheck-badge.svg";

const SEVERITY_ICON: Record<Severity, string> = {
  CRITICAL: "🔴",
  HIGH: "🟠",
  MEDIUM: "🟡",
  LOW: "🔵",
};

const SEVERITY_TITLE: Record<Severity, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
};

/** Inline code span that survives backticks inside the value. */
export function inlineCode(value: string): string {
  const longest = Math.max(0, ...(value.match(/`+/g) ?? []).map((run) => run.length));
  const fence = "`".repeat(longest + 1);
  const pad = value.startsWith("`") || value.endsWith("`") ? " " : "";
  return `${fence}${pad}${value}${pad}${fence}`;
}

/** Fenced block whose fence is longer than any backtick run in the body. */
export function fencedBlock(body: string, lang = ""): string {
  const longest = Math.max(0, ...(body.match(/`+/g) ?? []).map((run) => run.length));
  const fence = "`".repeat(Math.max(3, longest + 1));
  return `${fence}${lang}\n${body}\n${fence}`;
}

function location(f: Finding): string {
  return f.line > 0 ? `${f.file}:${f.line}` : f.file;
}

/** Guess a fence language from the file extension for nicer rendering. */
function langFor(file: string): string {
  const ext = path.extname(file).slice(1).toLowerCase();
  const map: Record<string, string> = {
    ts: "ts",
    tsx: "tsx",
    js: "js",
    jsx: "jsx",
    mjs: "js",
    cjs: "js",
    sql: "sql",
    json: "json",
    py: "python",
    toml: "toml",
    yml: "yaml",
    yaml: "yaml",
  };
  if (path.basename(file).startsWith(".env")) return "dotenv";
  return map[ext] ?? "";
}

/**
 * A prompt the user can paste into Claude Code, Cursor or any coding agent.
 * Built only from masked findings, so it never carries a real secret.
 */
export function buildFixPrompt(result: ScanResult): string {
  if (result.findings.length === 0) {
    return [
      "vibecheck-mcp found no issues with its deterministic scanners.",
      "Please do a quick manual review of authentication, authorization (IDOR) and billing logic",
      "in this project's API routes, server actions and database policies before deploy.",
    ].join("\n");
  }
  const lines: string[] = [
    `vibecheck-mcp scanned this project and scored it ${result.score}/100 (grade ${result.grade}).`,
    "Fix the issues below, most severe first. For each one: open the file, confirm the issue is real",
    "(say so if it is a false positive), then apply the smallest correct change.",
    "",
  ];
  result.findings.forEach((f, i) => {
    lines.push(`${i + 1}. [${f.severity}] ${location(f)} (${f.ruleId})`);
    lines.push(`   Problem: ${f.message}`);
    lines.push(`   Suggested fix: ${f.remediationHint}`);
  });
  lines.push(
    "",
    "Rules:",
    "- Never print, reconstruct or move a secret value. Reference secrets only by env var name.",
    "- A leaked key must be rotated by me in the provider dashboard; remove it from code and tell me which keys to rotate.",
    "- Keep server-only secrets out of NEXT_PUBLIC_/VITE_ variables and client components.",
    "- Do not change unrelated code. Show a short summary of every change when done.",
    `- Afterwards, re-run \`npx ${PACKAGE_NAME} scan\` to confirm the score improved.`,
  );
  return lines.join("\n");
}

export interface MarkdownOptions {
  /** Embed `./vibecheck-badge.svg` at the top (only when the badge file was written). */
  includeBadge?: boolean;
  /** Date shown in the header; injectable for deterministic tests. */
  date?: Date;
}

/**
 * Shareable Markdown report. Shows only the project's folder name (not the
 * absolute path, which usually contains a username) and masked snippets.
 */
export function renderMarkdownReport(result: ScanResult, opts: MarkdownOptions = {}): string {
  const date = (opts.date ?? new Date()).toISOString().slice(0, 10);
  const project = path.basename(result.projectPath) || result.projectPath;
  const { summary, stats } = result;
  const out: string[] = [];

  out.push("# Vibe-Check Report", "");
  if (opts.includeBadge) out.push(`![Vibe-Checked ${result.score}/100](./${BADGE_FILE})`, "");
  out.push(
    `**Project:** ${inlineCode(project)} · **Score:** ${result.score}/100 · **Grade:** ${result.grade} · ` +
      `**Date:** ${date} · vibecheck-mcp v${VERSION}`,
    "",
    "| Severity | Count |",
    "|---|---:|",
    ...SEVERITIES.map((s) => `| ${SEVERITY_ICON[s]} ${SEVERITY_TITLE[s]} | ${summary[s]} |`),
    `| **Total** | **${summary.total}** |`,
    "",
    `Scanned ${stats.filesScanned} files (${stats.filesSkipped} skipped) in ${stats.durationMs} ms. ` +
      "Everything ran locally; secrets below are masked.",
    "",
  );

  out.push("## Findings", "");
  if (result.findings.length === 0) {
    out.push("No issues found by the deterministic scanners. ✅", "");
  } else {
    for (const sev of SEVERITIES) {
      const group = result.findings.filter((f) => f.severity === sev);
      if (group.length === 0) continue;
      out.push(`### ${SEVERITY_ICON[sev]} ${SEVERITY_TITLE[sev]} (${group.length})`, "");
      for (const f of group) {
        out.push(`#### ${inlineCode(location(f))} — ${inlineCode(f.ruleId)}`, "");
        out.push(f.message, "");
        if (f.maskedSnippet) out.push(fencedBlock(f.maskedSnippet, langFor(f.file)), "");
        out.push(`**Fix:** ${f.remediationHint}`, "");
      }
    }
  }

  out.push(
    "## Fix prompt",
    "",
    "Paste this into Claude Code, Cursor or your coding agent of choice:",
    "",
    fencedBlock(buildFixPrompt(result), "text"),
    "",
  );

  if (result.errors.length > 0) {
    out.push("## Scanner warnings", "", ...result.errors.map((e) => `- ${e}`), "");
  }

  out.push(
    "---",
    "",
    `_Generated by [vibecheck-mcp](https://www.npmjs.com/package/${PACKAGE_NAME}). Deterministic static checks catch common ` +
      "mistakes; they are not a full security audit. Run `/vibecheck` in Claude Code for a business-logic review._",
    "",
  );
  return out.join("\n");
}
