import { SEVERITIES, type Finding, type ScanResult, type Severity } from "../scanners/types.js";
import { VERSION } from "../version.js";
import { c } from "./colors.js";

const SEVERITY_BADGE: Record<Severity, (s: string) => string> = {
  CRITICAL: c.inverseRed,
  HIGH: (s) => c.bold(c.red(s)),
  MEDIUM: (s) => c.bold(c.yellow(s)),
  LOW: (s) => c.bold(c.blue(s)),
};

const SEVERITY_TEXT: Record<Severity, (s: string) => string> = {
  CRITICAL: (s) => c.bold(c.red(s)),
  HIGH: c.red,
  MEDIUM: c.yellow,
  LOW: c.blue,
};

export function scoreColor(score: number): (s: string) => string {
  if (score >= 90) return c.green;
  if (score >= 70) return c.yellow;
  return c.red;
}

/** 20-cell bar: `██████████████░░░░░░`. */
export function scoreBar(score: number, width = 20): string {
  const filled = Math.round((Math.max(0, Math.min(100, score)) / 100) * width);
  return scoreColor(score)("█".repeat(filled)) + c.gray("░".repeat(width - filled));
}

function location(f: Finding): string {
  return f.line > 0 ? `${f.file}:${f.line}` : f.file;
}

function formatFinding(f: Finding): string {
  const lines = [
    `  ${SEVERITY_TEXT[f.severity]("●")} ${c.bold(c.cyan(location(f)))}  ${c.gray(f.ruleId)}`,
    `    ${f.message}`,
  ];
  if (f.maskedSnippet) lines.push(`    ${c.gray("│")} ${c.dim(f.maskedSnippet)}`);
  lines.push(`    ${c.green("fix")} ${c.dim("›")} ${f.remediationHint}`);
  return lines.join("\n");
}

function sectionHeader(sev: Severity, count: number): string {
  const label = SEVERITY_BADGE[sev](` ${sev} `);
  const rule = c.gray("─".repeat(Math.max(4, 44 - sev.length - String(count).length)));
  return `  ${label} ${c.dim(`${count}`)} ${rule}`;
}

export interface ReportOptions {
  /** Extra lines (e.g. "Wrote VIBECHECK_REPORT.md") shown before the footer. */
  notes?: string[];
  /** Skip the "--markdown" hint when the report was just written. */
  markdownWritten?: boolean;
}

/** Human-readable terminal report, grouped by severity. */
export function formatReport(result: ScanResult, opts: ReportOptions = {}): string {
  const { summary, stats } = result;
  const color = scoreColor(result.score);
  const out: string[] = [""];

  out.push(`  ${c.bold("vibecheck")} ${c.gray(`v${VERSION}`)}  ${c.gray("·")}  ${c.dim(result.projectPath)}`);
  out.push("");
  out.push(
    `  ${c.bold("Vibe-Check Score")}  ${color(c.bold(`${result.score}/100`))}   ${c.bold("Grade")} ${color(c.bold(result.grade))}`,
  );
  out.push(`  ${scoreBar(result.score)}`);
  out.push(
    "  " +
      SEVERITIES.map((s) => SEVERITY_TEXT[s](`${summary[s]} ${s.toLowerCase()}`)).join(c.gray(" · ")) +
      c.gray(`   ${stats.filesScanned} files scanned in ${stats.durationMs} ms`),
  );
  out.push("");

  if (stats.filesScanned === 0) {
    out.push(`  ${c.yellow("!")} No scannable source files found here. Is this the project root?`);
    out.push("");
  } else if (result.findings.length === 0) {
    out.push(`  ${c.green("✔")} No issues found by the deterministic scanners.`);
    out.push(c.dim("    Static checks can't see business logic — run /vibecheck in Claude Code for a deep review."));
    out.push("");
  } else {
    for (const sev of SEVERITIES) {
      const group = result.findings.filter((f) => f.severity === sev);
      if (group.length === 0) continue;
      out.push(sectionHeader(sev, group.length));
      out.push("");
      for (const f of group) {
        out.push(formatFinding(f));
        out.push("");
      }
    }
  }

  for (const e of result.errors) out.push(`  ${c.yellow("warning")} ${e}`);
  if (result.errors.length > 0) out.push("");

  for (const note of opts.notes ?? []) out.push(`  ${note}`);
  if ((opts.notes ?? []).length > 0) out.push("");

  if (result.findings.length > 0) {
    if (!opts.markdownWritten) {
      out.push(c.dim(`  Next: add ${c.cyan("--markdown")} for a shareable report with a ready-to-paste fix prompt,`));
      out.push(c.dim(`        or run ${c.cyan("/vibecheck")} in Claude Code for a deep auth/billing/IDOR review.`));
    } else {
      out.push(c.dim(`  Next: paste the fix prompt from the report into Claude Code or Cursor, or run ${c.cyan("/vibecheck")}.`));
    }
    out.push("");
  }
  return out.join("\n");
}
