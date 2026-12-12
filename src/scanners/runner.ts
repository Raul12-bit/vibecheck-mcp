import { collectFiles, resolveProjectRoot } from "../utils/files.js";
import { corsScanner } from "./cors.js";
import { nextjsScanner } from "./nextjs.js";
import { paymentsAiScanner } from "./payments_ai.js";
import { secretsScanner } from "./secrets.js";
import { supabaseScanner } from "./supabase.js";
import {
  SEVERITIES,
  SEVERITY_WEIGHTS,
  type Finding,
  type Grade,
  type ScanContext,
  type ScanResult,
  type Scanner,
  type SeveritySummary,
} from "./types.js";

export const SCANNERS: readonly Scanner[] = [
  secretsScanner,
  supabaseScanner,
  nextjsScanner,
  paymentsAiScanner,
  corsScanner,
];

/** 100 minus weighted deductions (CRITICAL 25, HIGH 15, MEDIUM 7, LOW 2), clamped to 0–100. */
export function computeScore(findings: readonly Pick<Finding, "severity">[]): number {
  const deduction = findings.reduce((sum, f) => sum + SEVERITY_WEIGHTS[f.severity], 0);
  return Math.max(0, Math.min(100, 100 - deduction));
}

export function gradeFor(score: number): Grade {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

export function summarize(findings: readonly Pick<Finding, "severity">[]): SeveritySummary {
  const summary: SeveritySummary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: findings.length };
  for (const f of findings) summary[f.severity]++;
  return summary;
}

const SEVERITY_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i])) as Record<Finding["severity"], number>;

export function sortFindings(findings: Finding[]): Finding[] {
  return findings.sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      (a.file < b.file ? -1 : a.file > b.file ? 1 : 0) ||
      a.line - b.line ||
      (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0),
  );
}

export interface ScanOptions {
  scanners?: readonly Scanner[];
  maxFiles?: number;
}

/** Build the scan context (file list) for a project. Exposed for get_audit_context. */
export function buildContext(projectPath?: string, opts: ScanOptions = {}): {
  ctx: ScanContext;
  skipped: number;
  errors: string[];
} {
  const root = resolveProjectRoot(projectPath);
  const walk = collectFiles(root, { maxFiles: opts.maxFiles });
  const ctx: ScanContext = { root, files: walk.files, paths: new Set(walk.files.map((f) => f.relPath)) };
  return { ctx, skipped: walk.skipped, errors: walk.errors };
}

export function runScanners(ctx: ScanContext, scanners: readonly Scanner[] = SCANNERS): { findings: Finding[]; errors: string[] } {
  const errors: string[] = [];
  const byId = new Map<string, Finding>();
  for (const scanner of scanners) {
    try {
      for (const f of scanner.scan(ctx)) if (!byId.has(f.id)) byId.set(f.id, f);
    } catch (err) {
      errors.push(`Scanner "${scanner.name}" failed: ${(err as Error).message}`);
    }
  }
  return { findings: sortFindings([...byId.values()]), errors };
}

/** Run every deterministic scanner against a project. Never executes project code. */
export function scanProject(projectPath?: string, opts: ScanOptions = {}): ScanResult {
  const started = performance.now();
  const { ctx, skipped, errors } = buildContext(projectPath, opts);
  const run = runScanners(ctx, opts.scanners);
  const score = computeScore(run.findings);
  return {
    projectPath: ctx.root,
    score,
    grade: gradeFor(score),
    summary: summarize(run.findings),
    findings: run.findings,
    stats: {
      filesScanned: ctx.files.length,
      filesSkipped: skipped,
      durationMs: Math.round(performance.now() - started),
    },
    errors: [...errors, ...run.errors],
  };
}
