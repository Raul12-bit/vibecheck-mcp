import { hasUseServer, isCodeFile, isEnvFile, isMinified, isTestFile, noCommentsOf } from "./utils/code.js";
import { sanitize } from "./utils/sanitizer.js";
import { buildContext, runScanners } from "./scanners/runner.js";
import { callsAiApi, isApiRoute } from "./scanners/patterns.js";
import type { SourceFile } from "./scanners/types.js";

export const DEFAULT_MAX_FILES = 15;
export const MAX_LINES_PER_FILE = 250;
const MAX_LINE_CHARS = 400;

export interface AuditContextFile {
  path: string;
  priority: number;
  reasons: string[];
  totalLines: number;
  includedLines: number;
  truncated: boolean;
  /** Sanitized, line-numbered excerpt. Secrets are replaced with [REDACTED]. */
  content: string;
}

export interface AuditContext {
  projectPath: string;
  candidatesConsidered: number;
  files: AuditContextFile[];
  notes: string[];
}

interface Rule {
  weight: number;
  reason: string;
  test: (file: SourceFile) => boolean;
}

const RULES: readonly Rule[] = [
  { weight: 90, reason: "payment webhook handler", test: (f) => /webhook/i.test(f.relPath) },
  {
    weight: 70,
    reason: "payments / billing logic",
    test: (f) => /(?:stripe|payment|billing|checkout|subscription|lemon|paddle)/i.test(f.relPath) || /from\s+["']stripe["']/.test(f.content),
  },
  { weight: 65, reason: "Next.js middleware (global auth / routing)", test: (f) => /^(?:src\/)?(?:middleware|proxy)\.[cm]?[jt]s$/.test(f.relPath) },
  { weight: 55, reason: "SQL migration / RLS policies", test: (f) => /\.sql$/i.test(f.relPath) },
  { weight: 50, reason: "API route handler", test: (f) => isApiRoute(f.relPath) },
  { weight: 30, reason: "calls an LLM API (cost / prompt-injection surface)", test: (f) => isCodeFile(f.relPath) && callsAiApi(f) },
  { weight: 45, reason: "server actions (\"use server\")", test: (f) => hasUseServer(f.content) },
  {
    weight: 45,
    reason: "authentication / session handling",
    test: (f) => /(?:^|\/)(?:auth|login|signin|signup|session|middleware)[^/]*(?:\/|\.)/i.test(f.relPath) || /\[\.\.\.nextauth\]/.test(f.relPath),
  },
  {
    weight: 40,
    reason: "Supabase client/server setup",
    test: (f) =>
      /(?:^|\/)(?:lib|utils)\/supabase/i.test(f.relPath) ||
      /\bcreate(?:Server|Browser|Route|Middleware)?Client\s*\(/.test(noCommentsOf(f)) && /supabase/i.test(f.content),
  },
  { weight: 30, reason: "admin / privileged area", test: (f) => /(?:^|\/)admin(?:\/|\.)/i.test(f.relPath) },
];

function isCandidate(file: SourceFile): boolean {
  if (isEnvFile(file.relPath)) return false; // never ship env files, even sanitized
  if (isTestFile(file.relPath)) return false;
  if (/\.sql$/i.test(file.relPath)) return true;
  // Bundles are useless as excerpts (400-char slices of one line) and costly to lex; scan_project still checks them for keys.
  return isCodeFile(file.relPath) && !isMinified(file);
}

function excerpt(file: SourceFile): Omit<AuditContextFile, "path" | "priority" | "reasons"> {
  const lines = sanitize(file.content).split(/\r?\n/);
  const included = lines.slice(0, MAX_LINES_PER_FILE);
  const width = String(included.length).length;
  const content = included
    .map((line, i) => {
      const clipped = line.length > MAX_LINE_CHARS ? `${line.slice(0, MAX_LINE_CHARS)}… [line truncated]` : line;
      return `${String(i + 1).padStart(width, " ")} | ${clipped}`;
    })
    .join("\n");
  return {
    totalLines: lines.length,
    includedLines: included.length,
    truncated: lines.length > MAX_LINES_PER_FILE,
    content,
  };
}

/**
 * Pick the most security-critical files and return sanitized excerpts so the
 * user's own Claude Code session can review business logic (auth, billing, IDOR).
 */
export function getAuditContext(projectPath?: string, maxFiles: number = DEFAULT_MAX_FILES): AuditContext {
  const limit = Math.max(1, Math.min(50, Math.floor(maxFiles)));
  const { ctx } = buildContext(projectPath);
  const { findings } = runScanners(ctx);
  const findingCount = new Map<string, number>();
  for (const f of findings) findingCount.set(f.file, (findingCount.get(f.file) ?? 0) + 1);

  const scored: { file: SourceFile; priority: number; reasons: string[] }[] = [];
  for (const file of ctx.files) {
    if (!isCandidate(file)) continue;
    const reasons: string[] = [];
    let priority = 0;
    for (const rule of RULES) {
      if (rule.test(file)) {
        priority += rule.weight;
        reasons.push(rule.reason);
      }
    }
    const nFindings = findingCount.get(file.relPath) ?? 0;
    if (nFindings > 0) {
      priority += Math.min(60, nFindings * 20);
      reasons.push(`${nFindings} deterministic finding${nFindings === 1 ? "" : "s"} from scan_project`);
    }
    if (priority > 0) scored.push({ file, priority, reasons });
  }

  scored.sort((a, b) => b.priority - a.priority || (a.file.relPath < b.file.relPath ? -1 : 1));
  const selected = scored.slice(0, limit);

  const notes = [
    "All excerpts were passed through a secret sanitizer; secret-like values appear as [REDACTED].",
    ".env files are never included.",
    `Each file is truncated to ${MAX_LINES_PER_FILE} lines; read the full file locally if a truncated section matters.`,
  ];
  if (selected.length === 0) notes.push("No security-relevant files were found (no API routes, migrations, middleware or payment code).");

  return {
    projectPath: ctx.root,
    candidatesConsidered: scored.length,
    files: selected.map(({ file, priority, reasons }) => ({ path: file.relPath, priority, reasons, ...excerpt(file) })),
    notes,
  };
}
