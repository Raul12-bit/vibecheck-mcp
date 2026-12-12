export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
export type Severity = (typeof SEVERITIES)[number];

export type Category = "secrets" | "supabase" | "nextjs" | "payments" | "ai" | "cors";

export type Grade = "A" | "B" | "C" | "D" | "F";

/** Points deducted from the 100-point Vibe-Check score per finding. */
export const SEVERITY_WEIGHTS: Readonly<Record<Severity, number>> = {
  CRITICAL: 25,
  HIGH: 15,
  MEDIUM: 7,
  LOW: 2,
};

export interface Finding {
  /** Stable, deterministic id derived from rule + location. */
  id: string;
  /** Machine-readable rule identifier, e.g. `secrets/stripe-live-key`. */
  ruleId: string;
  severity: Severity;
  category: Category;
  /** Project-relative POSIX path. */
  file: string;
  /** 1-based line number (0 when the finding concerns the whole file). */
  line: number;
  message: string;
  remediationHint: string;
  /** Source line with every secret masked or redacted. Never contains a full secret. */
  maskedSnippet: string;
}

export interface SeveritySummary {
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
  total: number;
}

export interface ScanStats {
  filesScanned: number;
  filesSkipped: number;
  durationMs: number;
}

export interface ScanResult {
  projectPath: string;
  score: number;
  grade: Grade;
  summary: SeveritySummary;
  findings: Finding[];
  stats: ScanStats;
  /** Non-fatal problems (unreadable files, a scanner that threw). */
  errors: string[];
}

export interface SourceFile {
  absPath: string;
  /** Project-relative POSIX path. */
  relPath: string;
  content: string;
  size: number;
}

export interface ScanContext {
  root: string;
  files: readonly SourceFile[];
  /** Set of every collected relPath, for cheap existence checks. */
  paths: ReadonlySet<string>;
}

export interface Scanner {
  readonly name: string;
  scan(ctx: ScanContext): Finding[];
}
