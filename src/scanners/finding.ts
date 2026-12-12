import { createHash } from "node:crypto";
import { sanitizeSnippet } from "../utils/sanitizer.js";
import type { Category, Finding, Severity } from "./types.js";

export interface FindingInput {
  ruleId: string;
  severity: Severity;
  category: Category;
  file: string;
  line: number;
  message: string;
  remediationHint: string;
  /** Raw source line; will be sanitized. Ignored when `maskedSnippet` is given. */
  snippet?: string;
  /** Already-masked snippet (used by the secrets scanner). */
  maskedSnippet?: string;
  /** Extra discriminator when one rule can fire several times on the same line. */
  key?: string;
}

export function createFinding(input: FindingInput): Finding {
  const id =
    "VC-" +
    createHash("sha256")
      .update(`${input.ruleId}|${input.file}|${input.line}|${input.key ?? ""}`)
      .digest("hex")
      .slice(0, 10);
  return {
    id,
    ruleId: input.ruleId,
    severity: input.severity,
    category: input.category,
    file: input.file,
    line: input.line,
    message: input.message,
    remediationHint: input.remediationHint,
    maskedSnippet: input.maskedSnippet ?? sanitizeSnippet(input.snippet ?? ""),
  };
}
