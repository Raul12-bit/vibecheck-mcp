import { isAnalyzableCode, lineOf, lineText, matchAll, noCommentsOf } from "../utils/code.js";
import { createFinding } from "./finding.js";
import type { Finding, ScanContext, Scanner, Severity, SourceFile } from "./types.js";

const Q = `["'\`]`;
const WILDCARD_PATTERNS: readonly RegExp[] = [
  // setHeader('Access-Control-Allow-Origin', '*') / headers: { 'Access-Control-Allow-Origin': '*' }
  new RegExp(`Access-Control-Allow-Origin${Q}?\\s*[,:=]\\s*${Q}\\*${Q}`, "gi"),
  // next.config / vercel.json: { key: 'Access-Control-Allow-Origin', value: '*' }
  new RegExp(`Access-Control-Allow-Origin${Q}\\s*,\\s*${Q}?value${Q}?\\s*:\\s*${Q}\\*${Q}`, "gi"),
  // cors({ origin: '*' })
  new RegExp(`\\borigin\\s*:\\s*${Q}\\*${Q}`, "g"),
  // cors() with no options defaults to "*"
  /\bcors\s*\(\s*\)/g,
];

/** `cors({ origin: true })` reflects every Origin unconditionally. */
const ALWAYS_REFLECT_RE = /\borigin\s*:\s*true\b/g;
/** Echoing the request Origin into the header — safe only when it was checked against an allow-list first. */
const ECHO_PATTERNS: readonly RegExp[] = [
  new RegExp(`Access-Control-Allow-Origin${Q}?\\s*[,:]\\s*(?:req|request)\\.headers`, "gi"),
  /Access-Control-Allow-Origin["'`]?\s*[,:]\s*origin\b/gi,
];
const ALLOWLIST_RE =
  /\b(?:allowed|allow|whitelist(?:ed)?|trusted|valid)_?Origins?\b|\bALLOWED_ORIGINS?\b|\.(?:includes|has|indexOf)\(\s*origin\b|\borigin\s*[!=]==?|[!=]==?\s*origin\b|\.test\(\s*origin\b|\bisAllowedOrigin\b/i;

const CREDENTIALS_RE = new RegExp(
  `Access-Control-Allow-Credentials${Q}?\\s*[,:=]\\s*${Q}?true|Access-Control-Allow-Credentials${Q}\\s*,\\s*${Q}?value${Q}?\\s*:\\s*${Q}true|\\bcredentials\\s*:\\s*true\\b`,
  "i",
);

const SENSITIVE_PATH_RE = /(?:auth|user|account|admin|payment|billing|stripe|checkout|session|token|profile|me\b|private|internal)/i;
const GLOBAL_CONFIG_RE = /(?:^|\/)(?:next\.config\.[cm]?[jt]s|vercel\.json|(?:src\/)?(?:middleware|proxy)\.[cm]?[jt]s)$/;

function isCandidate(file: SourceFile): boolean {
  return isAnalyzableCode(file) || /(?:^|\/)vercel\.json$/.test(file.relPath);
}

export const corsScanner: Scanner = {
  name: "cors",
  scan(ctx: ScanContext): Finding[] {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      if (!isCandidate(file)) continue;
      const text = noCommentsOf(file);
      if (!/origin|cors/i.test(text)) continue;
      const credentials = CREDENTIALS_RE.test(text);

      const report = (offset: number, kind: "wildcard" | "reflect"): void => {
        const line = lineOf(file, offset);
        let severity: Severity;
        let message: string;
        if (credentials) {
          severity = "HIGH";
          message =
            kind === "reflect"
              ? "CORS reflects any Origin while allowing credentials — any website can make authenticated requests as your users and read the responses."
              : "Wildcard CORS combined with `Allow-Credentials: true` — browsers reject it, and the usual \"fix\" (reflecting the Origin) exposes users' data to any site.";
        } else if (GLOBAL_CONFIG_RE.test(file.relPath) || SENSITIVE_PATH_RE.test(file.relPath)) {
          severity = "MEDIUM";
          message =
            kind === "reflect"
              ? "CORS reflects any Origin on a sensitive or global route."
              : "Wildcard `Access-Control-Allow-Origin: *` on a sensitive or app-wide route — any website can call these endpoints from a visitor's browser.";
        } else {
          severity = "LOW";
          message =
            kind === "reflect"
              ? "CORS reflects any Origin. Fine for a public API, risky otherwise."
              : "Wildcard `Access-Control-Allow-Origin: *`. Fine for a truly public API, risky otherwise.";
        }
        findings.push(
          createFinding({
            ruleId: kind === "reflect" ? "cors/reflected-origin" : "cors/wildcard-origin",
            severity,
            category: "cors",
            file: file.relPath,
            line,
            message,
            remediationHint:
              "Allow an explicit list of origins (e.g. `['https://app.example.com']`), check `req.headers.origin` against it, and only send `Allow-Credentials: true` for those origins.",
            snippet: lineText(file, line),
            key: `${offset}`,
          }),
        );
      };

      const seenLines = new Set<number>();
      const reflectPatterns = ALLOWLIST_RE.test(text) ? [ALWAYS_REFLECT_RE] : [ALWAYS_REFLECT_RE, ...ECHO_PATTERNS];
      for (const [patterns, kind] of [
        [WILDCARD_PATTERNS, "wildcard"],
        [reflectPatterns, "reflect"],
      ] as const) {
        for (const re of patterns) {
          for (const m of matchAll(re, text, 10)) {
            const line = lineOf(file, m.index);
            if (seenLines.has(line)) continue;
            seenLines.add(line);
            report(m.index, kind);
          }
        }
      }
    }
    return findings;
  },
};
