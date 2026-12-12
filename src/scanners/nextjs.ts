import {
  codeOf,
  isAnalyzableCode,
  isCodeFile,
  isEnvFile,
  isTestFile,
  lineOf,
  lineText,
  matchAll,
  noCommentsOf,
} from "../utils/code.js";
import { createFinding } from "./finding.js";
import {
  callsAiApi,
  findMiddleware,
  isApiRoute,
  isMutatingRoute,
  isPublicByDesign,
  routeGuards,
  touchesDataLayer,
} from "./patterns.js";
import type { Finding, ScanContext, Scanner, Severity } from "./types.js";

// --- NEXT_PUBLIC_* exposure ---------------------------------------------------

const PUBLIC_PREFIX = "NEXT_PUBLIC_";
const PUBLIC_VAR_RE = /\bNEXT_PUBLIC_[A-Z0-9_]+\b/g;

/** Words that mean "this must never reach a browser". */
const NEVER_PUBLIC_RE =
  /(?:^|_)(?:SECRET|PRIVATE|SERVICE_ROLE|SERVICE_KEY|PASSWORD|PASSWD|ADMIN_KEY|DATABASE_URL|DB_URL|POSTGRES_URL|MONGODB_URI|REDIS_URL|SK)(?:_|$)|OPENAI|ANTHROPIC|CLAUDE|GROQ|GEMINI|MISTRAL|REPLICATE|RESEND|SENDGRID|MAILGUN|TWILIO|STRIPE_(?:SECRET|RESTRICTED)|WEBHOOK/;
/** Credential-ish suffixes that are sometimes public by design. */
const CREDENTIAL_RE = /(?:^|_)(?:KEY|TOKEN|API_KEY|APIKEY|AUTH|CREDENTIALS?)(?:_|$)/;
/** Values that providers intend to ship to the browser. */
const PUBLIC_BY_DESIGN_RE =
  /(?:^|_)(?:ANON|PUBLISHABLE|PUBLIC|SITE_KEY|SITEKEY|MEASUREMENT|GA|GTM|POSTHOG|SENTRY|DSN|MAPBOX|MAPS|FIREBASE|ALGOLIA_SEARCH|SEARCH_ONLY|CLIENT_ID|APP_ID|PROJECT_ID|URL|HOST|DOMAIN)(?:_|$)/;

export function classifyPublicEnvName(name: string): Severity | null {
  const suffix = name.slice(PUBLIC_PREFIX.length);
  if (NEVER_PUBLIC_RE.test(suffix)) return "CRITICAL";
  if (CREDENTIAL_RE.test(suffix) && !PUBLIC_BY_DESIGN_RE.test(suffix)) return "HIGH";
  return null;
}

function scanPublicEnv(ctx: ScanContext): Finding[] {
  const findings: Finding[] = [];
  for (const file of ctx.files) {
    const env = isEnvFile(file.relPath);
    const isConfig = /(?:^|\/)next\.config\.[cm]?[jt]s$/.test(file.relPath);
    if (!env && !isConfig && !isAnalyzableCode(file)) continue;
    const text = env ? file.content : noCommentsOf(file);
    const seen = new Set<string>();
    for (const m of matchAll(PUBLIC_VAR_RE, text, 500)) {
      const name = m[0];
      if (seen.has(name)) continue;
      seen.add(name);
      const severity = classifyPublicEnvName(name);
      if (!severity) continue;
      const line = lineOf(file, m.index);
      findings.push(
        createFinding({
          ruleId: "nextjs/public-secret-env",
          severity,
          category: "nextjs",
          file: file.relPath,
          line,
          message:
            severity === "CRITICAL"
              ? `${name} is inlined into the client JavaScript bundle — every visitor can read it.`
              : `${name} looks like a credential and is inlined into the client bundle. Verify the provider intends it to be public.`,
          remediationHint: `Rename it without the NEXT_PUBLIC_ prefix, read it only in server code (route handlers, server actions, server components), and rotate the value if it was ever deployed.`,
          snippet: lineText(file, line),
          key: name,
        }),
      );
    }
  }
  return findings;
}

// --- API routes: auth + rate limiting ------------------------------------------

function scanApiRoutes(ctx: ScanContext): Finding[] {
  const findings: Finding[] = [];
  const middleware = findMiddleware(ctx);

  for (const file of ctx.files) {
    if (!isAnalyzableCode(file) || !isApiRoute(file.relPath)) continue;
    // AI routes get stricter, dedicated checks in payments_ai.ts
    if (callsAiApi(file) || isPublicByDesign(file.relPath)) continue;

    const guards = routeGuards(ctx, file);
    const mutating = isMutatingRoute(file);
    const data = touchesDataLayer(file);

    if (!guards.auth && (mutating || data)) {
      let severity: Severity = mutating && data ? "HIGH" : "MEDIUM";
      if (middleware.hasAuth) severity = "LOW";
      findings.push(
        createFinding({
          ruleId: "nextjs/api-route-no-auth",
          severity,
          category: "nextjs",
          file: file.relPath,
          line: 1,
          message: middleware.hasAuth
            ? `API route has no auth check of its own and relies on ${middleware.file?.relPath ?? "middleware"} — verify its matcher really covers this path.`
            : `API route ${mutating ? "mutates state" : "reads data"} without any authentication check — anyone can call it directly.`,
          remediationHint:
            "Resolve the user at the top of the handler (e.g. `const { data: { user } } = await supabase.auth.getUser()` or `const session = await auth()`), return 401 when missing, and scope every query to that user's id.",
          snippet: lineText(file, 1),
        }),
      );
    }

    if (mutating && !guards.rateLimit && !middleware.hasRateLimit) {
      findings.push(
        createFinding({
          ruleId: "nextjs/api-route-no-rate-limit",
          severity: "LOW",
          category: "nextjs",
          file: file.relPath,
          line: 1,
          message: "Mutating API route has no visible rate limiting — easy to spam or brute-force.",
          remediationHint:
            "Add a limiter keyed by user id or IP (e.g. @upstash/ratelimit, Vercel firewall rules, or Arcjet) and return 429 when exceeded.",
          snippet: lineText(file, 1),
        }),
      );
    }
  }
  return findings;
}

// --- Dangerous sinks ------------------------------------------------------------

const SANITIZER_RE = /\b(?:DOMPurify|sanitize\w*|purify|xss|sanitizeHtml|escapeHtml)\b/i;

function scanDangerousSinks(ctx: ScanContext): Finding[] {
  const findings: Finding[] = [];
  for (const file of ctx.files) {
    if (!isAnalyzableCode(file)) continue;
    const code = codeOf(file);

    for (const m of matchAll(/\bdangerouslySetInnerHTML\b/g, code, 20)) {
      const line = lineOf(file, m.index);
      const nearby = [line - 3, line - 2, line - 1, line, line + 1, line + 2, line + 3]
        .map((n) => lineText(file, n))
        .join("\n");
      if (SANITIZER_RE.test(nearby)) continue;
      const jsonLd = /JSON\.stringify/.test(nearby);
      findings.push(
        createFinding({
          ruleId: "nextjs/dangerously-set-inner-html",
          severity: jsonLd ? "LOW" : "MEDIUM",
          category: "nextjs",
          file: file.relPath,
          line,
          message: jsonLd
            ? "dangerouslySetInnerHTML with JSON.stringify — `</script>` inside the data can break out of the tag."
            : "dangerouslySetInnerHTML without a visible sanitizer — XSS if any part of the HTML is user-controlled.",
          remediationHint: jsonLd
            ? "Escape `<` in the JSON (e.g. `.replace(/</g, '\\\\u003c')`) before injecting it."
            : "Render as text, or sanitize with DOMPurify (`DOMPurify.sanitize(html)`) right before injecting.",
          snippet: lineText(file, line),
          key: `${m.index}`,
        }),
      );
    }

    for (const m of matchAll(/(?<![.\w$])eval\s*\(/g, code, 20)) {
      const line = lineOf(file, m.index);
      findings.push(
        createFinding({
          ruleId: "nextjs/eval",
          severity: "HIGH",
          category: "nextjs",
          file: file.relPath,
          line,
          message: "eval() executes arbitrary strings as code — remote code execution if input is attacker-influenced.",
          remediationHint: "Replace with JSON.parse, a lookup table, or a real parser. Never evaluate request data.",
          snippet: lineText(file, line),
          key: `${m.index}`,
        }),
      );
    }

    for (const m of matchAll(/\bnew\s+Function\s*\(/g, code, 20)) {
      const line = lineOf(file, m.index);
      findings.push(
        createFinding({
          ruleId: "nextjs/new-function",
          severity: "HIGH",
          category: "nextjs",
          file: file.relPath,
          line,
          message: "new Function() compiles strings into code (same risk as eval).",
          remediationHint: "Remove dynamic code generation; use explicit functions or a safe expression evaluator.",
          snippet: lineText(file, line),
          key: `${m.index}`,
        }),
      );
    }
  }
  return findings;
}

export const nextjsScanner: Scanner = {
  name: "nextjs",
  scan(ctx: ScanContext): Finding[] {
    return [...scanPublicEnv(ctx), ...scanApiRoutes(ctx), ...scanDangerousSinks(ctx)];
  },
};
