/**
 * Shared heuristics used by several scanners: what counts as an API route, an
 * auth check, a rate limiter, a client-side file, an AI call…
 */
import path from "node:path";
import { hasUseClient, hasUseServer, isAnalyzableCode, isTestFile, matchAll, noCommentsOf } from "../utils/code.js";
import type { ScanContext, SourceFile } from "./types.js";

const APP_ROUTE_RE = /(?:^|\/)app\/(?:.*\/)?route\.[cm]?[jt]sx?$/;
const PAGES_API_RE = /(?:^|\/)pages\/api\/.+\.[cm]?[jt]sx?$/;

export function isApiRoute(relPath: string): boolean {
  return (APP_ROUTE_RE.test(relPath) || PAGES_API_RE.test(relPath)) && !isTestFile(relPath);
}

export function isPagesApiRoute(relPath: string): boolean {
  return PAGES_API_RE.test(relPath);
}

/** API route handlers + `"use server"` modules: anything a stranger on the internet can invoke. */
export function isServerEntrypoint(file: SourceFile): boolean {
  if (!isAnalyzableCode(file)) return false;
  return isApiRoute(file.relPath) || hasUseServer(file.content);
}

const AUTH_PATTERNS: readonly RegExp[] = [
  /\bgetServerSession\s*\(/,
  /\bgetSession\s*\(/,
  /\bauth\s*\(\s*\)/,
  /\bauth\.protect\s*\(/,
  /\bcurrentUser\s*\(/,
  /\bgetAuth\s*\(/,
  /\bwithAuth\b/,
  /\bwithApiAuthRequired\b/,
  /\brequire(?:Auth|User|Session|Admin|Login)\b/,
  /\bverify(?:Token|Jwt|JWT|IdToken|Session|ApiKey|Signature)\b/,
  /\bjwtVerify\b/,
  /\bjwt\.verify\b/,
  /\bgetToken\s*\(/,
  /\bvalidateRequest\b/,
  /\.auth\.getUser\s*\(/,
  /\.auth\.getClaims\s*\(/,
  /\bgetKindeServerSession\b/,
  /\bgetUser\s*\(/,
  /\bisAuthenticated\b/,
  /\bauthorization\b/i,
  /\bx-api-key\b/i,
  /\bCRON_SECRET\b/,
  /\bstatus\s*:\s*401\b/,
  /\bstatusCode\s*=\s*401\b/,
  /\.status\(\s*401\s*\)/,
  /\bunauthori[sz]ed\b/i,
  // Project-specific helpers: requireActor(), getCurrentUser(), ensureSession(), assertAdmin(), isAdmin()…
  /\b(?:get|require|ensure|assert|check|verify|with)(?:Current)?(?:Auth\w*|User|Session|Actor|Admin|Viewer|Principal|Member|Owner|Role|Account|Identity)\s*\(/,
  /\bisAdmin\s*\(/,
];

const MIDDLEWARE_AUTH_PATTERNS: readonly RegExp[] = [
  ...AUTH_PATTERNS,
  /\bclerkMiddleware\b/,
  /\bauthMiddleware\b/,
  /\bupdateSession\b/,
  /\bNextAuth\b/,
  /\bexport\s*\{\s*auth\s+as\s+(?:middleware|proxy)\s*\}/,
];

const RATE_LIMIT_RE =
  /\b(?:rate[-_ ]?limit\w*|ratelimit\w*|limiter\w*|throttle\w*|slowDown|arcjet|aj\.protect|tooManyRequests|bottleneck)\b|\b429\b/i;

export function hasAuthCheck(text: string): boolean {
  return AUTH_PATTERNS.some((re) => re.test(text));
}

export function hasRateLimit(text: string): boolean {
  return RATE_LIMIT_RE.test(text);
}

const MUTATING_EXPORT_RE =
  /\bexport\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)\b|\bexport\s+const\s+(?:POST|PUT|PATCH|DELETE)\b|\bexport\s*\{[^{}]*\b(?:POST|PUT|PATCH|DELETE)\b/;
const PAGES_MUTATING_RE = /\breq\.method\s*[!=]==?\s*["'`](?:POST|PUT|PATCH|DELETE)["'`]|\breq\.body\b/;

export function isMutatingRoute(file: SourceFile): boolean {
  const text = noCommentsOf(file);
  if (MUTATING_EXPORT_RE.test(text)) return true;
  if (isPagesApiRoute(file.relPath)) return PAGES_MUTATING_RE.test(text);
  return hasUseServer(file.content);
}

const DATA_LAYER_RE =
  /\b(?:prisma|supabase|supabaseAdmin|db|drizzle|mongoose|knex|kysely|firestore|sql|pool|redis|kv)\s*(?:\.|\(|`)|\.from\(\s*["'`]\w+["'`]\s*\)\s*\.\s*(?:select|insert|update|delete|upsert)\b/;

export function touchesDataLayer(file: SourceFile): boolean {
  return DATA_LAYER_RE.test(noCommentsOf(file));
}

const AI_CALL_PATTERNS: readonly RegExp[] = [
  /\bnew\s+OpenAI\s*\(/,
  /\bnew\s+Anthropic\s*\(/,
  /\bopenai\.(?:chat|responses|completions|images|audio)\b/,
  /\banthropic\.(?:messages|beta)\b/,
  /\bchat\.completions\.create\s*\(/,
  /\bmessages\.(?:create|stream)\s*\(/,
  /\bresponses\.create\s*\(/,
  /\b(?:generateText|streamText|generateObject|streamObject)\s*\(/,
  /api\.openai\.com/,
  /api\.anthropic\.com/,
  /from\s+["'](?:openai|@anthropic-ai\/sdk|@ai-sdk\/[\w-]+)["']/,
];

export function callsAiApi(file: SourceFile): boolean {
  const text = noCommentsOf(file);
  return AI_CALL_PATTERNS.some((re) => re.test(text));
}

export function firstMatchOffset(text: string, patterns: readonly RegExp[]): number {
  let best = -1;
  for (const re of patterns) {
    const m = re.exec(text);
    if (m && (best === -1 || m.index < best)) best = m.index;
  }
  return best;
}

/** Offset of the actual model call (preferred) or, failing that, the client construction. */
export function aiCallOffset(file: SourceFile): number {
  const text = noCommentsOf(file);
  const call = firstMatchOffset(text, AI_CALL_PATTERNS.slice(2, 10));
  return call >= 0 ? call : firstMatchOffset(text, AI_CALL_PATTERNS.slice(0, 2));
}

export interface MiddlewareInfo {
  file?: SourceFile;
  hasAuth: boolean;
  hasRateLimit: boolean;
}

const MIDDLEWARE_RE = /^(?:src\/)?(?:middleware|proxy)\.[cm]?[jt]s$/;

/** Next.js root middleware (`middleware.ts`, or `proxy.ts` in Next 16+). */
export function findMiddleware(ctx: ScanContext): MiddlewareInfo {
  const file = ctx.files.find((f) => MIDDLEWARE_RE.test(f.relPath));
  if (!file) return { hasAuth: false, hasRateLimit: false };
  const text = noCommentsOf(file);
  return {
    file,
    hasAuth: MIDDLEWARE_AUTH_PATTERNS.some((re) => re.test(text)),
    hasRateLimit: hasRateLimit(text),
  };
}

/** Exempt from the generic "missing auth" check: auth endpoints, webhooks (signature-verified), health probes, metadata. */
export function isPublicByDesign(relPath: string): boolean {
  return /(?:^|\/)api\/(?:.*\/)?(?:auth|webhooks?|health[z]?|status|ping|og|sitemap|robots|rss|feed|revalidate|trpc)(?:\/|\.|\[|$)/i.test(
    relPath,
  ) || /\[\.\.\.nextauth\]/.test(relPath) || /webhook/i.test(relPath);
}

/** Best-effort: is this module shipped to the browser? */
export function isLikelyClientFile(file: SourceFile, ctx: ScanContext): boolean {
  const rel = file.relPath;
  if (!isAnalyzableCode(file)) return false;
  if (hasUseServer(file.content)) return false;
  if (hasUseClient(file.content)) return true;
  if (/(?:^|\/)public\//.test(rel)) return true;
  if (/(?:^|\/)pages\//.test(rel) && !/(?:^|\/)pages\/api\//.test(rel) && !/(?:^|\/)pages\/_document\./.test(rel)) {
    return true;
  }
  if (/(?:^|\/)(?:components|hooks)\/.+\.[jt]sx$/.test(rel)) return true;
  const isVite = [...ctx.paths].some((p) => /^vite\.config\.[cm]?[jt]s$/.test(p));
  if (isVite && /^src\//.test(rel) && !/^src\/(?:server|api|lib\/server)\//.test(rel)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// One-hop import resolution: routes often delegate auth / rate limiting to
// local helpers (`import { rate, requireUser } from "@/lib/server/security"`).
// We resolve local imports, find the definitions of the helpers the route
// actually calls, and test their bodies with the same patterns.
// ---------------------------------------------------------------------------

// `[^{}]` (not `[^}]`): an unclosed `{` must not make every later `import {` rescan to the end of the file.
const NAMED_IMPORT_RE = /import\s+(?:type\s+)?(?:[\w$]+\s*,\s*)?\{([^{}]*)\}\s*from\s*["']([^"'\n]+)["']/g;
const RESOLVE_SUFFIXES = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".mts", "/index.ts", "/index.tsx", "/index.js"];

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function resolveLocalImport(ctx: ScanContext, fromRel: string, spec: string): SourceFile | undefined {
  const bases: string[] = [];
  if (spec.startsWith("./") || spec.startsWith("../")) {
    bases.push(path.posix.normalize(path.posix.join(path.posix.dirname(fromRel), spec)));
  } else if (/^[@~#]\//.test(spec)) {
    // Path alias: try `<ancestor>/src/<rest>` and `<ancestor>/<rest>` from the deepest ancestor up (monorepo-friendly).
    const rest = spec.slice(2);
    const parts = fromRel.split("/").slice(0, -1);
    for (let i = parts.length; i >= 0; i--) {
      const anc = parts.slice(0, i).join("/");
      const prefix = anc === "" ? "" : `${anc}/`;
      bases.push(`${prefix}src/${rest}`, `${prefix}${rest}`);
    }
  } else {
    return undefined; // package import
  }
  for (const base of bases) {
    const candidates = [base, base.replace(/\.[cm]?js$/, "")];
    for (const b of candidates) {
      for (const suffix of RESOLVE_SUFFIXES) {
        const p = `${b}${suffix}`;
        if (ctx.paths.has(p)) return ctx.files.find((f) => f.relPath === p);
      }
    }
  }
  return undefined;
}

function definitionBody(text: string, name: string): string | null {
  const re = new RegExp(`(?:function\\s*\\*?\\s*${escapeRe(name)}\\b|(?:const|let|var)\\s+${escapeRe(name)}\\s*[:=])`);
  const m = re.exec(text);
  if (!m) return null;
  const rest = text.slice(m.index, m.index + 4000);
  const next = rest.slice(1).search(/\n\s*export\s/);
  return next === -1 ? rest : rest.slice(0, next + 1);
}

export interface RouteGuards {
  auth: boolean;
  rateLimit: boolean;
}

const guardCache = new WeakMap<SourceFile, RouteGuards>();

/** Auth / rate-limit evidence in the file itself or in the local helpers it calls. */
export function routeGuards(ctx: ScanContext, file: SourceFile): RouteGuards {
  const cached = guardCache.get(file);
  if (cached) return cached;
  const text = noCommentsOf(file);
  const guards: RouteGuards = { auth: hasAuthCheck(text), rateLimit: hasRateLimit(text) };
  if (!guards.auth || !guards.rateLimit) {
    for (const m of matchAll(NAMED_IMPORT_RE, text, 100)) {
      const target = resolveLocalImport(ctx, file.relPath, m[2] ?? "");
      if (!target) continue;
      const targetText = noCommentsOf(target);
      for (const spec of (m[1] ?? "").split(",")) {
        const cleaned = spec.trim().replace(/^type\s+/, "");
        if (!cleaned) continue;
        const [orig = "", local = orig] = cleaned.split(/\s+as\s+/).map((s) => s.trim());
        if (!new RegExp(`\\b${escapeRe(local)}\\s*\\(`).test(text)) continue; // imported but never called
        const body = definitionBody(targetText, orig);
        if (!body) continue;
        if (!guards.auth && hasAuthCheck(body)) guards.auth = true;
        if (!guards.rateLimit && hasRateLimit(body)) guards.rateLimit = true;
      }
      if (guards.auth && guards.rateLimit) break;
    }
  }
  guardCache.set(file, guards);
  return guards;
}
