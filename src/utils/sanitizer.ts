import { SECRET_PATTERNS, maskSecret } from "./secretPatterns.js";

export const REDACTED = "[REDACTED]";

const PRIVATE_KEY_BLOCK_RE =
  /-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY( BLOCK)?-----(?=(?:\s|\\[nr])*(?:[A-Za-z0-9+/=]{20,}|Proc-Type:))[\s\S]*?(?:-----END \1PRIVATE KEY\2-----|$)/g;

/** Any JWT. Anon keys are public, but redacting every JWT is the safe default for shared context. */
const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;

/** `apiKey: "..."`, `password = '...'`, `"client_secret": "..."` */
const SECRET_ASSIGNMENT_RE =
  /((?:api[_-]?key|apikey|secret|token|password|passwd|pwd|private[_-]?key|client[_-]?secret|access[_-]?key|auth[_-]?token|service[_-]?role)[\w-]*["']?\s*[:=]\s*)(["'`])([^"'`\n]{6,})\2/gi;

/** `.env` style `STRIPE_SECRET_KEY=sk_...` */
const ENV_ASSIGNMENT_RE =
  /^(\s*(?:export\s+)?[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASS|PRIVATE|DSN|DATABASE_URL|CONNECTION|CREDENTIALS?)[A-Z0-9_]*\s*=\s*)(\S.*)$/gm;

/** `postgres://user:password@host` */
const URL_CREDENTIALS_RE = /\b([a-z][a-z0-9+.-]*:\/\/[^\s:/@'"`]+:)([^\s@/'"`]+)(@)/gi;

const BEARER_RE = /(\bBearer\s+)([A-Za-z0-9._~+/-]{20,}=*)/g;

/**
 * Redact every secret-like substring in `text` with `[REDACTED]`.
 * Deliberately aggressive: over-redaction is harmless, a leak is not.
 */
export function sanitize(text: string, replacement: string = REDACTED): string {
  let out = text.replace(PRIVATE_KEY_BLOCK_RE, `[REDACTED PRIVATE KEY]`);
  for (const pattern of SECRET_PATTERNS) {
    if (pattern.ruleId === "secrets/private-key") continue;
    out = out.replace(new RegExp(pattern.regex.source, pattern.regex.flags), replacement);
  }
  out = out.replace(JWT_RE, replacement);
  out = out.replace(SECRET_ASSIGNMENT_RE, (_m, lhs: string, q: string, value: string) =>
    value === replacement || value.startsWith("[REDACTED") ? `${lhs}${q}${value}${q}` : `${lhs}${q}${replacement}${q}`,
  );
  out = out.replace(ENV_ASSIGNMENT_RE, (_m, lhs: string) => `${lhs}${replacement}`);
  out = out.replace(URL_CREDENTIALS_RE, `$1${replacement}$3`);
  out = out.replace(BEARER_RE, `$1${replacement}`);
  return out;
}

const MAX_SNIPPET = 200;

function truncateAround(text: string, focus: number): string {
  if (text.length <= MAX_SNIPPET) return text;
  const start = Math.max(0, Math.min(focus - 60, text.length - MAX_SNIPPET));
  const slice = text.slice(start, start + MAX_SNIPPET);
  return `${start > 0 ? "…" : ""}${slice}${start + MAX_SNIPPET < text.length ? "…" : ""}`;
}

/** Sanitize a single source line for display in a finding. */
export function sanitizeSnippet(line: string): string {
  const trimmed = line.trim();
  return truncateAround(sanitize(trimmed), 0);
}

/**
 * Build a snippet for a line that contains a known secret: the secret is shown
 * masked (`sk_live_****1a2b`) and everything around it is sanitized independently.
 */
export function maskSecretInLine(line: string, secret: string): string {
  const trimmed = line.trim();
  const masked = maskSecret(secret);
  const parts = trimmed.split(secret).map((segment) => sanitize(segment));
  const joined = parts.join(masked);
  return truncateAround(joined, Math.max(0, joined.indexOf(masked)));
}
