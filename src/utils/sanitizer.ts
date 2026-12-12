import { SECRET_PATTERNS, findJwts, maskSecret, type TextMatch } from "./secretPatterns.js";

export const REDACTED = "[REDACTED]";

/*
 * Every regex here runs on whole files (up to 1 MB, often one minified line)
 * from repositories the user may not trust, so each one must be linear:
 * a match may only start where a scan cannot be restarted from inside the
 * same run (lookbehind anchors), and keyword checks happen in callbacks on an
 * already-captured identifier instead of inside the regex.
 */

/**
 * Between a PEM header and its key material: whitespace, escaped `\n`/`\r`
 * (JSON service-account files), and the quotes, commas and `+` of a key split
 * into string literals (`["-----BEGIN…", "MIIE…"].join("\n")`).
 */
const PEM_GAP = String.raw`(?:\s|\\[nr]|["'\`,+])*`;
const PRIVATE_KEY_BLOCK_RE = new RegExp(
  String.raw`-----BEGIN ((?:[A-Z0-9]+ )*)PRIVATE KEY( BLOCK)?-----(?=${PEM_GAP}(?:[A-Za-z0-9+/=]{20,}|Proc-Type:))[\s\S]*?(?:-----END \1PRIVATE KEY\2-----|$)`,
  "g",
);
const PRIVATE_KEY_MARKER_RE = /PRIVATE KEY(?: BLOCK)?-----/;
/** Base64 key-material lines (64 chars in PEM). Only redacted in text that contains a private-key marker. */
const KEY_MATERIAL_RE = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{40,}={0,2}/g;

/** Keywords that make an identifier secret-bearing: `apiKey`, `client_secret`, `DB_PASSWORD`… */
const SECRET_NAME_RE =
  /api[_-]?key|apikey|secret|token|password|passwd|pwd|private[_-]?key|client[_-]?secret|access[_-]?key|auth[_-]?token|service[_-]?role/i;

/**
 * `apiKey: "..."`, `password = '...'`, `"client_secret": "..."`. The identifier
 * is captured whole (it can only start after a non-identifier character) and
 * tested against SECRET_NAME_RE in the callback.
 */
const SECRET_ASSIGNMENT_RE = /(?<![\w$-])([\w$-]+)(["']?\s*[:=]\s*)(["'`])([^"'`\n]{6,})\3/g;

const ENV_SECRET_NAME_RE = /KEY|SECRET|TOKEN|PASSWORD|PASS|PRIVATE|DSN|DATABASE_URL|CONNECTION|CREDENTIALS?/;
/** `.env` style `STRIPE_SECRET_KEY=sk_...`. `[ \t]` (not `\s`) so a match never spans lines. */
const ENV_ASSIGNMENT_RE = /^([ \t]*(?:export[ \t]+)?)([A-Z0-9_]+)([ \t]*=[ \t]*)(\S.*)$/gm;

/** `postgres://user:password@host`. The scheme can only start at the beginning of a `[a-z0-9+.-]` run. */
const URL_CREDENTIALS_RE = /(?<![a-z0-9+.-])([a-z][a-z0-9+.-]*:\/\/[^\s:/@'"`]+:)([^\s@/'"`]+)(@)/gi;

const BEARER_RE = /(\bBearer\s+)([A-Za-z0-9._~+/-]{20,}=*)/g;

/** Replace non-overlapping, ascending matches with `replacement`. */
function replaceMatches(text: string, matches: Iterable<TextMatch>, replacement: string): string {
  let out = "";
  let last = 0;
  for (const m of matches) {
    if (m.index < last) continue;
    out += text.slice(last, m.index) + replacement;
    last = m.index + m.value.length;
  }
  return last === 0 ? text : out + text.slice(last);
}

/** Keep the original line count so line-numbered excerpts still match the file. */
function redactBlock(block: string, label: string): string {
  const newlines = block.match(/\n/g)?.length ?? 0;
  return label + "\n".repeat(newlines);
}

/**
 * Redact every secret-like substring in `text` with `[REDACTED]`.
 * Deliberately aggressive: over-redaction is harmless, a leak is not.
 */
export function sanitize(text: string, replacement: string = REDACTED): string {
  let out = text.replace(PRIVATE_KEY_BLOCK_RE, (block) => redactBlock(block, "[REDACTED PRIVATE KEY]"));
  if (PRIVATE_KEY_MARKER_RE.test(out)) out = out.replace(KEY_MATERIAL_RE, replacement);
  out = replaceMatches(out, findJwts(out), replacement);
  for (const pattern of SECRET_PATTERNS) {
    if (pattern.ruleId === "secrets/private-key" || pattern.ruleId === "secrets/supabase-service-role-jwt") continue;
    out = replaceMatches(out, pattern.find(out), replacement);
  }
  out = out.replace(SECRET_ASSIGNMENT_RE, (match, name: string, op: string, q: string, value: string) => {
    if (!SECRET_NAME_RE.test(name) || value === replacement || value.startsWith("[REDACTED")) return match;
    return `${name}${op}${q}${replacement}${q}`;
  });
  out = out.replace(ENV_ASSIGNMENT_RE, (match, lead: string, name: string, op: string) =>
    ENV_SECRET_NAME_RE.test(name) ? `${lead}${name}${op}${replacement}` : match,
  );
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
