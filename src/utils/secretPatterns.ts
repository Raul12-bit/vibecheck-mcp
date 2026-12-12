import type { Severity } from "../scanners/types.js";

export interface SecretPattern {
  ruleId: string;
  name: string;
  /** Must be global (`g`). */
  regex: RegExp;
  severity: Severity;
  remediation: string;
  /** Extra check on the full match to cut false positives (placeholders, docs examples). */
  validate?: (match: string) => boolean;
}

const PLACEHOLDER_RE = /(x{6,}|your[_-]?|example|placeholder|dummy|changeme|redacted|\*{3,}|<[^>]*>|\.\.\.)/i;

/** Heuristic: real keys mix letters and digits and are not placeholder text. */
export function looksLikeRealSecret(body: string): boolean {
  if (PLACEHOLDER_RE.test(body)) return false;
  if (!/[0-9]/.test(body) || !/[A-Za-z]/.test(body)) return false;
  if (/^(.)\1+$/.test(body)) return false;
  return true;
}

function decodeJwtPayload(jwt: string): Record<string, unknown> | null {
  const part = jwt.split(".")[1];
  if (!part) return null;
  try {
    const json = Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    const parsed: unknown = JSON.parse(json);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function isServiceRoleJwt(jwt: string): boolean {
  return decodeJwtPayload(jwt)?.["role"] === "service_role";
}

export const SECRET_PATTERNS: readonly SecretPattern[] = [
  {
    ruleId: "secrets/anthropic-key",
    name: "Anthropic API key",
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}/g,
    severity: "CRITICAL",
    remediation:
      "Revoke the key in the Anthropic Console, move it to a server-only env var (e.g. ANTHROPIC_API_KEY) and never ship it to the browser.",
    validate: (m) => looksLikeRealSecret(m.slice(7)),
  },
  {
    ruleId: "secrets/openai-key",
    name: "OpenAI API key",
    regex: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}/g,
    severity: "CRITICAL",
    remediation:
      "Revoke the key at platform.openai.com, store it in a server-only env var (OPENAI_API_KEY) and call OpenAI only from server code.",
    validate: (m) => looksLikeRealSecret(m.slice(3)) && /[A-Z]/.test(m) && /[a-z]/.test(m.slice(3)),
  },
  {
    ruleId: "secrets/stripe-live-key",
    name: "Stripe live secret/restricted key",
    regex: /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}/g,
    severity: "CRITICAL",
    remediation:
      "Roll the key immediately in the Stripe Dashboard (Developers → API keys) and load it from a server-only env var (STRIPE_SECRET_KEY).",
    validate: (m) => looksLikeRealSecret(m.slice(8)),
  },
  {
    ruleId: "secrets/stripe-test-key",
    name: "Stripe test secret key",
    regex: /\bsk_test_[A-Za-z0-9]{16,}/g,
    severity: "LOW",
    remediation: "Test keys cannot move real money, but keep them in env vars so a live key never ends up in the same spot.",
    validate: (m) => looksLikeRealSecret(m.slice(8)),
  },
  {
    ruleId: "secrets/stripe-webhook-secret",
    name: "Stripe webhook signing secret",
    regex: /\bwhsec_[A-Za-z0-9]{24,}/g,
    severity: "HIGH",
    remediation: "Roll the endpoint secret in the Stripe Dashboard and read it from STRIPE_WEBHOOK_SECRET at runtime.",
    validate: (m) => looksLikeRealSecret(m.slice(6)),
  },
  {
    ruleId: "secrets/supabase-service-role-jwt",
    name: "Supabase service_role JWT",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    severity: "CRITICAL",
    remediation:
      "The service_role key bypasses Row Level Security. Rotate the JWT secret / API keys in Supabase and use the key only in server code via SUPABASE_SERVICE_ROLE_KEY.",
    validate: isServiceRoleJwt,
  },
  {
    ruleId: "secrets/supabase-secret-key",
    name: "Supabase secret API key",
    regex: /\bsb_secret_[A-Za-z0-9_-]{20,}/g,
    severity: "CRITICAL",
    remediation: "Revoke the secret key in Supabase (Project Settings → API Keys) and keep it server-side only.",
    validate: (m) => looksLikeRealSecret(m.slice(10)),
  },
  {
    ruleId: "secrets/aws-access-key",
    name: "AWS access key id",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    severity: "CRITICAL",
    remediation: "Deactivate the key in IAM, rotate the paired secret and prefer short-lived role credentials.",
    validate: (m) => !m.includes("EXAMPLE"),
  },
  {
    ruleId: "secrets/github-token",
    name: "GitHub token",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}/g,
    severity: "CRITICAL",
    remediation: "Revoke the token at github.com/settings/tokens and use a scoped secret store or GitHub Actions secrets.",
    validate: (m) => looksLikeRealSecret(m.replace(/^(gh[pousr]_|github_pat_)/, "")),
  },
  {
    ruleId: "secrets/private-key",
    name: "Private key block",
    // Header must be followed by real key material (also as escaped `\n` in JSON service-account files),
    // so code that merely checks for the header string is not reported.
    regex: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?=(?:\s|\\[nr])*(?:[A-Za-z0-9+/=]{20,}|Proc-Type:))/g,
    severity: "CRITICAL",
    remediation: "Remove the key from the repository, rotate it, and load it from a secret manager or a git-ignored file.",
  },
];

const MASK_PREFIXES = [
  "sk-ant-",
  "sk-proj-",
  "sk-svcacct-",
  "sk-admin-",
  "sk-",
  "sk_live_",
  "rk_live_",
  "sk_test_",
  "whsec_",
  "sb_secret_",
  "github_pat_",
  "ghp_",
  "gho_",
  "ghu_",
  "ghs_",
  "ghr_",
  "AKIA",
  "ASIA",
  "eyJ",
];

/**
 * Mask a secret so it is recognisable but useless: `sk_live_****1a2b`.
 * Only the provider prefix and the last 4 characters survive, and only when the
 * secret is long enough that 4 characters reveal nothing meaningful.
 */
export function maskSecret(secret: string): string {
  if (secret.startsWith("-----BEGIN")) return "-----BEGIN PRIVATE KEY-----[REDACTED]";
  const prefix = MASK_PREFIXES.find((p) => secret.startsWith(p)) ?? "";
  const rest = secret.length - prefix.length;
  const tail = rest >= 16 ? secret.slice(-4) : "";
  return `${prefix}****${tail}`;
}
