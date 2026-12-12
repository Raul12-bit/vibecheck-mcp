import { codeOf, isAnalyzableCode, lineOf, lineText, noCommentsOf } from "../utils/code.js";
import { createFinding } from "./finding.js";
import {
  aiCallOffset,
  callsAiApi,
  findMiddleware,
  isLikelyClientFile,
  isPagesApiRoute,
  isServerEntrypoint,
  routeGuards,
} from "./patterns.js";
import type { Finding, ScanContext, Scanner } from "./types.js";

// --- Stripe webhooks --------------------------------------------------------------

const STRIPE_EVENT_RE =
  /\b(?:checkout\.session\.(?:completed|async_payment_succeeded)|payment_intent\.succeeded|invoice\.(?:paid|payment_succeeded|payment_failed)|customer\.subscription\.(?:created|updated|deleted))\b/;
const CONSTRUCT_EVENT_RE = /\bconstructEvent(?:Async)?\s*\(/;
/** Re-fetching the event from Stripe by id is an accepted alternative to signature checks. */
const EVENT_REFETCH_RE = /\bevents\.retrieve\s*\(/;
const PARSED_BODY_RE = /\b(?:req|request)\.json\s*\(/;
const RAW_BODY_RE = /\.text\s*\(\s*\)|\.arrayBuffer\s*\(|\bbuffer\s*\(|\brawBody\b|\bgetRawBody\b|\bbodyParser\s*:\s*false\b|\braw\s*\(/;

/**
 * Event names live in string literals (`case "invoice.paid":`), so they are
 * matched on comment-free text; the handler shape (`event.type`, a `stripe`
 * identifier) is matched on code with strings blanked, so docs or messages
 * that merely mention Stripe events don't qualify.
 */
function isStripeWebhookHandler(rel: string, text: string, code: string): boolean {
  const handlerShape = /\bstripe\b|\bevent\.type\b|\bwebhooks?\b/i.test(code);
  if (STRIPE_EVENT_RE.test(text) && handlerShape) return true;
  return /webhook/i.test(rel) && /\bstripe\b/i.test(code);
}

function scanStripeWebhooks(ctx: ScanContext): Finding[] {
  const findings: Finding[] = [];
  for (const file of ctx.files) {
    if (!isAnalyzableCode(file)) continue;
    if (isLikelyClientFile(file, ctx)) continue;
    const text = noCommentsOf(file);
    if (!isStripeWebhookHandler(file.relPath, text, codeOf(file))) continue;

    const eventMatch = STRIPE_EVENT_RE.exec(text);
    const line = eventMatch ? lineOf(file, eventMatch.index) : 1;

    if (!CONSTRUCT_EVENT_RE.test(text) && !EVENT_REFETCH_RE.test(text)) {
      findings.push(
        createFinding({
          ruleId: "payments/stripe-webhook-unverified",
          severity: "CRITICAL",
          category: "payments",
          file: file.relPath,
          line,
          message:
            "Stripe webhook handler never verifies the signature — anyone can POST a fake `checkout.session.completed` and get paid features for free.",
          remediationHint:
            "Read the raw body (`await req.text()`), then `stripe.webhooks.constructEvent(body, req.headers.get('stripe-signature')!, process.env.STRIPE_WEBHOOK_SECRET!)` and return 400 on failure.",
          snippet: lineText(file, line),
        }),
      );
      continue;
    }

    const pagesRoute = isPagesApiRoute(file.relPath);
    const parsedBody = PARSED_BODY_RE.test(text) && !RAW_BODY_RE.test(text);
    const pagesBodyParser = pagesRoute && !/\bbodyParser\s*:\s*false\b/.test(text);
    if (CONSTRUCT_EVENT_RE.test(text) && (parsedBody || pagesBodyParser)) {
      const cm = CONSTRUCT_EVENT_RE.exec(text);
      const l = cm ? lineOf(file, cm.index) : line;
      findings.push(
        createFinding({
          ruleId: "payments/stripe-webhook-parsed-body",
          severity: "MEDIUM",
          category: "payments",
          file: file.relPath,
          line: l,
          message:
            "Signature is checked against a parsed/re-serialized body — verification will fail in production, which usually tempts people to remove it.",
          remediationHint: pagesRoute
            ? "Export `export const config = { api: { bodyParser: false } }` and pass the raw buffer to constructEvent."
            : "Use `const body = await req.text()` (not `req.json()`) and pass that string to constructEvent.",
          snippet: lineText(file, l),
        }),
      );
    }
  }
  return findings;
}

// --- AI endpoints -------------------------------------------------------------------

const MAX_TOKENS_RE =
  /\b(?:max_tokens|maxTokens|max_output_tokens|maxOutputTokens|max_completion_tokens|maxCompletionTokens)\b/;

function scanAiRoutes(ctx: ScanContext): Finding[] {
  const findings: Finding[] = [];
  const middleware = findMiddleware(ctx);

  for (const file of ctx.files) {
    if (!isServerEntrypoint(file) || !callsAiApi(file)) continue;
    const text = noCommentsOf(file);
    const offset = aiCallOffset(file);
    const line = offset >= 0 ? lineOf(file, offset) : 1;
    const snippet = lineText(file, line);
    const guards = routeGuards(ctx, file);
    const authed = guards.auth || middleware.hasAuth;

    if (!authed) {
      findings.push(
        createFinding({
          ruleId: "ai/route-no-auth",
          severity: "HIGH",
          category: "ai",
          file: file.relPath,
          line,
          message:
            "AI endpoint calls a paid LLM API without authentication — anyone can run unlimited prompts on your API bill.",
          remediationHint:
            "Require a signed-in user before calling the model (return 401 otherwise) and attribute usage to that user.",
          snippet,
        }),
      );
    }
    if (!guards.rateLimit && !middleware.hasRateLimit) {
      findings.push(
        createFinding({
          ruleId: "ai/route-no-rate-limit",
          severity: "MEDIUM",
          category: "ai",
          file: file.relPath,
          line,
          message: "AI endpoint has no rate limiting — a single user (or bot) can burn through your token budget.",
          remediationHint:
            "Add a per-user/IP limiter (e.g. @upstash/ratelimit sliding window) and a daily quota; return 429 when exceeded.",
          snippet,
          key: "rate",
        }),
      );
    }
    if (!MAX_TOKENS_RE.test(text)) {
      findings.push(
        createFinding({
          ruleId: "ai/no-max-tokens",
          severity: "MEDIUM",
          category: "ai",
          file: file.relPath,
          line,
          message: "LLM call without an explicit output-token cap — cost per request is unbounded.",
          remediationHint:
            "Set `max_tokens` / `max_completion_tokens` / `maxOutputTokens`, and cap the length of user input before sending it.",
          snippet,
          key: "tokens",
        }),
      );
    }
  }
  return findings;
}

export const paymentsAiScanner: Scanner = {
  name: "payments_ai",
  scan(ctx: ScanContext): Finding[] {
    return [...scanStripeWebhooks(ctx), ...scanAiRoutes(ctx)];
  },
};
