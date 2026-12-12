import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { after, describe, it } from "node:test";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";

import { installSkill } from "../src/cli/init.js";
import { getAuditContext } from "../src/context.js";
import { corsScanner } from "../src/scanners/cors.js";
import { classifyPublicEnvName, nextjsScanner } from "../src/scanners/nextjs.js";
import { paymentsAiScanner } from "../src/scanners/payments_ai.js";
import { buildContext, computeScore, gradeFor, runScanners, scanProject } from "../src/scanners/runner.js";
import { secretsScanner } from "../src/scanners/secrets.js";
import { supabaseScanner } from "../src/scanners/supabase.js";
import type { Finding, Scanner } from "../src/scanners/types.js";
import { createServer } from "../src/server.js";
import { generateBadge, generateBadgeSvg, generateSocialSummary } from "../src/utils/badge.js";
import { stripCode } from "../src/utils/code.js";
import { isGitIgnored } from "../src/utils/files.js";
import { maskSecretInLine, sanitize } from "../src/utils/sanitizer.js";
import { maskSecret } from "../src/utils/secretPatterns.js";

// ---------------------------------------------------------------------------
// Fixtures. Fake secrets are assembled at runtime so this file itself never
// contains a string that matches a secret pattern (the repo scans itself).
// ---------------------------------------------------------------------------

const BODY = "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78St90";
const FAKE = {
  stripeLive: "sk_" + "live_" + BODY.slice(0, 24),
  stripeRestricted: "rk_" + "live_" + BODY.slice(2, 26),
  openai: "sk-" + "proj-" + BODY,
  anthropic: "sk-" + "ant-" + "api03-" + BODY.slice(0, 32),
  aws: "AKIA" + "Z7Q2M4N8P1R5T3V6",
  github: "ghp" + "_" + BODY.slice(0, 36),
  privateKey: "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAx9Zk3Lq8Vt2\n-----END RSA PRIVATE KEY-----",
};

function b64url(obj: object): string {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}
function jwt(role: string): string {
  return `${b64url({ alg: "HS256", typ: "JWT" })}.${b64url({ iss: "supabase", ref: "abcdefghijklmnop", role })}.${BODY.slice(0, 30)}`;
}

const tempRoots: string[] = [];
after(() => {
  for (const dir of tempRoots) rmSync(dir, { recursive: true, force: true });
});

function project(files: Record<string, string | Buffer>): string {
  const root = mkdtempSync(path.join(tmpdir(), "vibecheck-test-"));
  tempRoots.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(root, rel);
    mkdirSync(path.dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  return root;
}

function run(scanner: Scanner, files: Record<string, string>): Finding[] {
  const { ctx } = buildContext(project(files));
  return runScanners(ctx, [scanner]).findings;
}

function rules(findings: Finding[]): string[] {
  return findings.map((f) => f.ruleId).sort();
}

// ---------------------------------------------------------------------------

describe("secrets scanner", () => {
  it("detects every supported key type and never leaks the full secret", () => {
    const findings = run(secretsScanner, {
      "src/keys.ts": [
        `export const stripe = "${FAKE.stripeLive}";`,
        `export const restricted = "${FAKE.stripeRestricted}";`,
        `export const openai = "${FAKE.openai}";`,
        `export const anthropic = "${FAKE.anthropic}";`,
        `export const aws = "${FAKE.aws}";`,
        `export const gh = "${FAKE.github}";`,
        `export const sr = "${jwt("service_role")}";`,
      ].join("\n"),
      "certs/server.pem": FAKE.privateKey,
    });
    assert.deepEqual(rules(findings), [
      "secrets/anthropic-key",
      "secrets/aws-access-key",
      "secrets/github-token",
      "secrets/openai-key",
      "secrets/private-key",
      "secrets/stripe-live-key",
      "secrets/stripe-live-key",
      "secrets/supabase-service-role-jwt",
    ]);
    assert.ok(findings.every((f) => f.severity === "CRITICAL"));

    const serialized = JSON.stringify(findings);
    for (const secret of [...Object.values(FAKE), jwt("service_role")]) {
      assert.ok(!serialized.includes(secret), `full secret leaked: ${secret.slice(0, 10)}…`);
    }
    const stripe = findings.find((f) => f.file === "src/keys.ts" && f.line === 1);
    assert.match(stripe?.maskedSnippet ?? "", /sk_live_\*\*\*\*[A-Za-z0-9]{4}/);
  });

  it("detects private keys embedded in JSON service-account files", () => {
    const json = JSON.stringify({ type: "service_account", private_key: FAKE.privateKey });
    const findings = run(secretsScanner, { "firebase-admin.json": json });
    assert.deepEqual(rules(findings), ["secrets/private-key"]);
  });

  it("ignores placeholders, docs examples, anon JWTs and code that only checks a PEM header", () => {
    const header = "-----BEGIN " + "PRIVATE KEY-----";
    const findings = run(secretsScanner, {
      "src/pem.ts": `export const isPem = (s: string) => s.startsWith("${header}");\nexport const MASK = "${header}[REDACTED]";`,
      "README.md": [
        "OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "STRIPE_SECRET_KEY=sk_live_your_key_here_please_replace",
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
        `SUPABASE_ANON_KEY=${jwt("anon")}`,
      ].join("\n"),
    });
    assert.deepEqual(findings, []);
  });

  it("flags .env files that are not git-ignored", () => {
    const findings = run(secretsScanner, { ".env": "DATABASE_URL=postgres://localhost/dev\n" });
    assert.deepEqual(rules(findings), ["secrets/env-not-gitignored"]);
    assert.equal(findings[0]?.severity, "HIGH");
    assert.equal(findings[0]?.maskedSnippet, "", "env content must never appear in output");
  });

  it("accepts git-ignored .env files (including their secrets) and scans .env.example", () => {
    const findings = run(secretsScanner, {
      ".gitignore": "node_modules\n.env*\n!.env.example\n",
      ".env.local": `STRIPE_SECRET_KEY=${FAKE.stripeLive}\n`,
      ".env.example": `STRIPE_SECRET_KEY=${FAKE.stripeLive}\n`,
    });
    assert.deepEqual(rules(findings), ["secrets/stripe-live-key"]);
    assert.equal(findings[0]?.file, ".env.example");
  });
});

describe("gitignore matcher", () => {
  it("handles nested files, negation, anchors and directory rules", () => {
    const root = project({
      ".gitignore": "/config/\n*.local\n!keep.local\n",
      "apps/web/.gitignore": ".env\n",
      "apps/web/.env": "",
      "apps/api/.env": "",
      "config/.env": "",
      "x/keep.local": "",
      "x/drop.local": "",
    });
    assert.equal(isGitIgnored(root, "apps/web/.env"), true);
    assert.equal(isGitIgnored(root, "apps/api/.env"), false);
    assert.equal(isGitIgnored(root, "config/.env"), true);
    assert.equal(isGitIgnored(root, "x/keep.local"), false);
    assert.equal(isGitIgnored(root, "x/drop.local"), true);
  });
});

describe("supabase scanner", () => {
  it("flags public tables without RLS and permissive anon policies", () => {
    const findings = run(supabaseScanner, {
      "supabase/migrations/001_init.sql": [
        "create table public.profiles (id uuid primary key, user_id uuid);",
        "create table if not exists orders (id bigint primary key, user_id uuid);",
        "create table private.audit (id bigint);",
        "create temp table scratch (id int);",
        "alter table public.profiles enable row level security;",
        "create policy \"anyone can write\" on public.profiles for all to anon using (true) with check (true);",
        "-- create table commented_out (id int);",
      ].join("\n"),
    });
    const rls = findings.filter((f) => f.ruleId === "supabase/rls-disabled");
    assert.equal(rls.length, 1);
    assert.match(rls[0]?.message ?? "", /public\.orders/);
    assert.equal(rls[0]?.line, 2);
    assert.equal(rls[0]?.severity, "CRITICAL");

    const policy = findings.find((f) => f.ruleId === "supabase/permissive-policy");
    assert.equal(policy?.severity, "HIGH");
    assert.equal(policy?.line, 6);
  });

  it("tracks RLS across migration files and accepts owner-scoped policies", () => {
    const findings = run(supabaseScanner, {
      "supabase/migrations/001_tables.sql": "CREATE TABLE notes (id uuid, user_id uuid);",
      "supabase/migrations/002_rls.sql": [
        "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;",
        "CREATE POLICY own_notes ON notes FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);",
        "CREATE POLICY public_read ON notes AS RESTRICTIVE FOR SELECT USING (true);",
      ].join("\n"),
    });
    assert.deepEqual(findings, []);
  });

  it("reports RLS disabled again by a later migration", () => {
    const findings = run(supabaseScanner, {
      "supabase/migrations/001.sql": "create table items (id int); alter table items enable row level security;",
      "supabase/migrations/002.sql": "alter table items disable row level security;",
    });
    assert.deepEqual(rules(findings), ["supabase/rls-disabled"]);
  });

  it("flags the service_role key in client code but not in server code", () => {
    const findings = run(supabaseScanner, {
      "components/Admin.tsx": [
        '"use client";',
        'import { createClient } from "@supabase/supabase-js";',
        "export const sb = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);",
      ].join("\n"),
      "lib/supabase/admin.ts": [
        'import "server-only";',
        "export const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);",
      ].join("\n"),
      ".env.production": "VITE_SUPABASE_SERVICE_ROLE_KEY=abc\n",
    });
    assert.deepEqual(
      findings.map((f) => `${f.file}:${f.line}`).sort(),
      [".env.production:1", "components/Admin.tsx:3"],
    );
    assert.ok(findings.every((f) => f.severity === "CRITICAL"));
  });
});

describe("nextjs scanner", () => {
  it("classifies NEXT_PUBLIC_ names", () => {
    assert.equal(classifyPublicEnvName("NEXT_PUBLIC_STRIPE_SECRET_KEY"), "CRITICAL");
    assert.equal(classifyPublicEnvName("NEXT_PUBLIC_OPENAI_API_KEY"), "CRITICAL");
    assert.equal(classifyPublicEnvName("NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY"), "CRITICAL");
    assert.equal(classifyPublicEnvName("NEXT_PUBLIC_INTERNAL_API_TOKEN"), "HIGH");
    assert.equal(classifyPublicEnvName("NEXT_PUBLIC_SUPABASE_ANON_KEY"), null);
    assert.equal(classifyPublicEnvName("NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY"), null);
    assert.equal(classifyPublicEnvName("NEXT_PUBLIC_SITE_URL"), null);
  });

  it("flags secret-like NEXT_PUBLIC_ variables in env files and code", () => {
    const findings = run(nextjsScanner, {
      ".env.local": "NEXT_PUBLIC_OPENAI_API_KEY=x\nNEXT_PUBLIC_SUPABASE_ANON_KEY=y\n",
      "app/page.tsx": "export default function P() { return process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY; }",
    });
    assert.deepEqual(
      findings.map((f) => `${f.ruleId}@${f.file}:${f.line}`).sort(),
      ["nextjs/public-secret-env@.env.local:1", "nextjs/public-secret-env@app/page.tsx:1"],
    );
  });

  it("flags unauthenticated data-mutating API routes and accepts authenticated ones", () => {
    const findings = run(nextjsScanner, {
      "app/api/posts/route.ts": [
        "import { db } from '@/lib/db';",
        "export async function POST(req: Request) {",
        "  const body = await req.json();",
        "  // TODO: getServerSession() before release",
        "  await db.insert(posts).values(body);",
        "  return Response.json({ ok: true });",
        "}",
      ].join("\n"),
      "app/api/me/route.ts": [
        "import { auth } from '@/auth';",
        "import { ratelimit } from '@/lib/ratelimit';",
        "export async function POST(req: Request) {",
        "  const session = await auth();",
        "  if (!session) return new Response('Unauthorized', { status: 401 });",
        "  await ratelimit.limit(session.user.id);",
        "  await prisma.user.update({ where: { id: session.user.id }, data: {} });",
        "}",
      ].join("\n"),
      "app/api/health/route.ts": "export async function GET() { return Response.json({ ok: true }); }",
      "app/api/stripe/webhook/route.ts": "export async function POST() { await db.insert(x); }",
    });
    assert.deepEqual(rules(findings), ["nextjs/api-route-no-auth", "nextjs/api-route-no-rate-limit"]);
    const noAuth = findings.find((f) => f.ruleId === "nextjs/api-route-no-auth");
    assert.equal(noAuth?.file, "app/api/posts/route.ts");
    assert.equal(noAuth?.severity, "HIGH");
  });

  it("downgrades missing route auth to LOW when middleware enforces auth", () => {
    const findings = run(nextjsScanner, {
      "middleware.ts": "import { clerkMiddleware } from '@clerk/nextjs/server';\nexport default clerkMiddleware();",
      "pages/api/items.ts": "export default async function h(req, res) { if (req.method === 'POST') await prisma.item.create({ data: req.body }); }",
    });
    const noAuth = findings.find((f) => f.ruleId === "nextjs/api-route-no-auth");
    assert.equal(noAuth?.severity, "LOW");
  });

  it("flags dangerous sinks but ignores comments, strings and sanitized HTML", () => {
    const findings = run(nextjsScanner, {
      "app/post.tsx": [
        "export function Post({ html }: { html: string }) {",
        "  return <div dangerouslySetInnerHTML={{ __html: html }} />;",
        "}",
        "export const run = (code: string) => eval(code);",
        "export const fn = new Function('a', 'return a');",
      ].join("\n"),
      "app/safe.tsx": [
        "import DOMPurify from 'dompurify';",
        "// eval(userInput) was removed",
        "const msg = 'never use eval( or new Function( here';",
        "export const S = ({ h }: { h: string }) => <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(h) }} />;",
        "export const r = redis.eval('return 1');",
      ].join("\n"),
    });
    assert.deepEqual(
      findings.map((f) => `${f.ruleId}:${f.line}`).sort(),
      ["nextjs/dangerously-set-inner-html:2", "nextjs/eval:4", "nextjs/new-function:5"],
    );
  });
});

describe("payments & AI scanner", () => {
  it("flags a Stripe webhook without signature verification as CRITICAL", () => {
    const findings = run(paymentsAiScanner, {
      "app/api/webhooks/stripe/route.ts": [
        "import Stripe from 'stripe';",
        "export async function POST(req: Request) {",
        "  const event = await req.json();",
        "  if (event.type === 'checkout.session.completed') {",
        "    await grantPro(event.data.object.customer);",
        "  }",
        "  return new Response('ok');",
        "}",
      ].join("\n"),
    });
    assert.deepEqual(rules(findings), ["payments/stripe-webhook-unverified"]);
    assert.equal(findings[0]?.severity, "CRITICAL");
    assert.equal(findings[0]?.line, 4);
  });

  it("accepts a correctly verified webhook", () => {
    const findings = run(paymentsAiScanner, {
      "app/api/webhooks/stripe/route.ts": [
        "import Stripe from 'stripe';",
        "const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);",
        "export async function POST(req: Request) {",
        "  const body = await req.text();",
        "  const sig = req.headers.get('stripe-signature')!;",
        "  const event = stripe.webhooks.constructEvent(body, sig, process.env.STRIPE_WEBHOOK_SECRET!);",
        "  switch (event.type) { case 'invoice.paid': break; }",
        "}",
      ].join("\n"),
    });
    assert.deepEqual(findings, []);
  });

  it("warns when the signature is checked against a parsed body", () => {
    const findings = run(paymentsAiScanner, {
      "app/api/stripe-webhook/route.ts": [
        "export async function POST(req: Request) {",
        "  const json = await req.json();",
        "  const event = stripe.webhooks.constructEvent(JSON.stringify(json), sig, secret);",
        "  if (event.type === 'invoice.paid') {}",
        "}",
      ].join("\n"),
    });
    assert.deepEqual(rules(findings), ["payments/stripe-webhook-parsed-body"]);
  });

  it("flags unguarded AI routes and accepts guarded ones", () => {
    const findings = run(paymentsAiScanner, {
      "app/api/chat/route.ts": [
        "import OpenAI from 'openai';",
        "const openai = new OpenAI();",
        "export async function POST(req: Request) {",
        "  const { prompt } = await req.json();",
        "  const r = await openai.chat.completions.create({ model: 'gpt-4o', messages: [{ role: 'user', content: prompt }] });",
        "  return Response.json(r);",
        "}",
      ].join("\n"),
      "app/api/summarize/route.ts": [
        "import Anthropic from '@anthropic-ai/sdk';",
        "import { auth } from '@/auth';",
        "import { ratelimit } from '@/lib/ratelimit';",
        "const anthropic = new Anthropic();",
        "export async function POST(req: Request) {",
        "  const session = await auth();",
        "  if (!session) return new Response(null, { status: 401 });",
        "  const { success } = await ratelimit.limit(session.user.id);",
        "  if (!success) return new Response(null, { status: 429 });",
        "  return Response.json(await anthropic.messages.create({ model: 'claude-sonnet-5-5', max_tokens: 512, messages: [] }));",
        "}",
      ].join("\n"),
    });
    assert.deepEqual(rules(findings), ["ai/no-max-tokens", "ai/route-no-auth", "ai/route-no-rate-limit"]);
    assert.ok(findings.every((f) => f.file === "app/api/chat/route.ts"));
    assert.ok(findings.every((f) => f.line === 5), "points at the model call, not the client constructor");
    assert.equal(findings.find((f) => f.ruleId === "ai/route-no-auth")?.severity, "HIGH");
  });
});

describe("cors scanner", () => {
  it("rates wildcard + credentials HIGH and plain public wildcard LOW", () => {
    const findings = run(corsScanner, {
      "app/api/account/route.ts": [
        "export async function GET() {",
        "  return new Response('{}', { headers: {",
        "    'Access-Control-Allow-Origin': '*',",
        "    'Access-Control-Allow-Credentials': 'true',",
        "  } });",
        "}",
      ].join("\n"),
      "server/public-api.js": "app.use(cors());",
    });
    const byFile = Object.fromEntries(findings.map((f) => [f.file, f.severity]));
    assert.deepEqual(byFile, { "app/api/account/route.ts": "HIGH", "server/public-api.js": "LOW" });
  });

  it("flags reflected origins with credentials and wildcard headers in next.config", () => {
    const findings = run(corsScanner, {
      "server/app.js": "app.use(cors({ origin: true, credentials: true }));",
      "next.config.js":
        "module.exports = { async headers() { return [{ source: '/api/:path*', headers: [{ key: 'Access-Control-Allow-Origin', value: '*' }] }]; } };",
    });
    assert.deepEqual(
      findings.map((f) => `${f.ruleId}:${f.severity}`).sort(),
      ["cors/reflected-origin:HIGH", "cors/wildcard-origin:MEDIUM"],
    );
  });

  it("accepts an explicit allow-list", () => {
    const findings = run(corsScanner, {
      "server/app.js": "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));",
    });
    assert.deepEqual(findings, []);
  });
});

describe("sanitizer", () => {
  it("masks secrets as prefix + **** + last 4", () => {
    assert.equal(maskSecret(FAKE.stripeLive), `sk_live_****${FAKE.stripeLive.slice(-4)}`);
    assert.equal(maskSecret(FAKE.anthropic).startsWith("sk-ant-****"), true);
    assert.equal(maskSecret("sk_live_short"), "sk_live_****");
    assert.equal(maskSecret(FAKE.privateKey), "-----BEGIN PRIVATE KEY-----[REDACTED]");
  });

  it("redacts every secret-like value from code excerpts", () => {
    const input = [
      `const stripe = new Stripe("${FAKE.stripeLive}");`,
      `const k = '${FAKE.openai}';`,
      `const cfg = { apiKey: "plain-text-secret-value" };`,
      `const db = "postgres://admin:hunter2pass@db.example.com:5432/app";`,
      `headers: { Authorization: "Bearer ${BODY}" }`,
      `const anon = "${jwt("anon")}";`,
      FAKE.privateKey,
      "const user = process.env.SUPABASE_SERVICE_ROLE_KEY;",
    ].join("\n");
    const out = sanitize(input);
    for (const secret of [FAKE.stripeLive, FAKE.openai, "plain-text-secret-value", "hunter2pass", BODY, jwt("anon"), "MIIEowIBAAKCAQEAx9Zk3Lq8Vt2"]) {
      assert.ok(!out.includes(secret), `not redacted: ${secret.slice(0, 12)}`);
    }
    assert.match(out, /\[REDACTED\]/);
    assert.match(out, /\[REDACTED PRIVATE KEY\]/);
    assert.match(out, /process\.env\.SUPABASE_SERVICE_ROLE_KEY/, "env references are not secrets");
  });

  it("keeps the masked secret readable inside a snippet", () => {
    const snippet = maskSecretInLine(`  const key = "${FAKE.stripeLive}"; // token = "abcdefgh"`, FAKE.stripeLive);
    assert.ok(snippet.includes(`sk_live_****${FAKE.stripeLive.slice(-4)}`));
    assert.ok(!snippet.includes(FAKE.stripeLive));
  });
});

describe("code stripping", () => {
  it("blanks comments and literals but preserves offsets and lines", () => {
    const src = "const a = 'eval(x)'; // eval(y)\nconst r = /eval\\(/g;\nconst t = `${eval(z)} eval(w)`;\n";
    const out = stripCode(src);
    assert.equal(out.length, src.length);
    assert.equal(out.split("\n").length, src.split("\n").length);
    const evals = [...out.matchAll(/eval\(/g)];
    assert.equal(evals.length, 1, "only the eval inside the template expression is real code");
  });
});

describe("runner & scoring", () => {
  it("computes weighted, clamped scores and grades", () => {
    assert.equal(computeScore([]), 100);
    assert.equal(computeScore([{ severity: "CRITICAL" }]), 75);
    assert.equal(computeScore([{ severity: "HIGH" }, { severity: "MEDIUM" }, { severity: "LOW" }]), 76);
    assert.equal(computeScore(Array.from({ length: 5 }, () => ({ severity: "CRITICAL" as const }))), 0);
    assert.deepEqual([100, 90, 89, 80, 79, 70, 69, 60, 59, 0].map(gradeFor), ["A", "A", "B", "B", "C", "C", "D", "D", "F", "F"]);
  });

  it("returns a perfect score for an empty directory", () => {
    const result = scanProject(project({}));
    assert.equal(result.score, 100);
    assert.equal(result.grade, "A");
    assert.equal(result.summary.total, 0);
    assert.equal(result.stats.filesScanned, 0);
  });

  it("throws a readable error for missing paths", () => {
    assert.throws(() => scanProject(path.join(tmpdir(), "vibecheck-does-not-exist-42")), /does not exist/);
  });

  it("skips ignored dirs, lockfiles, binaries and files over 1 MB", () => {
    const secretLine = `const k = "${FAKE.stripeLive}";`;
    const root = project({
      "node_modules/pkg/index.js": secretLine,
      ".next/server/app.js": secretLine,
      "dist/out.js": secretLine,
      "coverage/lcov.js": secretLine,
      "package-lock.json": secretLine,
      "big.js": `${secretLine}\n${"x".repeat(1024 * 1024)}`,
      "image.png": secretLine,
      "blob.dat": Buffer.concat([Buffer.from(secretLine), Buffer.from([0, 1, 2])]),
      "src/ok.ts": "export const ok = true;",
    });
    const result = scanProject(root);
    assert.equal(result.summary.total, 0);
    assert.equal(result.stats.filesScanned, 1);
    assert.ok(result.stats.filesSkipped >= 4);
  });

  it("scores a realistic vulnerable app low and a clean app high", () => {
    const vulnerable = scanProject(
      project({
        ".env": `STRIPE_SECRET_KEY=${FAKE.stripeLive}\nNEXT_PUBLIC_OPENAI_API_KEY=x\n`,
        "supabase/migrations/001.sql": "create table profiles (id uuid);",
        "app/api/webhooks/stripe/route.ts":
          "export async function POST(req: Request) { const e = await req.json(); if (e.type === 'checkout.session.completed') { await stripe.customers.update(e.id, {}); } }",
      }),
    );
    assert.ok(vulnerable.summary.CRITICAL >= 4, JSON.stringify(vulnerable.summary));
    assert.equal(vulnerable.score, 0);
    assert.equal(vulnerable.grade, "F");
    assert.ok(!JSON.stringify(vulnerable).includes(FAKE.stripeLive));

    const clean = scanProject(
      project({
        ".gitignore": ".env*\n",
        ".env.local": `STRIPE_SECRET_KEY=${FAKE.stripeLive}\n`,
        "supabase/migrations/001.sql":
          "create table profiles (id uuid, user_id uuid);\nalter table profiles enable row level security;\ncreate policy p on profiles for select to authenticated using (auth.uid() = user_id);",
        "app/page.tsx": "export default function Home() { return <main>Hello</main>; }",
      }),
    );
    assert.equal(clean.score, 100);
    assert.deepEqual(clean.findings, []);
  });
});

describe("audit context", () => {
  it("ranks critical files, redacts secrets, excludes .env and truncates to 250 lines", () => {
    const root = project({
      ".env": `STRIPE_SECRET_KEY=${FAKE.stripeLive}`,
      "app/api/webhooks/stripe/route.ts": `const stripe = new Stripe("${FAKE.stripeLive}");\nexport async function POST() {}`,
      "app/api/data/route.ts": Array.from({ length: 400 }, (_, i) => `// line ${i + 1}`).join("\n"),
      "supabase/migrations/001.sql": "create table t (id int);",
      "app/page.tsx": "export default function P() { return null; }",
    });
    const ctx = getAuditContext(root, 15);
    const paths = ctx.files.map((f) => f.path);
    assert.equal(paths[0], "app/api/webhooks/stripe/route.ts");
    assert.ok(!paths.includes(".env"));
    assert.ok(!paths.includes("app/page.tsx"), "files with no security signal are not included");
    assert.ok(!JSON.stringify(ctx).includes(FAKE.stripeLive));
    const big = ctx.files.find((f) => f.path === "app/api/data/route.ts");
    assert.equal(big?.truncated, true);
    assert.equal(big?.includedLines, 250);
    assert.equal(big?.totalLines, 400);
    assert.equal(getAuditContext(root, 1).files.length, 1);
  });
});

describe("badge", () => {
  it("produces a valid, escaped SVG with score-based colors", () => {
    const svg = generateBadgeSvg({ score: 92, criticalCount: 0 });
    assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"[^>]*>.*<\/svg>$/s);
    assert.match(svg, /Vibe-Checked/);
    assert.match(svg, /92\/100/);
    assert.match(svg, /#2ea44f/);
    assert.match(generateBadgeSvg({ score: 95, criticalCount: 2 }), /#e05d44/);
    assert.match(generateBadgeSvg({ score: 150, criticalCount: 0 }), /100\/100/);
    const b = generateBadge({ score: 41.6, criticalCount: 1, projectName: '<script>"x"</script>' });
    assert.equal(b.score, 42);
    assert.equal(b.grade, "F");
    assert.ok(!b.svg.includes("<script>"));
  });

  it("writes a 2-line social summary that fits in a post", () => {
    const text = generateSocialSummary({ score: 54, criticalCount: 2, projectName: "acme-saas" });
    const lines = text.split("\n");
    assert.equal(lines.length, 2);
    assert.match(lines[0] ?? "", /acme-saas scored 54\/100 \(F\).*2 critical issues/);
    assert.ok(text.length <= 280);
  });
});

describe("init", () => {
  it("installs the skill and refuses to overwrite a modified copy without --force", () => {
    const cwd = project({});
    const first = installSkill(cwd);
    assert.equal(first.status, "installed");
    const target = path.join(cwd, ".claude", "skills", "vibecheck", "SKILL.md");
    assert.match(readFileSync(target, "utf8"), /^---\r?\nname: vibecheck/);
    assert.equal(installSkill(cwd).status, "unchanged");

    writeFileSync(target, "my edits");
    assert.equal(installSkill(cwd).status, "exists");
    assert.equal(readFileSync(target, "utf8"), "my edits");
    assert.equal(installSkill(cwd, true).status, "updated");
  });
});

// Regression cases found by scanning real projects.
describe("real-world false positives", () => {
  it("understands RLS enabled dynamically in a PL/pgSQL loop", () => {
    const findings = run(supabaseScanner, {
      "supabase/migrations/001.sql": [
        "create table public.regions (id int);",
        "create table public.alerts (id int);",
        "create table public.secrets_left_open (id int);",
        "do $$ declare t text; begin",
        "  foreach t in array array['regions','alerts'] loop",
        "    execute format('alter table public.%I enable row level security', t);",
        "  end loop;",
        "end $$;",
      ].join("\n"),
      "supabase/migrations/002.sql": [
        "create table public.later (id int);",
        "do $$ declare r record; begin",
        "  for r in select tablename from pg_tables where schemaname = 'public' loop",
        "    execute format('alter table public.%I enable row level security', r.tablename);",
        "  end loop;",
        "end $$;",
      ].join("\n"),
    });
    assert.deepEqual(findings, [], "002 enables RLS on every table, including the one 001 missed");

    const partial = run(supabaseScanner, {
      "supabase/migrations/001.sql": [
        "create table public.regions (id int);",
        "create table public.forgotten (id int);",
        "do $$ declare t text; begin foreach t in array array['regions'] loop",
        "  execute format('alter table public.%I enable row level security', t);",
        "end loop; end $$;",
      ].join("\n"),
    });
    assert.equal(partial.length, 1);
    assert.match(partial[0]?.message ?? "", /public\.forgotten/);
  });

  it("ignores Prisma/Drizzle/plain-Postgres SQL and SQL test fixtures, but not Supabase-flavoured migrations", () => {
    const findings = run(supabaseScanner, {
      "apps/api/prisma/migrations/0001_init/migration.sql": 'CREATE TABLE "User" ("id" TEXT NOT NULL);',
      "drizzle/0000_init.sql": "CREATE TABLE creators (id uuid);",
      "server/db/schema.sql": "create table lessons (id serial);",
      "tools/tests/fixtures/dump.sql": "create table leads (id int);",
      "db/0002_profiles.sql": "create table profiles (id uuid references auth.users);",
    });
    assert.deepEqual(findings.map((f) => f.file), ["db/0002_profiles.sql"]);
  });

  it("skips build output, virtualenvs, native-shell copies and minified bundles", () => {
    const sink = "export const X = () => <div dangerouslySetInnerHTML={{ __html: h }} />; eval(code);";
    const minified = `!function(){${"var a=1;".repeat(400)}eval(x)}();`;
    const findings = scanProject(
      project({
        ".next-build/server/chunks/1.js": sink,
        ".next-verify/static/2.js": sink,
        ".vite/renderer/index.js": sink,
        ".venv/Lib/site-packages/pkg/mod.js": sink,
        "frontend/android/app/src/main/assets/public/assets/index.js": sink,
        "public/vendor/lib.js": minified,
        "src/app.tsx": "export const ok = 1;",
      }),
    ).findings;
    assert.deepEqual(findings, []);
  });

  it("accepts Origin echo guarded by an allow-list but flags a blind echo", () => {
    const guarded = run(corsScanner, {
      "server/handlers.ts": [
        "export function cors(req, res) {",
        "  const origin = req.headers.origin;",
        "  if (origin && config.allowedOrigins.includes(origin)) {",
        "    res.setHeader('access-control-allow-origin', origin);",
        "  }",
        "}",
      ].join("\n"),
    });
    assert.deepEqual(guarded, []);
    const blind = run(corsScanner, {
      "server/handlers.ts": "export function cors(req, res) { const origin = req.headers.origin; res.setHeader('access-control-allow-origin', origin); }",
    });
    assert.deepEqual(rules(blind), ["cors/reflected-origin"]);
  });

  it("still analyzes dense hand-written files with long lines", () => {
    const longLine = `const routes = { ${Array.from({ length: 40 }, (_, i) => `r${i}: "/api/r${i}"`).join(", ")} };`;
    const src = [
      "import express from 'express'; import cors from 'cors';",
      "const app = express();",
      "app.use(cors({ origin: true, credentials: true })); app.use(express.json())",
      ...Array.from({ length: 12 }, () => longLine),
    ].join("\n");
    assert.ok(longLine.length > 600, "lines as long as in real dense server files");
    const findings = run(corsScanner, { "server/index.ts": src });
    assert.deepEqual(findings.map((f) => `${f.ruleId}:${f.severity}`), ["cors/reflected-origin:HIGH"]);
  });

  it("follows local helper imports for auth and rate limiting (one hop)", () => {
    const findings = run(nextjsScanner, {
      "src/lib/server/security.ts": [
        "export async function rate(req: Request, key: string) {",
        "  if (!(await consume(key))) throw new AppError('slow down', 429);",
        "}",
        "export function unrelated() { return 1; }",
      ].join("\n"),
      "src/lib/server/session.ts": [
        "export async function loadPerson() {",
        "  const s = await getServerSession();",
        "  if (!s) throw new Response(null, { status: 401 });",
        "  return s.user;",
        "}",
      ].join("\n"),
      "src/app/api/reviews/route.ts": [
        'import { rate } from "@/lib/server/security";',
        'import { loadPerson as me } from "../../../lib/server/session";',
        "export async function POST(req: Request) {",
        "  const user = await me();",
        "  await rate(req, 'reviews');",
        "  await db.insert(reviews).values({ userId: user.id });",
        "}",
      ].join("\n"),
      "src/app/api/sneaky/route.ts": [
        'import { unrelated } from "@/lib/server/security";',
        "export async function POST() { unrelated(); await db.delete(users); }",
      ].join("\n"),
    });
    assert.deepEqual(
      findings.map((f) => `${f.ruleId}@${f.file}`).sort(),
      ["nextjs/api-route-no-auth@src/app/api/sneaky/route.ts", "nextjs/api-route-no-rate-limit@src/app/api/sneaky/route.ts"],
    );
  });

  it("does not flag keys in git-ignored files (e.g. a local service-account JSON)", () => {
    const json = JSON.stringify({ type: "service_account", private_key: FAKE.privateKey });
    const findings = run(secretsScanner, {
      ".gitignore": "backend/data/*.json\n",
      "backend/data/fcm-service-account.json": json,
      "backend/committed.json": json,
    });
    assert.deepEqual(findings.map((f) => f.file), ["backend/committed.json"]);
  });
});

describe("MCP server", () => {
  it("exposes the three tools and returns JSON results over the protocol", async () => {
    const server = createServer();
    const client = new Client({ name: "test", version: "0.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const { tools } = await client.listTools();
      assert.deepEqual(tools.map((t) => t.name).sort(), ["generate_badge", "get_audit_context", "scan_project"]);

      const root = project({ "src/k.ts": `export const k = "${FAKE.stripeLive}";` });
      const scan = await client.callTool({ name: "scan_project", arguments: { projectPath: root } });
      const text = (scan.content as { type: string; text: string }[])[0]?.text ?? "";
      const parsed = JSON.parse(text) as { score: number; grade: string; summary: { CRITICAL: number }; findings: Finding[] };
      assert.equal(parsed.score, 75);
      assert.equal(parsed.summary.CRITICAL, 1);
      assert.ok(!text.includes(FAKE.stripeLive));

      const missing = await client.callTool({ name: "scan_project", arguments: { projectPath: path.join(root, "nope") } });
      assert.equal(missing.isError, true);

      const badge = await client.callTool({ name: "generate_badge", arguments: { score: 75, criticalCount: 1 } });
      const badgeJson = JSON.parse((badge.content as { text: string }[])[0]?.text ?? "{}") as { svg: string };
      assert.match(badgeJson.svg, /75\/100/);

      // Schema violations surface either as an isError result or a protocol error, depending on SDK version.
      const rejected = await client
        .callTool({ name: "get_audit_context", arguments: { projectPath: root, maxFiles: 0 } })
        .then((r) => r.isError === true, () => true);
      assert.equal(rejected, true);
    } finally {
      await client.close();
      await server.close();
    }
  });
});
