import {
  LineIndex,
  codeOf,
  isAnalyzableCode,
  isEnvFile,
  isTestFile,
  lineOf,
  lineText,
  matchAll,
  stripSqlComments,
} from "../utils/code.js";
import { createFinding } from "./finding.js";
import { isLikelyClientFile } from "./patterns.js";
import type { Finding, ScanContext, Scanner, Severity, SourceFile } from "./types.js";

// Quoted identifiers are bounded (Postgres caps them at 63 bytes) so an unclosed `"` cannot make every
// `create table "` rescan to the end of the file.
const IDENT = String.raw`(?:"[^"\n]{1,128}"|[A-Za-z_][\w$]*)`;
const QUALIFIED = String.raw`(${IDENT}(?:\s*\.\s*${IDENT})?)`;

const CREATE_TABLE_RE = new RegExp(
  String.raw`\bcreate\s+(?:(?:global|local)\s+)?((?:temp|temporary|unlogged)\s+)?table\s+(?:if\s+not\s+exists\s+)?${QUALIFIED}`,
  "gi",
);
const ALTER_RLS_RE = new RegExp(
  String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${QUALIFIED}\s+(enable|disable)\s+row\s+level\s+security`,
  "gi",
);
const DROP_TABLE_RE = new RegExp(String.raw`\bdrop\s+table\s+(?:if\s+exists\s+)?${QUALIFIED}`, "gi");
/** RLS enabled in a loop: `execute format('alter table public.%I enable row level security', t)`. */
const DYNAMIC_RLS_RE =
  /\bexecute\s+format\s*\(\s*'alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:public\s*\.\s*)?%[ILs]\s+enable\s+row\s+level\s+security'/gi;

/** SQL that targets a Supabase database (where `public` is exposed via the Data API). */
const SUPABASE_SQL_MARKERS =
  /\bauth\.(?:uid|jwt|role)\s*\(|\bauth\.users\b|\bto\s+(?:anon|authenticated)\b|\bstorage\.(?:buckets|objects)\b|\bsupabase_\w+|\bservice_role\b/i;

export function isSupabaseSql(file: SourceFile): boolean {
  if (!/\.sql$/i.test(file.relPath) || isTestFile(file.relPath)) return false;
  if (/(?:^|\/)supabase\//i.test(file.relPath)) return true;
  // Prisma / Drizzle / plain Postgres migrations only count when they reference Supabase roles or schemas.
  return SUPABASE_SQL_MARKERS.test(file.content);
}

const CREATE_POLICY_RE = new RegExp(String.raw`\bcreate\s+policy\s+(${IDENT}|'[^'\n]{0,128}')\s+on\s+${QUALIFIED}([^;]*)`, "gi");

/** Schemas exposed through the Supabase Data API by default. */
const EXPOSED_SCHEMAS = new Set(["public"]);

function normalizeTable(raw: string): { schema: string; name: string; key: string } {
  const parts = raw.split(".").map((p) => p.trim().replace(/^"|"$/g, "").toLowerCase());
  const [first, second] = parts;
  const schema = second !== undefined ? (first ?? "public") : "public";
  const name = second ?? first ?? raw;
  return { schema, name, key: `${schema}.${name}` };
}

interface SqlEvent {
  file: SourceFile;
  offset: number;
  kind: "create" | "enable" | "disable" | "drop" | "enable-all";
  table: string;
  schema: string;
}

interface TableState {
  exists: boolean;
  rls: boolean;
  file: SourceFile;
  offset: number;
}

const TRUE_EXPR = String.raw`\(\s*\(?\s*true\s*\)?\s*\)`;
const USING_TRUE_RE = new RegExp(String.raw`\busing\s*${TRUE_EXPR}`, "i");
const CHECK_TRUE_RE = new RegExp(String.raw`\bwith\s+check\s*${TRUE_EXPR}`, "i");

/**
 * `to anon, "authenticated"` — a comma-separated role list. Matched structurally (not with a lazy
 * `[\w\s,]+?` plus lookahead, which is quadratic on `to to to …`).
 */
const POLICY_ROLES_RE = /\bto\s+((?:"[^"\n]{1,128}"|[\w$]+)(?:\s*,\s*(?:"[^"\n]{1,128}"|[\w$]+))*)/i;
/** Real policies are short; a policy body is never analyzed past this many characters. */
const MAX_POLICY_BODY = 10_000;

function analyzePolicy(rawBody: string): { severity: Severity; message: string } | null {
  const body = rawBody.slice(0, MAX_POLICY_BODY);
  if (/\bas\s+restrictive\b/i.test(body)) return null;
  const cmd = (/\bfor\s+(all|select|insert|update|delete)\b/i.exec(body)?.[1] ?? "all").toLowerCase();
  const rolesRaw = POLICY_ROLES_RE.exec(body)?.[1];
  const roles = rolesRaw
    ? rolesRaw
        .split(",")
        .map((r) => r.trim().replace(/"/g, "").toLowerCase())
        .filter(Boolean)
    : ["public"];
  const usingTrue = USING_TRUE_RE.test(body);
  const checkTrue = CHECK_TRUE_RE.test(body);
  if (!usingTrue && !checkTrue) return null;
  if (roles.every((r) => r === "service_role" || r === "postgres" || r === "supabase_admin")) return null;

  const write = cmd !== "select";
  const openToAnon = roles.includes("anon") || roles.includes("public");
  const who = openToAnon ? "anyone with your public anon key" : "any signed-in user";
  const what = cmd === "all" ? "read and modify" : cmd === "select" ? "read" : cmd;

  if (openToAnon && write) return { severity: "HIGH", message: `Policy lets ${who} ${what} every row (\`true\` predicate on ${cmd.toUpperCase()}).` };
  if (openToAnon) return { severity: "MEDIUM", message: `Policy lets ${who} read every row. Fine for truly public data, a data leak otherwise.` };
  if (write) return { severity: "MEDIUM", message: `Policy lets ${who} ${what} every row, including other users' rows (IDOR).` };
  return { severity: "LOW", message: `Policy lets ${who} read every row, including other users' data. Confirm this is intentional.` };
}

function scanSql(ctx: ScanContext): Finding[] {
  const findings: Finding[] = [];
  const sqlFiles = ctx.files.filter(isSupabaseSql);
  const events: SqlEvent[] = [];

  for (const file of sqlFiles) {
    const sql = stripSqlComments(file.content);
    for (const m of matchAll(CREATE_TABLE_RE, sql, 2000)) {
      if (m[1]) continue; // temp/unlogged tables are not exposed through the Data API
      const t = normalizeTable(m[2] ?? "");
      events.push({ file, offset: m.index, kind: "create", table: t.key, schema: t.schema });
    }
    for (const m of matchAll(ALTER_RLS_RE, sql, 2000)) {
      const t = normalizeTable(m[1] ?? "");
      const kind = (m[2] ?? "").toLowerCase() === "enable" ? "enable" : "disable";
      events.push({ file, offset: m.index, kind, table: t.key, schema: t.schema });
    }
    for (const m of matchAll(DYNAMIC_RLS_RE, sql, 200)) {
      // Resolve the loop's table list (`foreach t in array array['a','b']`) from the preceding code.
      const before = sql.slice(Math.max(0, m.index - 4000), m.index);
      const arrays = [...before.matchAll(/\barray\s*\[([^[\]]*)\]/gi)];
      const names = [...(arrays[arrays.length - 1]?.[1] ?? "").matchAll(/'([^']+)'/g)].map((x) => x[1] ?? "");
      if (names.length > 0) {
        for (const name of names) {
          const t = normalizeTable(name);
          events.push({ file, offset: m.index, kind: "enable", table: t.key, schema: t.schema });
        }
      } else {
        // Loop over pg_tables / information_schema or something we can't resolve: assume it covers every table so far.
        events.push({ file, offset: m.index, kind: "enable-all", table: "*", schema: "public" });
      }
    }
    for (const m of matchAll(DROP_TABLE_RE, sql, 2000)) {
      const t = normalizeTable(m[1] ?? "");
      events.push({ file, offset: m.index, kind: "drop", table: t.key, schema: t.schema });
    }

    const index = new LineIndex(file.content);
    for (const m of matchAll(CREATE_POLICY_RE, sql, 2000)) {
      const table = normalizeTable(m[2] ?? "");
      const verdict = analyzePolicy(m[3] ?? "");
      if (!verdict) continue;
      const line = index.lineOf(m.index);
      findings.push(
        createFinding({
          ruleId: "supabase/permissive-policy",
          severity: verdict.severity,
          category: "supabase",
          file: file.relPath,
          line,
          message: `${verdict.message} Table: ${table.key}.`,
          remediationHint:
            "Scope the policy to the row owner, e.g. `using (auth.uid() = user_id)` and `with check (auth.uid() = user_id)`, and target `to authenticated` instead of `public`/`anon`.",
          snippet: lineText(file, line),
          key: m[1] ?? "",
        }),
      );
    }
  }

  // Migrations are applied in lexical (timestamp) order.
  events.sort((a, b) => (a.file.relPath === b.file.relPath ? a.offset - b.offset : a.file.relPath < b.file.relPath ? -1 : 1));
  const tables = new Map<string, TableState>();
  const pendingRls = new Map<string, boolean>();
  for (const ev of events) {
    const state = tables.get(ev.table);
    switch (ev.kind) {
      case "create":
        tables.set(ev.table, { exists: true, rls: pendingRls.get(ev.table) ?? false, file: ev.file, offset: ev.offset });
        pendingRls.delete(ev.table);
        break;
      case "enable":
      case "disable":
        if (state?.exists) state.rls = ev.kind === "enable";
        else pendingRls.set(ev.table, ev.kind === "enable");
        break;
      case "drop":
        if (state) state.exists = false;
        break;
      case "enable-all":
        for (const s of tables.values()) if (s.exists) s.rls = true;
        break;
    }
  }

  for (const [key, state] of tables) {
    const schema = key.split(".")[0] ?? "public";
    if (!state.exists || state.rls || !EXPOSED_SCHEMAS.has(schema)) continue;
    const line = lineOf(state.file, state.offset);
    findings.push(
      createFinding({
        ruleId: "supabase/rls-disabled",
        severity: "CRITICAL",
        category: "supabase",
        file: state.file.relPath,
        line,
        message: `Table ${key} never gets \`ENABLE ROW LEVEL SECURITY\` — anyone with the public anon key can read and write it through the Supabase API.`,
        remediationHint: `Add \`alter table ${key} enable row level security;\` in a migration, then add owner-scoped policies (e.g. \`using (auth.uid() = user_id)\`).`,
        snippet: lineText(state.file, line),
      }),
    );
  }
  return findings;
}

const SERVICE_ROLE_RE = /\b(?:[A-Z0-9_]*SUPABASE_SERVICE_ROLE(?:_KEY)?|SERVICE_ROLE_KEY|SUPABASE_SECRET_KEY|serviceRoleKey|service_role_key)\b/g;
const EXPOSED_PREFIX_RE = /^(?:VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_|GATSBY_)/;

function scanServiceRoleUsage(ctx: ScanContext): Finding[] {
  const findings: Finding[] = [];
  for (const file of ctx.files) {
    const env = isEnvFile(file.relPath);
    if (!env && !isAnalyzableCode(file)) continue;
    const code = env ? file.content : codeOf(file);
    for (const m of matchAll(SERVICE_ROLE_RE, code, 20)) {
      const name = m[0];
      // NEXT_PUBLIC_* names are reported by the Next.js scanner.
      if (name.startsWith("NEXT_PUBLIC_")) continue;
      const exposedName = EXPOSED_PREFIX_RE.test(name);
      if (!exposedName && !isLikelyClientFile(file, ctx)) continue;
      const line = lineOf(file, m.index);
      findings.push(
        createFinding({
          ruleId: "supabase/service-role-client",
          severity: "CRITICAL",
          category: "supabase",
          file: file.relPath,
          line,
          message: exposedName
            ? `${name} uses a browser-exposed env prefix — the service_role key (full RLS bypass) ends up in the client bundle.`
            : `Supabase service_role key referenced in what looks like client-side code — it bypasses every RLS policy.`,
          remediationHint:
            "Use the anon/publishable key in the browser. Keep the service_role key in server-only code (route handlers, server actions, `import 'server-only'` modules).",
          snippet: lineText(file, line),
        }),
      );
      break; // one per file is enough
    }
  }
  return findings;
}

export const supabaseScanner: Scanner = {
  name: "supabase",
  scan(ctx: ScanContext): Finding[] {
    return [...scanSql(ctx), ...scanServiceRoleUsage(ctx)];
  },
};
