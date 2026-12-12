import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { DEFAULT_MAX_FILES, getAuditContext } from "./context.js";
import { scanProject } from "./scanners/runner.js";
import { generateBadge } from "./utils/badge.js";
import { VERSION } from "./version.js";

type ToolResult = { content: { type: "text"; text: string }[]; isError?: boolean };

function ok(payload: unknown): ToolResult {
  return { content: [{ type: "text", text: JSON.stringify(payload, null, 2) }] };
}

function fail(err: unknown): ToolResult {
  const message = err instanceof Error ? err.message : String(err);
  return { content: [{ type: "text", text: `vibecheck error: ${message}` }], isError: true };
}

export function createServer(): McpServer {
  const server = new McpServer({ name: "vibecheck", version: VERSION });

  server.registerTool(
    "scan_project",
    {
      title: "Vibe-Check scan",
      description:
        "Run deterministic, 100% local security checks (leaked secrets, Supabase RLS, Next.js exposure, unauthenticated API/AI routes, unverified Stripe webhooks, CORS) on a web project. Returns a 0-100 score, A-F grade, severity counts and findings with masked snippets. Never executes project code or makes network calls.",
      inputSchema: {
        projectPath: z
          .string()
          .min(1)
          .optional()
          .describe("Absolute or relative path to the project root. Defaults to the server's working directory."),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ projectPath }) => {
      try {
        const result = scanProject(projectPath);
        return ok({
          projectPath: result.projectPath,
          score: result.score,
          grade: result.grade,
          summary: result.summary,
          findings: result.findings,
          stats: result.stats,
          errors: result.errors,
        });
      } catch (err) {
        return fail(err);
      }
    },
  );

  server.registerTool(
    "get_audit_context",
    {
      title: "Get sanitized audit context",
      description:
        "Return sanitized, line-numbered excerpts (max 250 lines each) of the most security-critical files — payment webhooks, middleware, API routes, server actions, Supabase setup, SQL migrations — so you can review auth, billing and IDOR logic. Secrets are replaced with [REDACTED]; .env files are never included.",
      inputSchema: {
        projectPath: z.string().min(1).optional().describe("Project root. Defaults to the server's working directory."),
        maxFiles: z
          .number()
          .int()
          .min(1)
          .max(50)
          .optional()
          .describe(`How many files to return, highest priority first (default ${DEFAULT_MAX_FILES}).`),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ projectPath, maxFiles }) => {
      try {
        return ok(getAuditContext(projectPath, maxFiles ?? DEFAULT_MAX_FILES));
      } catch (err) {
        return fail(err);
      }
    },
  );

  server.registerTool(
    "generate_badge",
    {
      title: "Generate Vibe-Check badge",
      description:
        "Generate a shields-style SVG badge (`Vibe-Checked | XX/100`) and a 2-line social share text for a scan result.",
      inputSchema: {
        score: z.number().min(0).max(100).describe("Score from scan_project (0-100)."),
        criticalCount: z.number().int().min(0).describe("Number of CRITICAL findings."),
        projectName: z.string().max(100).optional().describe("Optional project name for the share text."),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async ({ score, criticalCount, projectName }) => {
      try {
        return ok(generateBadge({ score, criticalCount, projectName }));
      } catch (err) {
        return fail(err);
      }
    },
  );

  return server;
}

export async function startStdioServer(): Promise<void> {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  // stdout belongs to the MCP protocol — diagnostics go to stderr only.
  process.stderr.write(`vibecheck-mcp ${VERSION} running on stdio\n`);
}
