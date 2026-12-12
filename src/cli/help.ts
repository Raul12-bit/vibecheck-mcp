import { PACKAGE_NAME, VERSION } from "../version.js";
import { c } from "./colors.js";

export const MCP_ADD_COMMAND = `claude mcp add vibecheck -- npx -y ${PACKAGE_NAME}`;
/** Claude Code on native Windows (not WSL) may need `cmd /c` to launch npx-based servers. */
export const MCP_ADD_COMMAND_WINDOWS = `claude mcp add vibecheck -- cmd /c npx -y ${PACKAGE_NAME}`;
export const NPX = `npx ${PACKAGE_NAME}`;

export function helpText(): string {
  const h = (s: string): string => c.bold(s);
  const cmd = (s: string): string => c.cyan(s);
  return `
${c.bold("vibecheck-mcp")} ${c.gray(VERSION)} — 100% local security audit for vibe-coded web apps

${h("Usage")}
  ${cmd("vibecheck-mcp")}                     Start the MCP server on stdio (used by Claude Code)
  ${cmd("vibecheck-mcp scan [path]")} [opts]  Scan a project (default: current directory)
  ${cmd("vibecheck-mcp init")} [opts]         Add the /vibecheck skill to this project
  ${cmd("vibecheck-mcp --help")} | ${cmd("--version")}

${h("Scan options")}
  --json        Print the full result as JSON (stdout stays machine-readable)
  --markdown    Write ${"VIBECHECK_REPORT.md"} (incl. a ready-to-paste fix prompt) into the project
  --badge       Write vibecheck-badge.svg into the project
  --no-color    Disable colors (NO_COLOR and non-TTY output are honoured too)

${h("Init options")}
  --mcp         Create or update .mcp.json so Claude Code picks up the MCP server
  --force       Overwrite files you changed (a .bak copy is kept)

${h("Exit codes")}
  0  success, no CRITICAL findings
  1  scan: CRITICAL findings present · init: a file was left untouched
  2  usage or runtime error

${h("Examples")}
  ${c.gray("$")} ${NPX} scan
  ${c.gray("$")} ${NPX} scan ./my-app --markdown --badge
  ${c.gray("$")} ${NPX} scan . --json > vibecheck.json
  ${c.gray("$")} ${NPX} init --mcp
  ${c.gray("$")} ${MCP_ADD_COMMAND}

Everything runs locally: no network calls, no code execution, secrets are always masked.
`;
}
