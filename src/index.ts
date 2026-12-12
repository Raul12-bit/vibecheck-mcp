#!/usr/bin/env node
import { helpText } from "./cli/help.js";
import { runInitCommand } from "./cli/init.js";
import { runScanCommand } from "./cli/scan.js";
import { startStdioServer } from "./server.js";
import { VERSION } from "./version.js";

// `vibecheck-mcp scan | head` closes stdout early; that is not an error.
process.stdout.on("error", (err: NodeJS.ErrnoException) => {
  if (err.code === "EPIPE") process.exit(process.exitCode ?? 0);
  throw err;
});

async function main(argv: string[]): Promise<number | null> {
  const [command, ...rest] = argv;
  switch (command) {
    case undefined:
      await startStdioServer();
      return null; // keep the process alive for the MCP session
    case "scan":
      return runScanCommand(rest);
    case "init":
      return runInitCommand(rest);
    case "-h":
    case "--help":
    case "help":
      process.stdout.write(helpText());
      return 0;
    case "-v":
    case "--version":
    case "version":
      process.stdout.write(`${VERSION}\n`);
      return 0;
    default:
      process.stderr.write(`Unknown command: ${command}\nRun "vibecheck-mcp --help" for usage.\n`);
      return 2;
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    if (code !== null) process.exitCode = code;
  },
  (err: unknown) => {
    process.stderr.write(`vibecheck-mcp: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 2;
  },
);
