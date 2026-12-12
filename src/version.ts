import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

/** Walk up from this module to find a file shipped with the package (works from dist/ and build/src/). */
export function findPackageFile(relative: string, maxDepth = 4): string | null {
  let dir = dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i <= maxDepth; i++) {
    const candidate = join(dir, relative);
    try {
      readFileSync(candidate);
      return candidate;
    } catch {
      const parent = dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }
  return null;
}

/**
 * The npm package name (what users pass to `npx`). The CLI binary is always
 * called `vibecheck-mcp`; only the install name carries the scope.
 */
export const PACKAGE_NAME = "@rvlx_rn/vibecheck-mcp";

/** `npx -y <package>` — how Claude Code and users launch the server. */
export const NPX_ARGS: readonly string[] = ["-y", PACKAGE_NAME];

function readVersion(): string {
  const pkgPath = findPackageFile("package.json");
  if (!pkgPath) return "0.0.0";
  try {
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as { name?: string; version?: string };
    return pkg.name === PACKAGE_NAME && typeof pkg.version === "string" ? pkg.version : "0.0.0";
  } catch {
    return "0.0.0";
  }
}

export const VERSION = readVersion();
