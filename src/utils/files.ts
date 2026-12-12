import { closeSync, lstatSync, openSync, readFileSync, readSync, readdirSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { SourceFile } from "../scanners/types.js";

export const IGNORED_DIRS: ReadonlySet<string> = new Set([
  "node_modules",
  ".git",
  ".next",
  "dist",
  "build",
  "coverage",
  ".turbo",
  ".vercel",
  ".cache",
  ".output",
  ".nuxt",
  ".svelte-kit",
  ".pnpm-store",
  ".yarn",
  ".vite",
  ".expo",
  ".parcel-cache",
  ".angular",
  ".docusaurus",
  ".gradle",
  "bower_components",
  "Pods",
  "DerivedData",
  // Python virtualenvs and caches (third-party code, not the project's)
  ".venv",
  "venv",
  "site-packages",
  "__pycache__",
  ".mypy_cache",
  ".pytest_cache",
  ".tox",
]);

/** Extra directory names that are build output: `.next-build`, `.next-verify`, … (custom Next.js distDir). */
const IGNORED_DIR_RE = /^\.next(?:[-_.].+)?$/;
/** Generated copies of the web bundle inside Capacitor / Cordova native projects. */
const IGNORED_PATH_RE = /(?:^|\/)(?:android\/app\/src\/main\/assets\/public|ios\/App\/App\/public|platforms\/(?:android|ios))$/;

export function isIgnoredDir(name: string, relPath: string): boolean {
  return IGNORED_DIRS.has(name) || IGNORED_DIR_RE.test(name) || IGNORED_PATH_RE.test(relPath);
}

export const IGNORED_FILES: ReadonlySet<string> = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "npm-shrinkwrap.json",
  "bun.lockb",
  "bun.lock",
]);

/** Files written by `vibecheck-mcp scan --markdown/--badge`. Never scanned, so re-runs stay deterministic. */
export const GENERATED_FILES: ReadonlySet<string> = new Set(["VIBECHECK_REPORT.md", "vibecheck-badge.svg"]);

const BINARY_EXT_RE =
  /\.(?:png|jpe?g|gif|webp|avif|ico|bmp|tiff?|psd|pdf|zip|gz|tgz|tar|7z|rar|bz2|xz|woff2?|ttf|otf|eot|mp[34]|mov|avi|webm|wav|ogg|flac|exe|dll|so|dylib|bin|wasm|class|jar|pyc|sqlite3?|db|node|map|min\.js)$/i;

export const MAX_FILE_BYTES = 1024 * 1024;
export const DEFAULT_MAX_FILES = 20_000;

export type SkipReason = "too-large" | "binary" | "lockfile" | "generated" | "unreadable" | "limit";

export interface WalkResult {
  root: string;
  files: SourceFile[];
  skipped: number;
  skippedSamples: { path: string; reason: SkipReason }[];
  errors: string[];
}

export class ProjectPathError extends Error {}

/**
 * Write a file this tool owns (report, badge, skill, .mcp.json, .bak copies)
 * without following a symlink planted at that path: a cloned repository could
 * ship `vibecheck-badge.svg -> ~/.bashrc`. New files are created exclusively
 * (`wx`), existing ones must be regular files.
 */
export function writeOwnFile(target: string, content: string): void {
  let stat;
  try {
    stat = lstatSync(target);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  if (stat === undefined) {
    writeFileSync(target, content, { encoding: "utf8", flag: "wx" });
    return;
  }
  if (!stat.isFile()) {
    const kind = stat.isSymbolicLink() ? "a symbolic link" : "not a regular file";
    throw new Error(`Refusing to write ${target}: it is ${kind}.`);
  }
  writeFileSync(target, content, "utf8");
}

/** Resolve and validate a project root. Throws ProjectPathError with a readable message. */
export function resolveProjectRoot(projectPath?: string): string {
  const root = path.resolve(projectPath && projectPath.trim() !== "" ? projectPath : process.cwd());
  let stat;
  try {
    stat = statSync(root);
  } catch {
    throw new ProjectPathError(`Project path does not exist: ${root}`);
  }
  if (!stat.isDirectory()) throw new ProjectPathError(`Project path is not a directory: ${root}`);
  return root;
}

function toPosix(p: string): string {
  return p.split(path.sep).join("/");
}

function hasNulByte(absPath: string): boolean {
  let fd: number | undefined;
  try {
    fd = openSync(absPath, "r");
    const buf = Buffer.alloc(8000);
    const read = readSync(fd, buf, 0, buf.length, 0);
    return buf.subarray(0, read).includes(0);
  } catch {
    return false;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/**
 * Collect every scannable text file below `root`. Never follows symlinks (so it
 * cannot escape the project or loop), never throws on unreadable entries.
 */
export function collectFiles(root: string, opts: { maxFiles?: number; maxFileBytes?: number } = {}): WalkResult {
  const maxFiles = opts.maxFiles ?? DEFAULT_MAX_FILES;
  const maxBytes = opts.maxFileBytes ?? MAX_FILE_BYTES;
  const result: WalkResult = { root, files: [], skipped: 0, skippedSamples: [], errors: [] };
  const skip = (rel: string, reason: SkipReason): void => {
    result.skipped++;
    if (result.skippedSamples.length < 50) result.skippedSamples.push({ path: rel, reason });
  };

  const stack: string[] = [root];
  while (stack.length > 0) {
    const dir = stack.pop() as string;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      result.errors.push(`Cannot read directory ${toPosix(path.relative(root, dir)) || "."}: ${(err as Error).message}`);
      continue;
    }
    entries.sort((a, b) => (a.name < b.name ? 1 : a.name > b.name ? -1 : 0));
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      const rel = toPosix(path.relative(root, abs));
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (!isIgnoredDir(entry.name, rel)) stack.push(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      if (IGNORED_FILES.has(entry.name)) {
        skip(rel, "lockfile");
        continue;
      }
      if (GENERATED_FILES.has(entry.name)) {
        skip(rel, "generated");
        continue;
      }
      if (BINARY_EXT_RE.test(entry.name)) {
        skip(rel, "binary");
        continue;
      }
      if (result.files.length >= maxFiles) {
        skip(rel, "limit");
        continue;
      }
      let size: number;
      try {
        size = lstatSync(abs).size;
      } catch {
        skip(rel, "unreadable");
        continue;
      }
      if (size > maxBytes) {
        skip(rel, "too-large");
        continue;
      }
      if (hasNulByte(abs)) {
        skip(rel, "binary");
        continue;
      }
      try {
        const content = readFileSync(abs, "utf8");
        result.files.push({ absPath: abs, relPath: rel, content, size });
      } catch {
        skip(rel, "unreadable");
      }
    }
  }
  result.files.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  return result;
}

// ---------------------------------------------------------------------------
// Minimal .gitignore matcher (root + nested .gitignore files, negation,
// anchoring, dir-only rules, `*`, `**`, `?`, `[...]`). Good enough to answer
// "is this .env file ignored?" without shelling out to git.
// ---------------------------------------------------------------------------

interface IgnoreRule {
  base: string;
  negate: boolean;
  dirOnly: boolean;
  anchored: boolean;
  regex: RegExp;
}

function globToRegex(glob: string): string {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i] ?? "";
    if (c === "*") {
      if (glob[i + 1] === "*") {
        if (glob[i + 2] === "/") {
          re += "(?:.*/)?";
          i += 2;
        } else {
          re += ".*";
          i++;
        }
      } else {
        re += "[^/]*";
      }
    } else if (c === "?") {
      re += "[^/]";
    } else if (c === "[") {
      const close = glob.indexOf("]", i + 1);
      if (close > i) {
        let cls = glob.slice(i + 1, close).replace(/\\/g, "\\\\");
        if (cls.startsWith("!")) cls = `^${cls.slice(1)}`;
        re += `[${cls}]`;
        i = close;
      } else {
        re += "\\[";
      }
    } else if (c === "\\" && i + 1 < glob.length) {
      re += (glob[i + 1] ?? "").replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
      i++;
    } else {
      re += c.replace(/[.+^${}()|\\]/g, "\\$&");
    }
  }
  return re;
}

function parseGitignore(content: string, base: string): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  for (const raw of content.split(/\r?\n/)) {
    let line = raw.replace(/(?<!\\)\s+$/, "");
    if (line === "" || line.startsWith("#")) continue;
    let negate = false;
    if (line.startsWith("!")) {
      negate = true;
      line = line.slice(1);
    }
    let dirOnly = false;
    if (line.endsWith("/")) {
      dirOnly = true;
      line = line.slice(0, -1);
    }
    let anchored = line.includes("/");
    if (line.startsWith("/")) line = line.slice(1);
    if (line.startsWith("**/")) {
      anchored = false;
      line = line.slice(3);
    }
    if (line === "") continue;
    try {
      rules.push({ base, negate, dirOnly, anchored, regex: new RegExp(`^${globToRegex(line)}$`) });
    } catch {
      // malformed pattern — ignore it like git does
    }
  }
  return rules;
}

function readGitignore(root: string, dirRel: string): string | null {
  const file = path.join(root, dirRel, ".gitignore");
  try {
    // Only a regular file: a symlink could point outside the project, and a FIFO would block forever.
    const stat = lstatSync(file);
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) return null;
    return readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

function ruleMatches(rule: IgnoreRule, relPath: string): boolean {
  const prefix = rule.base === "" ? "" : `${rule.base}/`;
  if (prefix !== "" && !relPath.startsWith(prefix)) return false;
  const local = relPath.slice(prefix.length);
  if (rule.anchored) return rule.regex.test(local);
  const base = local.split("/").pop() ?? local;
  return rule.regex.test(base);
}

/** True when `relPath` (a file, POSIX, project-relative) is excluded by .gitignore rules. */
export function isGitIgnored(root: string, relPath: string): boolean {
  const segments = relPath.split("/");
  const rules: IgnoreRule[] = [];
  for (let depth = 0; depth < segments.length; depth++) {
    const dirRel = segments.slice(0, depth).join("/");
    const content = readGitignore(root, dirRel);
    if (content !== null) rules.push(...parseGitignore(content, dirRel));
  }
  if (rules.length === 0) return false;

  // A file inside an ignored directory cannot be re-included.
  for (let depth = 1; depth < segments.length; depth++) {
    const dirPath = segments.slice(0, depth).join("/");
    let ignored = false;
    for (const rule of rules) if (ruleMatches(rule, dirPath)) ignored = !rule.negate;
    if (ignored) return true;
  }

  let ignored = false;
  for (const rule of rules) {
    if (rule.dirOnly) continue;
    if (ruleMatches(rule, relPath)) ignored = !rule.negate;
  }
  return ignored;
}
