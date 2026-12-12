import type { SourceFile } from "../scanners/types.js";

const REGEX_PREFIX_CHARS = new Set(["(", ",", "=", ":", "[", "!", "&", "|", "?", "{", ";", "+", "-", "*", "%", "~", "^"]);
const REGEX_PREFIX_KEYWORDS = new Set([
  "return",
  "typeof",
  "case",
  "in",
  "of",
  "delete",
  "void",
  "throw",
  "new",
  "else",
  "do",
  "yield",
  "await",
  "instanceof",
]);

function looksLikeRegexStart(src: string, i: number, last: string): boolean {
  if (last === "") return true;
  if (REGEX_PREFIX_CHARS.has(last)) return true;
  if (!/[A-Za-z_$]/.test(last)) return false;
  let j = i - 1;
  while (j >= 0 && /\s/.test(src[j] ?? "")) j--;
  let word = "";
  while (j >= 0 && /[A-Za-z0-9_$]/.test(src[j] ?? "")) {
    word = (src[j] ?? "") + word;
    j--;
  }
  return REGEX_PREFIX_KEYWORDS.has(word);
}

/**
 * Lightweight JS/TS lexer pass that blanks comments (and, optionally, the
 * contents of string / template / regex literals) with spaces.
 *
 * Length and newlines are preserved, so offsets and line numbers computed on
 * the result map 1:1 onto the original source. It is a heuristic — JSX text
 * containing quotes can confuse it — but it removes the most common sources of
 * false positives: commented-out code and pattern words that only appear inside
 * strings.
 */
export function stripCode(src: string, blankStrings = true): string {
  const n = src.length;
  const out = src.split("");
  const blank = (from: number, to: number): void => {
    for (let k = from; k < to && k < n; k++) {
      const ch = out[k];
      if (ch !== "\n" && ch !== "\r") out[k] = " ";
    }
  };

  const templateDepths: number[] = [];
  let depth = 0;
  let last = "";

  const scanTemplate = (start: number): number => {
    let j = start;
    while (j < n) {
      const ch = src[j];
      if (ch === "\\") {
        j += 2;
        continue;
      }
      if (ch === "`") {
        if (blankStrings) blank(start, j);
        return j + 1;
      }
      if (ch === "$" && src[j + 1] === "{") {
        if (blankStrings) blank(start, j);
        depth++;
        templateDepths.push(depth);
        return j + 2;
      }
      j++;
    }
    if (blankStrings) blank(start, n);
    return n;
  };

  /*
   * Index of the `/` closing a regex literal whose body starts at `start`, or -1.
   * The outcome from a given (position, in-character-class) state does not
   * depend on where the literal started, so it is memoized: without that, a
   * line like `(/[(/[(/[…` makes every `/` rescan to the end of the line (O(n²)).
   */
  let regexMemo: Int32Array | undefined; // per state: 0 = unknown, -1 = unclosed, k + 1 = closes at k
  const regexLiteralEnd = (start: number): number => {
    regexMemo ??= new Int32Array(2 * n + 2);
    const visited: number[] = [];
    let j = start;
    let inClass = false;
    let result = -1;
    while (j < n && src[j] !== "\n") {
      const state = 2 * j + (inClass ? 1 : 0);
      const known = regexMemo[state] ?? 0;
      if (known !== 0) {
        result = known === -1 ? -1 : known - 1;
        break;
      }
      visited.push(state);
      const ch = src[j];
      if (ch === "\\") {
        j += 2;
        continue;
      }
      if (ch === "[") inClass = true;
      else if (ch === "]") inClass = false;
      else if (ch === "/" && !inClass) {
        result = j;
        break;
      }
      j++;
    }
    const stored = result === -1 ? -1 : result + 1;
    for (const state of visited) regexMemo[state] = stored;
    return result;
  };

  let i = 0;
  while (i < n) {
    const c = src[i] ?? "";
    const next = src[i + 1];

    if (c === "/" && next === "/") {
      let e = src.indexOf("\n", i);
      if (e === -1) e = n;
      blank(i, e);
      i = e;
      continue;
    }
    if (c === "/" && next === "*") {
      const end = src.indexOf("*/", i + 2);
      const e = end === -1 ? n : end + 2;
      blank(i, e);
      i = e;
      continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && src[j] !== c && src[j] !== "\n") j += src[j] === "\\" ? 2 : 1;
      if (blankStrings) blank(i + 1, j);
      i = Math.min(j + 1, n);
      last = c;
      continue;
    }
    if (c === "`") {
      i = scanTemplate(i + 1);
      last = "`";
      continue;
    }
    if (c === "/" && looksLikeRegexStart(src, i, last)) {
      let j = regexLiteralEnd(i + 1);
      if (j !== -1) {
        if (blankStrings) blank(i + 1, j);
        j++;
        while (j < n && /[a-z]/i.test(src[j] ?? "")) j++;
        i = j;
        last = "/";
        continue;
      }
    }
    if (c === "{") {
      depth++;
    } else if (c === "}") {
      if (templateDepths.length > 0 && templateDepths[templateDepths.length - 1] === depth) {
        templateDepths.pop();
        depth--;
        i = scanTemplate(i + 1);
        last = "`";
        continue;
      }
      depth--;
    }
    if (c !== " " && c !== "\t" && c !== "\n" && c !== "\r") last = c;
    i++;
  }
  return out.join("");
}

/** Blank `--` and `/* *\/` comments in SQL while respecting quoted strings. Length-preserving. */
export function stripSqlComments(sql: string): string {
  const n = sql.length;
  const out = sql.split("");
  let i = 0;
  while (i < n) {
    const c = sql[i];
    if (c === "'") {
      let j = i + 1;
      while (j < n) {
        if (sql[j] === "'" && sql[j + 1] === "'") {
          j += 2;
          continue;
        }
        if (sql[j] === "'") break;
        j++;
      }
      i = j + 1;
      continue;
    }
    if (c === "-" && sql[i + 1] === "-") {
      while (i < n && sql[i] !== "\n") out[i++] = " ";
      continue;
    }
    if (c === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      const e = end === -1 ? n : end + 2;
      for (let k = i; k < e; k++) if (out[k] !== "\n") out[k] = " ";
      i = e;
      continue;
    }
    i++;
  }
  return out.join("");
}

export class LineIndex {
  private readonly starts: number[] = [0];

  constructor(text: string) {
    for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) this.starts.push(i + 1);
  }

  /** 1-based line number for a character offset. */
  lineOf(offset: number): number {
    let lo = 0;
    let hi = this.starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if ((this.starts[mid] ?? 0) <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }
}

interface FileCache {
  code?: string;
  noComments?: string;
  index?: LineIndex;
  lines?: string[];
  minified?: boolean;
}

const cache = new WeakMap<SourceFile, FileCache>();

function entry(file: SourceFile): FileCache {
  let e = cache.get(file);
  if (!e) {
    e = {};
    cache.set(file, e);
  }
  return e;
}

/** Comments and string/regex contents blanked — use for "dangerous usage" patterns. */
export function codeOf(file: SourceFile): string {
  const e = entry(file);
  e.code ??= stripCode(file.content, true);
  return e.code;
}

/** Comments blanked, strings kept — use for "is a guard present" patterns. */
export function noCommentsOf(file: SourceFile): string {
  const e = entry(file);
  e.noComments ??= stripCode(file.content, false);
  return e.noComments;
}

export function lineOf(file: SourceFile, offset: number): number {
  const e = entry(file);
  e.index ??= new LineIndex(file.content);
  return e.index.lineOf(offset);
}

export function lineText(file: SourceFile, line: number): string {
  const e = entry(file);
  e.lines ??= file.content.split(/\r?\n/);
  return e.lines[line - 1] ?? "";
}

export const CODE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;

export function isCodeFile(relPath: string): boolean {
  return CODE_FILE_RE.test(relPath) && !/\.d\.[cm]?ts$/i.test(relPath);
}

/**
 * Bundled / minified output (hashed Vite chunks, copied build artifacts).
 * Pattern checks on it only produce noise: the issues, if any, live in the source.
 */
export function isMinified(file: SourceFile): boolean {
  const e = entry(file);
  if (e.minified !== undefined) return e.minified;
  let minified = /\.min\.[cm]?js$|(?:^|\/)assets\/[\w-]+-[A-Za-z0-9_-]{8}\.js$/.test(file.relPath);
  if (!minified && file.content.length > 2000) {
    // Bundlers emit a handful of enormous lines. Dense hand-written code (long lines,
    // but tens of them) must NOT match — it is exactly what vibe-coded servers look like.
    let start = 0;
    let lines = 0;
    let longest = 0;
    while (start < file.content.length) {
      let end = file.content.indexOf("\n", start);
      if (end === -1) end = file.content.length;
      longest = Math.max(longest, end - start);
      lines++;
      start = end + 1;
    }
    minified = longest >= 5000 || file.content.length / lines > 1000;
  }
  e.minified = minified;
  return minified;
}

/** Hand-written, non-test JS/TS: the files pattern-based code checks should look at. */
export function isAnalyzableCode(file: SourceFile): boolean {
  return isCodeFile(file.relPath) && !isTestFile(file.relPath) && !isMinified(file);
}

export function isTestFile(relPath: string): boolean {
  return (
    /(?:^|\/)(?:__tests__|__mocks__|__fixtures__|tests?|e2e|cypress|playwright|fixtures)\//i.test(relPath) ||
    /\.(?:test|spec|stories)\.[cm]?[jt]sx?$/i.test(relPath)
  );
}

export function isEnvFile(relPath: string): boolean {
  const base = relPath.split("/").pop() ?? "";
  return /^\.env(?:\..+)?$/i.test(base);
}

export function isEnvExampleFile(relPath: string): boolean {
  const base = relPath.split("/").pop() ?? "";
  return /^\.env\.(?:example|sample|template|dist|defaults?|schema)$/i.test(base);
}

const USE_CLIENT_RE = /^(?:\s|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*["']use client["']/;
const USE_SERVER_RE = /^(?:\s|\/\/[^\n]*|\/\*[\s\S]*?\*\/)*["']use server["']/;

export function hasUseClient(content: string): boolean {
  return USE_CLIENT_RE.test(content);
}

export function hasUseServer(content: string): boolean {
  return USE_SERVER_RE.test(content);
}

/** Iterate all matches of a global regex without risking infinite loops on zero-width matches. */
export function* matchAll(re: RegExp, text: string, limit = 50): Generator<RegExpExecArray> {
  const r = new RegExp(re.source, re.flags.includes("g") ? re.flags : `${re.flags}g`);
  let count = 0;
  let m: RegExpExecArray | null;
  while ((m = r.exec(text)) !== null && count < limit) {
    if (m[0].length === 0) r.lastIndex++;
    count++;
    yield m;
  }
}
