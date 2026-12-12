/**
 * Tiny, strict argv parser. `node:util.parseArgs` is not available on every
 * Node 18 minor we support, and we only need boolean flags plus positionals.
 */

export interface FlagSpec {
  /** Long name without dashes, e.g. `json` for `--json`. */
  name: string;
  /** Optional single-letter alias, e.g. `h` for `-h`. */
  short?: string;
}

export interface ParsedArgs {
  flags: Set<string>;
  positionals: string[];
  /** Flags that are not part of the spec, verbatim (e.g. `--jsn`). */
  unknown: string[];
}

export function parseArgs(argv: readonly string[], spec: readonly FlagSpec[]): ParsedArgs {
  const byLong = new Map(spec.map((f) => [f.name, f.name]));
  const byShort = new Map(spec.filter((f) => f.short).map((f) => [f.short as string, f.name]));
  const out: ParsedArgs = { flags: new Set(), positionals: [], unknown: [] };
  let onlyPositionals = false;

  for (const arg of argv) {
    if (onlyPositionals || arg === "-" || !arg.startsWith("-")) {
      out.positionals.push(arg);
    } else if (arg === "--") {
      onlyPositionals = true;
    } else if (arg.startsWith("--")) {
      const name = byLong.get(arg.slice(2));
      if (name) out.flags.add(name);
      else out.unknown.push(arg);
    } else {
      // `-h`, or grouped short flags such as `-hv`.
      for (const ch of arg.slice(1)) {
        const name = byShort.get(ch);
        if (name) out.flags.add(name);
        else out.unknown.push(`-${ch}`);
      }
    }
  }
  return out;
}
