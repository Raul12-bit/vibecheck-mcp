/**
 * Zero-dependency ANSI styling. Honours NO_COLOR (https://no-color.org),
 * FORCE_COLOR, `--no-color` and non-TTY output (pipes, CI logs, files).
 */

function detectColor(): boolean {
  const force = process.env["FORCE_COLOR"];
  if (force !== undefined) return force !== "0" && force !== "false";
  if ("NO_COLOR" in process.env) return false;
  if (process.env["TERM"] === "dumb") return false;
  return Boolean(process.stdout.isTTY);
}

let enabled = detectColor();

export function setColorEnabled(value: boolean): void {
  enabled = value;
}

export function colorEnabled(): boolean {
  return enabled;
}

const wrap =
  (open: string, close: string) =>
  (s: string): string =>
    enabled ? `\x1b[${open}m${s}\x1b[${close}m` : s;

export const c = {
  bold: wrap("1", "22"),
  dim: wrap("2", "22"),
  red: wrap("31", "39"),
  green: wrap("32", "39"),
  yellow: wrap("33", "39"),
  blue: wrap("34", "39"),
  magenta: wrap("35", "39"),
  cyan: wrap("36", "39"),
  gray: wrap("90", "39"),
  inverseRed: wrap("41;97;1", "49;39;22"),
  inverseYellow: wrap("43;30;1", "49;39;22"),
  inverseGreen: wrap("42;30;1", "49;39;22"),
};
